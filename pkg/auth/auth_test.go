// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestAuthService_AuthenticateAndVerify(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "registrar-auth-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	repo, err := repository.NewFileRepository(tmpDir)
	if err != nil {
		t.Fatalf("failed to create file repo: %v", err)
	}

	user := &model.User{
		Username:       "alice",
		DisplayName:    "Alice Declarant",
		Role:           model.RoleDeclarant,
		WRPIdentifiers: []string{"FR-SIREN-000000018"},
	}
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("SaveUser failed: %v", err)
	}

	authSvc := auth.NewService(repo, "test-secret-key-32b-length-ok!")

	// 1. Authenticate existing user
	token, u, err := authSvc.Authenticate("alice")
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}
	if u.Username != "alice" || token == "" {
		t.Fatalf("unexpected user or token: %v, %s", u, token)
	}

	// 2. Authenticate nonexistent user
	_, _, err = authSvc.Authenticate("ghost")
	if err == nil {
		t.Errorf("expected error for nonexistent user, got nil")
	}

	// 3. Verify valid token
	verifiedUser, err := authSvc.VerifyToken(token)
	if err != nil {
		t.Fatalf("VerifyToken failed: %v", err)
	}
	if verifiedUser.Username != "alice" {
		t.Errorf("verified username = %q, want alice", verifiedUser.Username)
	}

	// 4. Verify tampered token
	tamperedToken := token + "tamper"
	_, err = authSvc.VerifyToken(tamperedToken)
	if err == nil {
		t.Errorf("expected error for tampered token, got nil")
	}
}

func TestCanAccessWRP(t *testing.T) {
	declarant := &model.User{
		Username:       "alice",
		Role:           model.RoleDeclarant,
		WRPIdentifiers: []string{"FR-SIREN-000000018"},
	}

	operator := &model.User{
		Username: "claire",
		Role:     model.RoleOperator,
	}

	admin := &model.User{
		Username: "admin",
		Role:     model.RoleAdmin,
	}

	// Declarant access
	if !auth.CanAccessWRP(declarant, "FR-SIREN-000000018") {
		t.Errorf("declarant should access assigned WRP")
	}
	if auth.CanAccessWRP(declarant, "FR-SIREN-000000034") {
		t.Errorf("declarant should not access unassigned WRP")
	}

	// Operator & Admin access
	if !auth.CanAccessWRP(operator, "FR-SIREN-000000034") {
		t.Errorf("operator should access any WRP")
	}
	if !auth.CanAccessWRP(admin, "FR-SIREN-000000034") {
		t.Errorf("admin should access any WRP")
	}
}

func TestCSRFToken_GenerationAndValidation(t *testing.T) {
	authSvc := auth.NewService(nil, "my-super-secret-key-for-csrf!!")

	sessionToken := "session-token-alice-12345"
	csrf := authSvc.GenerateCSRFToken(sessionToken)
	if csrf == "" {
		t.Fatalf("expected non-empty CSRF token")
	}

	if !authSvc.VerifyCSRFToken(sessionToken, csrf) {
		t.Errorf("expected CSRF token to be valid for session token")
	}

	if authSvc.VerifyCSRFToken("different-session-token", csrf) {
		t.Errorf("CSRF token must not validate for different session token")
	}

	if authSvc.VerifyCSRFToken(sessionToken, "tampered-csrf-token") {
		t.Errorf("tampered CSRF token must fail")
	}
}

func TestCSRF_OIDCSessionCookieIsAuthoritative(t *testing.T) {
	svc := auth.NewService(nil, "my-super-secret-key-for-csrf!!")
	const sess = "oidc-session-id"
	good := svc.GenerateCSRFToken(sess)

	newReq := func(token string, cookies ...*http.Cookie) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/x", nil)
		r.Header.Set("X-CSRF-Token", token)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		return r
	}
	oidcCookie := &http.Cookie{Name: "eudi_registrar_session", Value: sess}

	if !svc.ValidateCSRFHeader(newReq(good, oidcCookie)) {
		t.Fatal("token derived from the OIDC session cookie must be accepted")
	}
	// Attacker-chosen double-submit pair must not work when a session exists.
	if svc.ValidateCSRFHeader(newReq("attacker", oidcCookie, &http.Cookie{Name: "csrf_token", Value: "attacker"})) {
		t.Fatal("double-submit cookie must be ignored when a session cookie is present")
	}
	// Same for the mock session cookie.
	mock := &http.Cookie{Name: "session_token", Value: "mock"}
	if svc.ValidateCSRFHeader(newReq("attacker", mock, &http.Cookie{Name: "csrf_token", Value: "attacker"})) {
		t.Fatal("double-submit cookie must be ignored when the mock session cookie is present")
	}
	// Login page: no session, double-submit accepted.
	if !svc.ValidateCSRFHeader(newReq("abc", &http.Cookie{Name: "csrf_token", Value: "abc"})) {
		t.Fatal("double-submit fallback must work without any session cookie")
	}
	// GetOrSetCSRFToken derives from the OIDC cookie.
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.AddCookie(oidcCookie)
	if got := svc.GetOrSetCSRFToken(httptest.NewRecorder(), r); got != good {
		t.Fatal("GetOrSetCSRFToken must derive the token from the OIDC session cookie")
	}
}

// signedInAs returns the request as the session middleware leaves it once the session cookie
// cookieValue authenticated it ("" for a request authenticated otherwise).
func signedInAs(r *http.Request, cookieValue string) *http.Request {
	return r.WithContext(auth.WithSession(r.Context(), &model.User{Username: "u", Role: model.RoleOperator}, cookieValue))
}

// A session cookie that did not authenticate the request never decides the CSRF token: whoever can
// plant a cookie for the host could otherwise choose the token.
func TestCSRF_PlantedSessionCookieDoesNotDecideTheToken(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveUser(&model.User{ID: "usr-op", Username: "op", Role: model.RoleOperator, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	svc := auth.NewService(repo, "a-test-secret-of-at-least-32-bytes!")
	token, _, err := svc.Authenticate("op")
	if err != nil {
		t.Fatal(err)
	}

	// Mock sign-in: the victim's session_token authenticates; the attacker plants the OIDC cookie
	// (and the double-submit cookie) next to it.
	const planted = "attacker-chosen-session"
	var seenToken string
	var valid func(string) bool
	handler := svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenToken = svc.GetOrSetCSRFToken(w, r)
		valid = func(tok string) bool {
			r2 := r.Clone(r.Context())
			r2.Header.Set("X-CSRF-Token", tok)
			return svc.ValidateCSRFHeader(r2)
		}
	}))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: planted})
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "planted-double-submit"})
	req.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if seenToken != svc.GenerateCSRFToken(token) {
		t.Fatal("the CSRF token must come from the cookie that authenticated the request")
	}
	if valid(svc.GenerateCSRFToken(planted)) || valid("planted-double-submit") {
		t.Fatal("a token derived from a planted cookie must be refused")
	}
	if !valid(svc.GenerateCSRFToken(token)) {
		t.Fatal("the token of the authenticating session must be accepted")
	}

	// An anonymous request that goes through the middleware: a planted session cookie decides nothing.
	anon := httptest.NewRequest(http.MethodPost, "/x", nil)
	anon.AddCookie(&http.Cookie{Name: "session_token", Value: "not-a-valid-token"})
	anon.Header.Set("X-CSRF-Token", svc.GenerateCSRFToken("not-a-valid-token"))
	svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if svc.ValidateCSRFHeader(r) {
			t.Error("a session cookie that authenticated nobody must not decide the CSRF token")
		}
	})).ServeHTTP(httptest.NewRecorder(), anon)

	// A bearer request is not authenticated by a cookie: no cookie decides its CSRF token either.
	bearer := httptest.NewRequest(http.MethodPost, "/x", nil)
	bearer.Header.Set("Authorization", "Bearer "+token)
	bearer.AddCookie(&http.Cookie{Name: "session_token", Value: planted})
	bearer.Header.Set("X-CSRF-Token", svc.GenerateCSRFToken(planted))
	svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.UserFromContext(r.Context()) == nil {
			t.Error("the bearer token must authenticate")
		}
		if auth.CookieSessionFromContext(r.Context()) != "" {
			t.Error("a bearer request is not authenticated by a cookie")
		}
		if svc.ValidateCSRFHeader(r) {
			t.Error("a planted cookie must not validate a token on a bearer request")
		}
	})).ServeHTTP(httptest.NewRecorder(), bearer)
}

// The token of a form is read from the body (or the header), never from the query string.
func TestValidateRequestCSRF_IgnoresTheQueryString(t *testing.T) {
	svc := auth.NewService(nil, "my-super-secret-key-for-csrf!!")
	const sess = "session-1"
	good := svc.GenerateCSRFToken(sess)

	inBody := signedInAs(httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("csrf_token="+good)), sess)
	inBody.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !svc.ValidateRequestCSRF(inBody) {
		t.Fatal("a token in the form body must be accepted")
	}
	inQuery := signedInAs(httptest.NewRequest(http.MethodPost, "/x?csrf_token="+good, nil), sess)
	if svc.ValidateRequestCSRF(inQuery) {
		t.Fatal("a token in the query string must be refused")
	}
	inHeader := signedInAs(httptest.NewRequest(http.MethodPost, "/x", nil), sess)
	inHeader.Header.Set("X-CSRF-Token", good)
	if !svc.ValidateRequestCSRF(inHeader) {
		t.Fatal("a token in the header must be accepted")
	}
}

func TestDeriveKey_SeparatesLabels(t *testing.T) {
	a := auth.DeriveKey("secret", "label-a")
	b := auth.DeriveKey("secret", "label-b")
	if len(a) != 32 || string(a) == string(b) || string(a) == "secret" {
		t.Fatal("derived keys must be 32 bytes and differ per label")
	}
	if string(a) != string(auth.DeriveKey("secret", "label-a")) {
		t.Fatal("derivation must be deterministic")
	}
}

func TestNewService_EmptySecretIsRandomPerProcess(t *testing.T) {
	a := auth.NewService(nil, "")
	b := auth.NewService(nil, "")
	if a.GenerateCSRFToken("s") == b.GenerateCSRFToken("s") {
		t.Fatal("empty secret must not yield a fixed, predictable key")
	}
	if a.GenerateCSRFToken("s") == auth.NewService(nil, "default-mock-auth-secret-key-32b!").GenerateCSRFToken("s") {
		t.Fatal("the former hard-coded secret must not be in use")
	}
}

// A disabled account cannot sign in, and a token issued before it was disabled stops working.
func TestAuthService_DisabledAccount(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	user := &model.User{ID: "usr-dora", Username: "dora", Role: model.RoleOperator, Status: model.UserStatusActive}
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	svc := auth.NewService(repo, "a-test-secret-of-at-least-32-bytes!")

	token, _, err := svc.Authenticate("dora")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if _, err := svc.VerifyToken(token); err != nil {
		t.Fatalf("VerifyToken on an active account: %v", err)
	}

	user.Status = model.UserStatusDisabled
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	if _, err := svc.VerifyToken(token); err == nil {
		t.Errorf("a token of a disabled account is still accepted")
	}
	if _, _, err := svc.Authenticate("dora"); err == nil {
		t.Errorf("a disabled account can still sign in")
	}
}
