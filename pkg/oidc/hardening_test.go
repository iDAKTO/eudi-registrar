// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func closeServers(servers map[string]*mockOIDCServer) {
	for _, s := range servers {
		s.server.Close()
	}
}

func auditCount(t *testing.T, repo repository.Repository, action string) int {
	t.Helper()
	entries, err := repo.ListAudit(repository.AuditFilter{Action: action})
	if err != nil {
		return 0 // no audit file yet: nothing was written
	}
	return len(entries)
}

// callbackWithState sends a callback carrying a genuine flow cookie for the given state.
func callbackWithState(svc *Service, provider, state, rawQuery string) *httptest.ResponseRecorder {
	v, _ := svc.encodeFlowCookie(FlowState{ProviderID: provider, State: state, Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()})
	req := httptest.NewRequest(http.MethodGet, "/oidc/"+provider+"/callback?state="+state+"&"+rawQuery, nil)
	req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + provider, Value: v})
	rec := httptest.NewRecorder()
	svc.HandleCallback(rec, req)
	return rec
}

func TestCallback_AnonymousFailuresAreNotAudited(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)

	// Anonymous calls: no cookie, a forged cookie, a wrong state, a mix-up parameter.
	for i := 0; i < 20; i++ {
		for _, target := range []string{
			"/oidc/keycloak/callback?error=x",
			"/oidc/keycloak/callback?error=x&state=anything",
			"/oidc/keycloak/callback?iss=https://other.example&state=s",
			"/oidc/keycloak/callback?code=c&state=s",
		} {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			if i%2 == 1 {
				req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: "forged.value"})
			}
			svc.HandleCallback(httptest.NewRecorder(), req)
		}
	}
	// A genuine flow cookie with the wrong state is not a known sign-in either.
	v, _ := svc.encodeFlowCookie(FlowState{ProviderID: "keycloak", State: "right", Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()})
	req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?error=x&state=wrong", nil)
	req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: v})
	svc.HandleCallback(httptest.NewRecorder(), req)

	entries, _ := repo.ListAudit(repository.AuditFilter{})
	if len(entries) != 0 {
		t.Fatalf("anonymous callbacks must not write audit rows, got %d (first: %s)", len(entries), entries[0].Action)
	}
}

// A genuine flow cookie is no sign of a real user (anyone can start a sign-in and get
// one), so a failed callback never reaches the audit log, whatever its state.
func TestCallback_KnownStateFailureIsNotAudited(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)

	if rec := callbackWithState(svc, "keycloak", "known", "error=access_denied"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
	for i := 0; i < 200; i++ {
		callbackWithState(svc, "keycloak", fmt.Sprintf("flood-%d", i), "error=x")
	}
	entries, _ := repo.ListAudit(repository.AuditFilter{})
	if len(entries) != 0 {
		t.Fatalf("failed callbacks must not write audit rows, got %d (first: %s)", len(entries), entries[0].Action)
	}
}

func TestLogout_AnonymousCallIsNotAudited(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	for i := 0; i < 5; i++ {
		svc.HandleLogout(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/logout", nil))
	}
	if n := auditCount(t, repo, "USER_LOGOUT"); n != 0 {
		t.Fatalf("anonymous sign-out wrote %d audit rows", n)
	}
}

func TestReconcile_LinkedIdentityMustUseAnAllowedProvider(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)

	// The account has a Keycloak identity, then loses Keycloak from its allowed providers.
	kc := servers["keycloak"]
	now := time.Now().Unix()
	kc.tokenResp = &TokenResponse{IDToken: kc.signClaims(t, map[string]any{
		"iss": kc.issuer, "sub": "dec-sub", "aud": cfg.OIDC.Providers["keycloak"].ClientID,
		"exp": now + 3600, "iat": now, "nonce": "n", "email": "declarant@partner.example", "email_verified": true,
	})}
	if rec := callbackWithState(svc, "keycloak", "first", "code=c"); rec.Code != http.StatusSeeOther {
		t.Fatalf("first sign-in: expected 303, got %d: %s", rec.Code, rec.Body.String())
	}
	u, _ := repo.GetUser("usr-dec-1")
	u.AllowedProviders = []string{"google"}
	if err := repo.SaveUser(u); err != nil {
		t.Fatal(err)
	}
	rec := callbackWithState(svc, "keycloak", "second", "code=c")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("a linked identity of a provider the account no longer allows must be refused, got %d", rec.Code)
	}
	if n := auditCount(t, repo, "LOGIN_UNAUTHORIZED_PROVIDER_REJECTED"); n != 1 {
		t.Fatalf("the refusal must be audited, got %d rows", n)
	}
}

func TestVerifyIDToken_SubjectAndAuthorisedParty(t *testing.T) {
	svc, _, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	kc := servers["keycloak"]
	p := svc.GetProvider("keycloak")
	clientID := cfg.OIDC.Providers["keycloak"].ClientID
	verify := func(overrides map[string]any) error {
		now := time.Now().Unix()
		claims := map[string]any{
			"iss": kc.issuer, "sub": "user-1", "aud": clientID,
			"exp": now + 3600, "iat": now, "nonce": "n", "email": "a@b.example", "email_verified": true,
		}
		for k, v := range overrides {
			if v == nil {
				delete(claims, k)
			} else {
				claims[k] = v
			}
		}
		_, err := p.VerifyIDToken(context.Background(), kc.signClaims(t, claims), "n")
		return err
	}

	if err := verify(nil); err != nil {
		t.Fatalf("a valid token must be accepted: %v", err)
	}
	if err := verify(map[string]any{"sub": ""}); err == nil {
		t.Error("an empty subject must be refused")
	}
	if err := verify(map[string]any{"sub": nil}); err == nil {
		t.Error("a missing subject must be refused")
	}
	if err := verify(map[string]any{"sub": strings.Repeat("s", 256)}); err == nil {
		t.Error("a subject longer than 255 characters must be refused")
	}
	if err := verify(map[string]any{"aud": []string{clientID, "account"}}); err == nil {
		t.Error("several audiences without azp must be refused")
	}
	if err := verify(map[string]any{"aud": []string{clientID, "account"}, "azp": clientID}); err != nil {
		t.Errorf("several audiences with the right azp must be accepted: %v", err)
	}
	if err := verify(map[string]any{"aud": []string{clientID, "account"}, "azp": "someone-else"}); err == nil {
		t.Error("several audiences with another azp must be refused")
	}
	if err := verify(map[string]any{"azp": "someone-else"}); err == nil {
		t.Error("a single audience with an azp that is not this client must be refused")
	}
}

func TestDiscovery_IssuerMustMatchTheConfiguredOne(t *testing.T) {
	svc, _, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	kc := servers["keycloak"]

	// A provider configured with another issuer URL that serves the same document (which names kc.issuer).
	cfg2 := *cfg.OIDC.Providers["keycloak"]
	cfg2.Issuer = kc.issuer + "/"
	if _, err := NewProvider("keycloak", &cfg2, http.DefaultClient).GetDiscovery(context.Background()); err != nil {
		t.Fatalf("a trailing slash is not a different issuer: %v", err)
	}

	other := servers["google"] // serves a document that names its own issuer
	cfg3 := *cfg.OIDC.Providers["keycloak"]
	cfg3.Issuer = other.issuer
	p := NewProvider("keycloak", &cfg3, other.server.Client())
	other.issuer = "https://elsewhere.example" // the document now names another issuer
	if _, err := p.GetDiscovery(context.Background()); err == nil {
		t.Fatal("a discovery document that names another issuer must be refused")
	}
	_ = svc
}

func TestProviderResponses_AreSizeLimited(t *testing.T) {
	big := strings.Repeat("x", maxProviderResponseBytes+10)
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration"):
			fmt.Fprintf(w, `{"issuer": %q, "jwks_uri": %q, "token_endpoint": %q, "pad": %q}`, "http://"+r.Host, "http://"+r.Host+"/jwks", "http://"+r.Host+"/token", pad(mode == "discovery", big))
		case r.URL.Path == "/jwks":
			fmt.Fprintf(w, `{"keys": [], "pad": %q}`, pad(mode == "jwks", big))
		case r.URL.Path == "/token":
			fmt.Fprintf(w, `{"id_token": "x", "pad": %q}`, pad(mode == "token", big))
		}
	}))
	defer srv.Close()
	newP := func() *Provider {
		return NewProvider("keycloak", &config.OIDCProviderConfig{Issuer: srv.URL, ClientID: "c"}, srv.Client())
	}

	mode = "ok"
	p := newP()
	if _, err := p.GetDiscovery(context.Background()); err != nil {
		t.Fatalf("normal discovery: %v", err)
	}
	if _, err := p.GetJWKS(context.Background(), true); err != nil {
		t.Fatalf("normal JWKS: %v", err)
	}
	if _, err := p.ExchangeCode(context.Background(), "c", "v"); err != nil {
		t.Fatalf("normal token response: %v", err)
	}

	for _, m := range []string{"discovery", "jwks", "token"} {
		mode = m
		p := newP()
		var err error
		switch m {
		case "discovery":
			_, err = p.GetDiscovery(context.Background())
		case "jwks":
			mode = "ok"
			_, _ = p.GetDiscovery(context.Background())
			mode = "jwks"
			_, err = p.GetJWKS(context.Background(), true)
		case "token":
			mode = "ok"
			_, _ = p.GetDiscovery(context.Background())
			mode = "token"
			_, err = p.ExchangeCode(context.Background(), "c", "v")
		}
		if err == nil || !strings.Contains(err.Error(), ErrResponseTooLarge.Error()) {
			t.Errorf("%s response past the limit: got error %v, want %v", m, err, ErrResponseTooLarge)
		}
	}
}

func pad(on bool, big string) string {
	if on {
		return big
	}
	return ""
}

// In OIDC mode a "session_token" cookie authenticates nobody: planted next to the real session
// cookie, it must not decide the CSRF token.
func TestSessionMiddleware_PlantedMockCookieDoesNotDecideTheCSRFToken(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	authSvc := auth.NewService(repo, "a-test-secret-of-at-least-32-bytes!")

	const sessionID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	now := time.Now().UTC()
	if err := repo.SaveSession(&model.Session{ID: sessionID, UserID: "usr-admin-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivityAt: now}); err != nil {
		t.Fatal(err)
	}

	var rendered string
	var accepts func(string) bool
	handler := svc.SessionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.UserFromContext(r.Context()) == nil {
			t.Error("the OIDC session must authenticate")
		}
		rendered = authSvc.GetOrSetCSRFToken(w, r)
		accepts = func(token string) bool {
			r2 := r.Clone(r.Context())
			r2.Header.Set("X-CSRF-Token", token)
			return authSvc.ValidateCSRFHeader(r2)
		}
	}))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: "planted-by-an-attacker"})
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sessionID})
	handler.ServeHTTP(httptest.NewRecorder(), req)

	if rendered != authSvc.GenerateCSRFToken(sessionID) {
		t.Fatal("the CSRF token must be derived from the OIDC session cookie")
	}
	if accepts(authSvc.GenerateCSRFToken("planted-by-an-attacker")) {
		t.Fatal("a token derived from the planted session_token must be refused")
	}
	if !accepts(authSvc.GenerateCSRFToken(sessionID)) {
		t.Fatal("the token of the OIDC session must be accepted")
	}
}
