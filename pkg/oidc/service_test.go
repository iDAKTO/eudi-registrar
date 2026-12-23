// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"

	"github.com/go-jose/go-jose/v4"
)

// mockOIDCServer implements an in-memory OIDC identity provider for testing.
type mockOIDCServer struct {
	server      *httptest.Server
	privKey     *rsa.PrivateKey
	signer      jose.Signer
	jwksJSON    []byte
	issuer      string
	tokenResp   *TokenResponse
	lastAuthReq url.Values
}

func newMockOIDCServer(t *testing.T, issuerPath string) *mockOIDCServer {
	t.Helper()

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}

	jwk := jose.JSONWebKey{
		Key:       &privKey.PublicKey,
		KeyID:     "mock-key-1",
		Algorithm: string(jose.RS256),
		Use:       "sig",
	}

	jwks := jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{jwk},
	}
	jwksBytes, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("marshaling JWKS: %v", err)
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: privKey},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "mock-key-1"),
	)
	if err != nil {
		t.Fatalf("creating jose signer: %v", err)
	}

	mock := &mockOIDCServer{
		privKey:  privKey,
		signer:   signer,
		jwksJSON: jwksBytes,
	}

	mux := http.NewServeMux()
	prefix := strings.TrimRight(issuerPath, "/")
	mux.HandleFunc("GET "+prefix+"/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		doc := DiscoveryDoc{
			Issuer:                           mock.issuer,
			AuthorizationEndpoint:            mock.issuer + "/auth",
			TokenEndpoint:                    mock.issuer + "/token",
			JWKSURI:                          mock.issuer + "/jwks.json",
			EndSessionEndpoint:               mock.issuer + "/logout",
			ResponseTypesSupported:           []string{"code"},
			SubjectTypesSupported:            []string{"public"},
			IDTokenSigningAlgValuesSupported: []string{"RS256"},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})

	mux.HandleFunc("GET "+prefix+"/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(mock.jwksJSON)
	})

	mux.HandleFunc("GET "+prefix+"/auth", func(w http.ResponseWriter, r *http.Request) {
		mock.lastAuthReq = r.URL.Query()
		redirectURI := r.URL.Query().Get("redirect_uri")
		state := r.URL.Query().Get("state")
		target := fmt.Sprintf("%s?code=mock-auth-code&state=%s", redirectURI, state)
		http.Redirect(w, r, target, http.StatusFound)
	})

	mux.HandleFunc("POST "+prefix+"/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		if mock.tokenResp != nil {
			_ = json.NewEncoder(w).Encode(mock.tokenResp)
		} else {
			http.Error(w, "no token configured", http.StatusInternalServerError)
		}
	})

	mock.server = httptest.NewServer(mux)
	mock.issuer = mock.server.URL + prefix
	return mock
}

func (m *mockOIDCServer) signClaims(t *testing.T, claims map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshaling claims: %v", err)
	}

	object, err := m.signer.Sign(raw)
	if err != nil {
		t.Fatalf("signing JWT: %v", err)
	}

	serialized, err := object.CompactSerialize()
	if err != nil {
		t.Fatalf("serializing JWT: %v", err)
	}
	return serialized
}

func setupTestOIDCEnv(t *testing.T) (*Service, repository.Repository, *config.Config, map[string]*mockOIDCServer) {
	t.Helper()

	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatalf("creating file repo: %v", err)
	}

	// Create test users
	userAdmin := &model.User{
		ID:               "usr-admin-1",
		Username:         "admin@example.org",
		DisplayName:      "Admin User",
		Email:            "admin@example.org",
		Role:             model.RoleAdmin,
		Status:           model.UserStatusActive,
		AllowedProviders: []string{"entraid", "keycloak"},
	}
	_ = repo.SaveUser(userAdmin)

	userOperator := &model.User{
		ID:               "usr-op-1",
		Username:         "op@example.org",
		DisplayName:      "Operator User",
		Email:            "op@example.org",
		Role:             model.RoleOperator,
		Status:           model.UserStatusInvited,
		AllowedProviders: []string{"entraid"},
	}
	_ = repo.SaveUser(userOperator)

	userDeclarant := &model.User{
		ID:               "usr-dec-1",
		Username:         "declarant@partner.example",
		DisplayName:      "Declarant User",
		Email:            "declarant@partner.example",
		Role:             model.RoleDeclarant,
		Status:           model.UserStatusInvited,
		AllowedProviders: []string{"google", "keycloak"},
		WRPIdentifiers:   []string{"WRP-FR-123"},
	}
	_ = repo.SaveUser(userDeclarant)

	// Mock servers
	mockEntra := newMockOIDCServer(t, "/00000000-0000-4000-8000-000000000001/v2.0")
	mockKeycloak := newMockOIDCServer(t, "/realms/eudi")
	mockGoogle := newMockOIDCServer(t, "")

	cfg := config.DefaultConfig()
	cfg.Server.PublicURL = "http://localhost:8080"
	cfg.AuthMode = "oidc"
	cfg.Session.TTL = 480
	cfg.Session.IdleTimeout = 30

	cfg.OIDC.Providers = map[string]*config.OIDCProviderConfig{
		"entraid": {
			Enabled:        true,
			Name:           "Example Entra ID",
			TenantID:       "00000000-0000-4000-8000-000000000001",
			Issuer:         mockEntra.issuer,
			ClientID:       "00000000-0000-4000-8000-000000000002",
			ClientSecret:   "mock-entra-secret",
			RedirectURI:    "http://localhost:8080/oidc/entraid/callback",
			AllowedDomains: []string{"example.org"},
		},
		"keycloak": {
			Enabled:      true,
			Name:         "Keycloak",
			Issuer:       mockKeycloak.issuer,
			ClientID:     "eudi-registrar",
			ClientSecret: "mock-keycloak-secret",
			RedirectURI:  "http://localhost:8080/oidc/keycloak/callback",
		},
		"google": {
			Enabled:     true,
			Name:        "Google",
			Issuer:      mockGoogle.issuer,
			ClientID:    "mock-google-client-id",
			RedirectURI: "http://localhost:8080/oidc/google/callback",
			AllowedHd:   []string{"partner.example"},
		},
	}

	servers := map[string]*mockOIDCServer{
		"entraid":  mockEntra,
		"keycloak": mockKeycloak,
		"google":   mockGoogle,
	}

	svc := NewService(repo, cfg, http.DefaultClient)
	return svc, repo, cfg, servers
}

func TestOIDC_EndToEnd_Flows(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()

	t.Run("1. Entra ID link OK (single tenant, invited -> active)", func(t *testing.T) {
		entraServer := servers["entraid"]
		now := time.Now().Unix()

		idToken := entraServer.signClaims(t, map[string]any{
			"iss":                entraServer.issuer,
			"sub":                "entra-sub-op-1",
			"aud":                cfg.OIDC.Providers["entraid"].ClientID,
			"exp":                now + 3600,
			"iat":                now,
			"nonce":              "test-nonce-1",
			"tid":                "00000000-0000-4000-8000-000000000001",
			"preferred_username": "op@example.org",
			"email":              "op@example.org",
		})
		entraServer.tokenResp = &TokenResponse{
			IDToken:     idToken,
			AccessToken: "mock-access-token",
		}

		// Step A: Initiate Login
		loginReq := httptest.NewRequest(http.MethodGet, "/oidc/entraid/login", nil)
		loginRec := httptest.NewRecorder()
		svc.HandleLogin(loginRec, loginReq)

		if loginRec.Code != http.StatusFound {
			t.Fatalf("expected 302 Found, got %d", loginRec.Code)
		}

		// Extract flow cookie
		var flowCookie *http.Cookie
		for _, c := range loginRec.Result().Cookies() {
			if c.Name == FlowCookiePrefix+"entraid" {
				flowCookie = c
				break
			}
		}
		if flowCookie == nil {
			t.Fatal("missing flow cookie")
		}

		// Step B: Callback
		redirectURL, _ := url.Parse(loginRec.Header().Get("Location"))
		authQuery := redirectURL.Query()
		state := authQuery.Get("state")

		// Overwrite flow cookie in request with fixed nonce for mock
		var flow FlowState
		rawFlow, _ := base64.RawURLEncoding.DecodeString(strings.SplitN(flowCookie.Value, ".", 2)[0])
		_ = json.Unmarshal(rawFlow, &flow)
		flow.Nonce = "test-nonce-1"
		fixedFlowBytes, _ := json.Marshal(flow)
		flowCookie.Value = testSignedFlow(t, svc, fixedFlowBytes)

		cbReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/oidc/entraid/callback?code=mock-code&state=%s", state), nil)
		cbReq.AddCookie(flowCookie)
		cbRec := httptest.NewRecorder()

		svc.HandleCallback(cbRec, cbReq)

		if cbRec.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 See Other, got %d: %s", cbRec.Code, cbRec.Body.String())
		}

		// Check session cookie
		var sessCookie *http.Cookie
		for _, c := range cbRec.Result().Cookies() {
			if c.Name == SessionCookieName {
				sessCookie = c
				break
			}
		}
		if sessCookie == nil {
			t.Fatal("missing session cookie")
		}

		// Verify user status transitioned from invited to active
		user, err := repo.GetUser("usr-op-1")
		if err != nil {
			t.Fatalf("fetching user: %v", err)
		}
		if user.Status != model.UserStatusActive {
			t.Fatalf("expected user to be active, got %s", user.Status)
		}

		// Verify identity link in DB
		linkedUser, err := repo.GetUserByIdentity("entraid", entraServer.issuer, "entra-sub-op-1")
		if err != nil || linkedUser == nil {
			t.Fatalf("identity not properly linked: %v", err)
		}
		if linkedUser.ID != "usr-op-1" {
			t.Fatalf("linked wrong user: got %s, want usr-op-1", linkedUser.ID)
		}
	})

	t.Run("2. Provider not allowed for the account", func(t *testing.T) {
		// usr-op-1 only allows "entraid"
		googleServer := servers["google"]
		now := time.Now().Unix()
		emailVerified := true

		idToken := googleServer.signClaims(t, map[string]any{
			"iss":            googleServer.issuer,
			"sub":            "google-sub-op-1",
			"aud":            cfg.OIDC.Providers["google"].ClientID,
			"exp":            now + 3600,
			"iat":            now,
			"nonce":          "nonce-unauth",
			"email":          "op@example.org",
			"email_verified": &emailVerified,
			"hd":             "partner.example",
		})
		googleServer.tokenResp = &TokenResponse{IDToken: idToken}

		// Fake flow
		flow := FlowState{
			ProviderID:   "google",
			State:        "state-unauth",
			Nonce:        "nonce-unauth",
			CodeVerifier: "verifier-unauth",
		}
		flowBytes, _ := json.Marshal(flow)
		cookie := &http.Cookie{
			Name:  FlowCookiePrefix + "google",
			Value: testSignedFlow(t, svc, flowBytes),
		}

		req := httptest.NewRequest(http.MethodGet, "/oidc/google/callback?code=mock-code&state=state-unauth", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		svc.HandleCallback(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for unauthorized provider, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "is not allowed for this account") {
			t.Fatalf("unexpected message: %s", rec.Body.String())
		}
	})

	t.Run("3. Refused if email_verified=false on Keycloak", func(t *testing.T) {
		kcServer := servers["keycloak"]
		now := time.Now().Unix()
		emailVerified := false

		idToken := kcServer.signClaims(t, map[string]any{
			"iss":            kcServer.issuer,
			"sub":            "kc-sub-unverified",
			"aud":            cfg.OIDC.Providers["keycloak"].ClientID,
			"exp":            now + 3600,
			"iat":            now,
			"nonce":          "nonce-unverified",
			"email":          "admin@example.org",
			"email_verified": &emailVerified,
		})
		kcServer.tokenResp = &TokenResponse{IDToken: idToken}

		flow := FlowState{
			ProviderID:   "keycloak",
			State:        "state-unverified",
			Nonce:        "nonce-unverified",
			CodeVerifier: "verifier-unverified",
		}
		flowBytes, _ := json.Marshal(flow)
		cookie := &http.Cookie{
			Name:  FlowCookiePrefix + "keycloak",
			Value: testSignedFlow(t, svc, flowBytes),
		}

		req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?code=mock-code&state=state-unverified", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		svc.HandleCallback(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for email_verified=false, got %d: %s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "verified") {
			t.Fatalf("the browser must get a generic message, got: %s", rec.Body.String())
		}
	})

	t.Run("4. Unknown account at login (no just-in-time provisioning)", func(t *testing.T) {
		kcServer := servers["keycloak"]
		now := time.Now().Unix()
		emailVerified := true

		idToken := kcServer.signClaims(t, map[string]any{
			"iss":            kcServer.issuer,
			"sub":            "kc-sub-unknown",
			"aud":            cfg.OIDC.Providers["keycloak"].ClientID,
			"exp":            now + 3600,
			"iat":            now,
			"nonce":          "nonce-unknown",
			"email":          "unknown@unknown.example",
			"email_verified": &emailVerified,
		})
		kcServer.tokenResp = &TokenResponse{IDToken: idToken}

		flow := FlowState{
			ProviderID:   "keycloak",
			State:        "state-unknown",
			Nonce:        "nonce-unknown",
			CodeVerifier: "verifier-unknown",
		}
		flowBytes, _ := json.Marshal(flow)
		cookie := &http.Cookie{
			Name:  FlowCookiePrefix + "keycloak",
			Value: testSignedFlow(t, svc, flowBytes),
		}

		req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?code=mock-code&state=state-unknown", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		svc.HandleCallback(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for unknown user, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "no account is registered") {
			t.Fatalf("unexpected message: %s", rec.Body.String())
		}
	})

	t.Run("5. Mix-up attack, RFC 9207 (forged iss parameter)", func(t *testing.T) {
		flow := FlowState{
			ProviderID:   "entraid",
			State:        "state-mixup",
			Nonce:        "nonce-mixup",
			CodeVerifier: "verifier-mixup",
		}
		flowBytes, _ := json.Marshal(flow)
		cookie := &http.Cookie{
			Name:  FlowCookiePrefix + "entraid",
			Value: testSignedFlow(t, svc, flowBytes),
		}

		// Attacker passes an untrusted issuer in the callback response
		req := httptest.NewRequest(http.MethodGet, "/oidc/entraid/callback?code=mock-code&state=state-mixup&iss=https://evil-idp.attacker.example", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		svc.HandleCallback(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request for mixup attack, got %d: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "Anti mix-up") {
			t.Fatalf("unexpected message: %s", rec.Body.String())
		}
	})

	t.Run("6. Two identities on one account (admin with Entra ID and Keycloak)", func(t *testing.T) {
		// The account must be invited for its first link (an active account is never linked).
		adminUser, _ := repo.GetUser("usr-admin-1")
		adminUser.Status = model.UserStatusInvited
		_ = repo.SaveUser(adminUser)

		// Link admin to Keycloak
		kcServer := servers["keycloak"]
		now := time.Now().Unix()
		emailVerified := true

		idToken := kcServer.signClaims(t, map[string]any{
			"iss":            kcServer.issuer,
			"sub":            "kc-sub-admin-1",
			"aud":            cfg.OIDC.Providers["keycloak"].ClientID,
			"exp":            now + 3600,
			"iat":            now,
			"nonce":          "nonce-admin-kc",
			"email":          "admin@example.org",
			"email_verified": &emailVerified,
		})
		kcServer.tokenResp = &TokenResponse{IDToken: idToken}

		flow := FlowState{
			ProviderID:   "keycloak",
			State:        "state-admin-kc",
			Nonce:        "nonce-admin-kc",
			CodeVerifier: "verifier-admin-kc",
		}
		flowBytes, _ := json.Marshal(flow)
		cookie := &http.Cookie{
			Name:  FlowCookiePrefix + "keycloak",
			Value: testSignedFlow(t, svc, flowBytes),
		}

		req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?code=mock-code&state=state-admin-kc", nil)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()

		svc.HandleCallback(rec, req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 See Other, got %d: %s", rec.Code, rec.Body.String())
		}

		// Verify admin is linked to Keycloak
		u, err := repo.GetUserByIdentity("keycloak", kcServer.issuer, "kc-sub-admin-1")
		if err != nil || u == nil || u.ID != "usr-admin-1" {
			t.Fatalf("failed linking second identity: %v", err)
		}

		// Also link admin to Entra ID
		entraServer := servers["entraid"]
		idTokenEntra := entraServer.signClaims(t, map[string]any{
			"iss":                entraServer.issuer,
			"sub":                "entra-sub-admin-1",
			"aud":                cfg.OIDC.Providers["entraid"].ClientID,
			"exp":                now + 3600,
			"iat":                now,
			"nonce":              "nonce-admin-entra",
			"tid":                "00000000-0000-4000-8000-000000000001",
			"preferred_username": "admin@example.org",
			"email":              "admin@example.org",
		})
		entraServer.tokenResp = &TokenResponse{IDToken: idTokenEntra}

		flowEntra := FlowState{
			ProviderID:   "entraid",
			State:        "state-admin-entra",
			Nonce:        "nonce-admin-entra",
			CodeVerifier: "verifier-admin-entra",
		}
		flowEntraBytes, _ := json.Marshal(flowEntra)
		cookieEntra := &http.Cookie{
			Name:  FlowCookiePrefix + "entraid",
			Value: testSignedFlow(t, svc, flowEntraBytes),
		}

		reqEntra := httptest.NewRequest(http.MethodGet, "/oidc/entraid/callback?code=mock-code&state=state-admin-entra", nil)
		reqEntra.AddCookie(cookieEntra)
		recEntra := httptest.NewRecorder()

		svc.HandleCallback(recEntra, reqEntra)
		// The account is now active: a second identity must NOT be linked silently.
		if recEntra.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for a new identity on an active account, got %d: %s", recEntra.Code, recEntra.Body.String())
		}
		if uEntra, _ := repo.GetUserByIdentity("entraid", entraServer.issuer, "entra-sub-admin-1"); uEntra != nil {
			t.Fatal("identity must not have been linked to the active account")
		}
		uKC, _ := repo.GetUserByIdentity("keycloak", kcServer.issuer, "kc-sub-admin-1")
		if uKC == nil || uKC.ID != "usr-admin-1" {
			t.Fatalf("expected the keycloak identity to resolve to usr-admin-1")
		}
		audits, _ := repo.ListAudit(repository.AuditFilter{})
		found := false
		for _, a := range audits {
			if a.Action == "IDENTITY_LINK_NOT_INVITED_REJECTED" {
				found = true
			}
		}
		if !found {
			t.Fatal("expected an audited IDENTITY_LINK_NOT_INVITED_REJECTED event")
		}
	})

	t.Run("7. Disabling an account invalidates the session immediately", func(t *testing.T) {
		// Create session for usr-op-1
		sess := &model.Session{
			ID:             "sess-test-to-invalidate",
			UserID:         "usr-op-1",
			CreatedAt:      time.Now().UTC(),
			ExpiresAt:      time.Now().UTC().Add(1 * time.Hour),
			LastActivityAt: time.Now().UTC(),
			IP:             "127.0.0.1",
			UserAgent:      "Go-Test",
		}
		_ = repo.SaveSession(sess)

		// Test middleware before deactivation
		handlerExecuted := false
		dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := auth.UserFromContext(r.Context())
			if u != nil && u.ID == "usr-op-1" {
				handlerExecuted = true
			}
		})

		req := httptest.NewRequest(http.MethodGet, "/declarant", nil)
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sess.ID})
		rec := httptest.NewRecorder()

		svc.SessionMiddleware(dummyHandler).ServeHTTP(rec, req)
		if !handlerExecuted {
			t.Fatal("expected session middleware to authenticate active user")
		}

		// Now deactivate usr-op-1
		userOp, _ := repo.GetUser("usr-op-1")
		userOp.Status = model.UserStatusDisabled
		_ = repo.SaveUser(userOp)
		_ = repo.DeleteUserSessions(userOp.ID)

		// Re-test middleware after deactivation
		handlerExecuted = false
		dummyHandlerAfter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := auth.UserFromContext(r.Context())
			if u != nil {
				handlerExecuted = true
			}
		})

		req2 := httptest.NewRequest(http.MethodGet, "/declarant", nil)
		req2.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sess.ID})
		rec2 := httptest.NewRecorder()

		svc.SessionMiddleware(dummyHandlerAfter).ServeHTTP(rec2, req2)
		if handlerExecuted {
			t.Fatal("expected disabled user to NOT be authenticated by session middleware")
		}
	})

	t.Run("8. Declarant limited to their own WRPs", func(t *testing.T) {
		declarant, err := repo.GetUser("usr-dec-1")
		if err != nil {
			t.Fatalf("fetching declarant: %v", err)
		}

		if !auth.CanAccessWRP(declarant, "WRP-FR-123") {
			t.Fatal("expected declarant to access assigned WRP-FR-123")
		}
		if auth.CanAccessWRP(declarant, "WRP-FR-999") {
			t.Fatal("expected declarant to be rejected for unassigned WRP-FR-999")
		}
	})
}

// testSignedFlow re-signs a JSON flow like HandleLogin does; CreatedAt defaults to now.
func testSignedFlow(t *testing.T, svc *Service, flowJSON []byte) string {
	t.Helper()
	var flow FlowState
	if err := json.Unmarshal(flowJSON, &flow); err != nil {
		t.Fatalf("decoding flow: %v", err)
	}
	if flow.CreatedAt.IsZero() {
		flow.CreatedAt = time.Now().UTC()
	}
	v, err := svc.encodeFlowCookie(flow)
	if err != nil {
		t.Fatalf("encoding flow: %v", err)
	}
	return v
}
