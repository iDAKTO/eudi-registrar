// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestSanitizeTarget(t *testing.T) {
	cases := map[string]string{
		"/declarant/requests":            "/declarant/requests",
		"/a?b=c#d":                       "/a?b=c#d",
		"//evil.example":                 "/declarant",
		"/\\evil.example":                "/declarant",
		"/a\\b":                          "/declarant",
		"https://evil.example":           "/declarant",
		"evil.example":                   "/declarant",
		"/\tevil.example":                "/declarant",
		"/a\rb":                          "/declarant",
		"/a\nb":                          "/declarant",
		"/a\x00b":                        "/declarant",
		"/\n/evil.example":               "/declarant",
		"":                               "/declarant",
		"/%0d%0aLocation: evil":          "/%0d%0aLocation: evil", // encoded, harmless in a Location header
		"/..//evil.example":              "/..//evil.example",     // still a local path
		"/x" + strings.Repeat("a", 3000): "/declarant",
	}
	for in, want := range cases {
		if got := sanitizeTarget(in); got != want {
			t.Errorf("sanitizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLogin_RejectsOpenRedirectTarget(t *testing.T) {
	svc, _, _, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()

	req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/login?target="+url.QueryEscape("/\\evil.example"), nil)
	rec := httptest.NewRecorder()
	svc.HandleLogin(rec, req)

	for _, c := range rec.Result().Cookies() {
		if c.Name == FlowCookiePrefix+"keycloak" {
			flow, err := svc.decodeFlowCookie(c.Value)
			if err != nil {
				t.Fatal(err)
			}
			if flow.TargetURL != "/declarant" {
				t.Fatalf("target = %q, want /declarant", flow.TargetURL)
			}
			return
		}
	}
	t.Fatal("missing flow cookie")
}

// callbackWithFlow runs a Keycloak callback for a valid token with the given flow cookie value.
func callbackWithFlow(t *testing.T, svc *Service, servers map[string]*mockOIDCServer, cfg *config.Config, cookieValue string) *httptest.ResponseRecorder {
	t.Helper()
	kc := servers["keycloak"]
	now := time.Now().Unix()
	verified := true
	kc.tokenResp = &TokenResponse{IDToken: kc.signClaims(t, map[string]any{
		"iss": kc.issuer, "sub": "kc-sub-flow", "aud": cfg.OIDC.Providers["keycloak"].ClientID,
		"exp": now + 3600, "iat": now, "nonce": "n", "email": "declarant@partner.example", "email_verified": &verified,
	})}
	req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?code=c&state=s", nil)
	req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: cookieValue})
	rec := httptest.NewRecorder()
	svc.HandleCallback(rec, req)
	return rec
}

func TestCallback_FlowCookieIntegrity(t *testing.T) {
	svc, _, cfg, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()
	base := FlowState{ProviderID: "keycloak", State: "s", Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()}

	t.Run("signed fresh flow is accepted and an unsafe target falls back", func(t *testing.T) {
		f := base
		f.TargetURL = "https://evil.example/"
		v, _ := svc.encodeFlowCookie(f)
		rec := callbackWithFlow(t, svc, servers, cfg, v)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/declarant" {
			t.Fatalf("got %d Location=%q: %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
		}
	})

	t.Run("unsigned legacy cookie is rejected", func(t *testing.T) {
		raw, _ := json.Marshal(base)
		rec := callbackWithFlow(t, svc, servers, cfg, base64.RawURLEncoding.EncodeToString(raw))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d", rec.Code)
		}
	})

	t.Run("tampered payload is rejected", func(t *testing.T) {
		f := base
		f.TargetURL = "/x"
		v, _ := svc.encodeFlowCookie(f)
		_, sig, _ := strings.Cut(v, ".")
		f.TargetURL = "/y"
		raw, _ := json.Marshal(f)
		rec := callbackWithFlow(t, svc, servers, cfg, base64.RawURLEncoding.EncodeToString(raw)+"."+sig)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d", rec.Code)
		}
	})

	t.Run("cookie signed with another key is rejected", func(t *testing.T) {
		other := &Service{flowKey: []byte("another-key-another-key-another!")}
		v, _ := other.encodeFlowCookie(base)
		if rec := callbackWithFlow(t, svc, servers, cfg, v); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d", rec.Code)
		}
	})

	t.Run("flow older than 10 minutes is rejected", func(t *testing.T) {
		f := base
		f.CreatedAt = time.Now().UTC().Add(-11 * time.Minute)
		v, _ := svc.encodeFlowCookie(f)
		if rec := callbackWithFlow(t, svc, servers, cfg, v); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d", rec.Code)
		}
	})

	t.Run("flow of another provider is rejected", func(t *testing.T) {
		f := base
		f.ProviderID = "google"
		v, _ := svc.encodeFlowCookie(f)
		if rec := callbackWithFlow(t, svc, servers, cfg, v); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d", rec.Code)
		}
	})
}

func TestEntraID_SingleClaimForDomainAndLinking(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()
	entra := servers["entraid"]
	tenant := cfg.OIDC.Providers["entraid"].TenantID
	attempt := 0
	// callback runs an Entra ID callback for an ID token with the given claims (a sign-in state is used once).
	callback := func(claims map[string]any) *httptest.ResponseRecorder {
		attempt++
		state := fmt.Sprintf("s%d", attempt)
		now := time.Now().Unix()
		full := map[string]any{
			"iss": entra.issuer, "aud": cfg.OIDC.Providers["entraid"].ClientID,
			"exp": now + 3600, "iat": now, "nonce": "n", "tid": tenant,
		}
		for k, v := range claims {
			full[k] = v
		}
		entra.tokenResp = &TokenResponse{IDToken: entra.signClaims(t, full)}
		v, _ := svc.encodeFlowCookie(FlowState{ProviderID: "entraid", State: state, Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()})
		req := httptest.NewRequest(http.MethodGet, "/oidc/entraid/callback?code=c&state="+state, nil)
		req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "entraid", Value: v})
		rec := httptest.NewRecorder()
		svc.HandleCallback(rec, req)
		return rec
	}
	untouched := func(t *testing.T, sub string) {
		t.Helper()
		if u, _ := repo.GetUserByIdentity("entraid", entra.issuer, sub); u != nil {
			t.Fatalf("subject %q must not be linked to any account", sub)
		}
		op, _ := repo.GetUser("usr-op-1")
		if op.Status != model.UserStatusInvited || len(op.Identities) != 0 {
			t.Fatalf("the victim account must stay untouched: %+v", op)
		}
	}

	// The attacker controls a UPN in another domain and sets the unverified email claim to the victim's address.
	if rec := callback(map[string]any{"sub": "attacker", "preferred_username": "attacker@other.example", "email": "op@example.org"}); rec.Code != http.StatusForbidden {
		t.Fatalf("foreign UPN with the victim's email claim: expected 403, got %d", rec.Code)
	}
	untouched(t, "attacker")

	// No UPN at all: the email claim, which Entra does not verify, is never a fallback.
	if rec := callback(map[string]any{"sub": "no-upn", "email": "op@example.org"}); rec.Code != http.StatusForbidden {
		t.Fatalf("email claim without a UPN: expected 403, got %d", rec.Code)
	}
	untouched(t, "no-upn")

	// The UPN decides the account, whatever the email claim says.
	rec := callback(map[string]any{"sub": "real-op", "preferred_username": "op@example.org", "email": "other@example.org"})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("matching UPN: expected 303, got %d: %s", rec.Code, rec.Body.String())
	}
	u, err := repo.GetUserByIdentity("entraid", entra.issuer, "real-op")
	if err != nil || u == nil || u.ID != "usr-op-1" {
		t.Fatalf("the identity must be linked to the account of the UPN, got %+v (%v)", u, err)
	}

	// The claims the checks use.
	if got := (&IDTokenClaims{PreferredUsername: "a@example.org", Email: "b@other.example"}).EntraAddress(); got != "a@example.org" {
		t.Fatalf("EntraAddress must be the UPN, got %q", got)
	}
	if got := (&IDTokenClaims{Email: "b@other.example"}).EntraAddress(); got != "" {
		t.Fatalf("EntraAddress must not fall back to the email claim, got %q", got)
	}
}

func TestUnknownProviderRequiresVerifiedEmail(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()
	kc := servers["keycloak"]
	cfg.OIDC.Providers["custom"] = &config.OIDCProviderConfig{
		Enabled: true, Issuer: kc.issuer, ClientID: "eudi-registrar", ClientSecret: "x",
		RedirectURI: "http://localhost:8080/oidc/custom/callback",
	}
	svc = NewService(repo, cfg, http.DefaultClient)
	dec, _ := repo.GetUser("usr-dec-1")
	dec.AllowedProviders = append(dec.AllowedProviders, "custom")
	_ = repo.SaveUser(dec)

	attempt := 0
	run := func(claims map[string]any) int {
		attempt++
		state := fmt.Sprintf("s%d", attempt) // a sign-in state is used once
		now := time.Now().Unix()
		claims["iss"], claims["sub"], claims["aud"] = kc.issuer, "custom-sub", "eudi-registrar"
		claims["exp"], claims["iat"], claims["nonce"] = now+3600, now, "n"
		claims["email"] = "declarant@partner.example"
		kc.tokenResp = &TokenResponse{IDToken: kc.signClaims(t, claims)}
		v, _ := svc.encodeFlowCookie(FlowState{ProviderID: "custom", State: state, Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()})
		req := httptest.NewRequest(http.MethodGet, "/oidc/custom/callback?code=c&state="+state, nil)
		req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "custom", Value: v})
		rec := httptest.NewRecorder()
		svc.HandleCallback(rec, req)
		return rec.Code
	}
	if code := run(map[string]any{}); code != http.StatusForbidden {
		t.Fatalf("missing email_verified: expected 403, got %d", code)
	}
	if code := run(map[string]any{"email_verified": false}); code != http.StatusForbidden {
		t.Fatalf("email_verified=false: expected 403, got %d", code)
	}
	if code := run(map[string]any{"email_verified": true}); code != http.StatusSeeOther {
		t.Fatalf("email_verified=true: expected 303, got %d", code)
	}
}

func TestCallback_ErrorParamsAreCappedAndGeneric(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()
	q := url.Values{}
	q.Set("error", "bad\nerror"+strings.Repeat("e", 500))
	q.Set("error_description", "line1\r\nFORGED"+strings.Repeat("d", 500))
	// A known sign-in state: signed flow cookie of this provider, equal to the state parameter.
	q.Set("state", "s")
	v, _ := svc.encodeFlowCookie(FlowState{ProviderID: "keycloak", State: "s", Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()})
	req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: v})
	rec := httptest.NewRecorder()
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	svc.HandleCallback(rec, req)

	if strings.Contains(rec.Body.String(), "FORGED") {
		t.Fatalf("attacker text must not be reflected: %s", rec.Body.String())
	}
	// A failure before an identity is established is logged (bounded, one clean line), not audited.
	if entries, _ := repo.ListAudit(repository.AuditFilter{}); len(entries) != 0 {
		t.Fatalf("expected no audit entry, got %d", len(entries))
	}
	line := strings.TrimSpace(logged.String())
	if !strings.Contains(line, "OIDC_AUTH_ERROR_RETURNED") || strings.Count(line, "\n") != 0 {
		t.Fatalf("expected one log line, got %q", line)
	}
	if len([]rune(line)) > 3*maxLoggedValueLen {
		t.Fatalf("log line not bounded: %d characters", len([]rune(line)))
	}
}

func TestCallback_TokenFailuresReturnGenericMessage(t *testing.T) {
	svc, _, _, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()
	servers["keycloak"].tokenResp = nil // token endpoint answers 500
	v, _ := svc.encodeFlowCookie(FlowState{ProviderID: "keycloak", State: "s", Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()})
	req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?code=c&state=s", nil)
	req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: v})
	rec := httptest.NewRecorder()
	svc.HandleCallback(rec, req)
	if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), servers["keycloak"].issuer) || strings.Contains(rec.Body.String(), "no token configured") {
		t.Fatalf("expected a generic 401, got %d: %s", rec.Code, rec.Body.String())
	}

	// Token validation failure (not a token). A sign-in state is used once: new flow.
	servers["keycloak"].tokenResp = &TokenResponse{IDToken: "not-a-jwt"}
	v, _ = svc.encodeFlowCookie(FlowState{ProviderID: "keycloak", State: "s2", Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?code=c&state=s2", nil)
	req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: v})
	svc.HandleCallback(rec, req)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "jwt") || strings.Contains(rec.Body.String(), "parsing") {
		t.Fatalf("expected a generic 403, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSessionMiddleware_RefreshesLastActivity(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()
	now := time.Now().UTC()
	mk := func(id string, last time.Time) {
		_ = repo.SaveSession(&model.Session{ID: id, UserID: "usr-admin-1", CreatedAt: now.Add(-time.Hour),
			ExpiresAt: now.Add(time.Hour), LastActivityAt: last})
	}
	hit := func(id string) {
		req := httptest.NewRequest(http.MethodGet, "/declarant", nil)
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: id})
		svc.SessionMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(httptest.NewRecorder(), req)
	}

	last := now.Add(-20 * time.Minute)
	mk("stale", last)
	hit("stale")
	s, _ := repo.GetSession("stale")
	if !s.LastActivityAt.After(now.Add(-time.Minute)) {
		t.Fatalf("last activity not refreshed: %v", s.LastActivityAt)
	}

	recent := now.Add(-10 * time.Second)
	mk("recent", recent)
	hit("recent")
	s, _ = repo.GetSession("recent")
	if !s.LastActivityAt.Equal(recent) {
		t.Fatal("last activity must not be written more than once per minute")
	}

	// Keeps alive across the idle window: 25 min idle is refreshed, then 25 min later again fine.
	mk("idle", now.Add(-31*time.Minute))
	hit("idle")
	if _, err := repo.GetSession("idle"); err == nil {
		t.Fatal("an idle session must be deleted")
	}
}

func TestGetClientIP_ForwardedHeaderOnlyFromAProxy(t *testing.T) {
	for _, tc := range []struct {
		name, remote, xff, want string
	}{
		{"direct connection ignores the header", "203.0.113.7:4711", "198.51.100.1", "203.0.113.7"},
		{"direct connection without header", "203.0.113.7:4711", "", "203.0.113.7"},
		{"proxy on a private address: value it appended", "10.0.0.5:4711", "198.51.100.1", "198.51.100.1"},
		{"proxy: the caller-chosen first value is not used", "10.0.0.5:4711", "1.2.3.4, 198.51.100.1", "198.51.100.1"},
		{"loopback proxy", "127.0.0.1:4711", "198.51.100.1", "198.51.100.1"},
		{"proxy without header", "10.0.0.5:4711", "", "10.0.0.5"},
		{"proxy with a value that is not an address", "10.0.0.5:4711", "<script>", "10.0.0.5"},
		{"IPv6 connection", "[2001:db8::1]:4711", "198.51.100.1", "2001:db8::1"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.remote
		if tc.xff != "" {
			req.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := getClientIP(req); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Over HTTPS the sign-in flow cookie carries the "__Host-" prefix (Secure, Path=/, no Domain) and
// the callback reads and clears that cookie; over plain HTTP (development) the name is unchanged.
func TestFlowCookie_HostPrefixOverHTTPS(t *testing.T) {
	svc, _, cfg, servers := setupTestOIDCEnv(t)
	defer func() {
		for _, s := range servers {
			s.server.Close()
		}
	}()
	t.Cleanup(func(orig string) func() { return func() { cfg.Server.PublicURL = orig } }(cfg.Server.PublicURL))
	for _, tc := range []struct {
		url, name, path string
		secure          bool
	}{
		{"https://registrar.example", "__Host-oidc_flow_keycloak", "/", true},
		{"http://localhost:8080", "oidc_flow_keycloak", "/oidc/", false},
	} {
		cfg.Server.PublicURL = tc.url
		rec := httptest.NewRecorder()
		svc.HandleLogin(rec, httptest.NewRequest(http.MethodGet, "/oidc/keycloak/login", nil))
		var flow *http.Cookie
		for _, c := range rec.Result().Cookies() {
			if strings.Contains(c.Name, "oidc_flow_") {
				flow = c
			}
		}
		if flow == nil || flow.Name != tc.name || flow.Path != tc.path || flow.Secure != tc.secure || flow.Domain != "" {
			t.Fatalf("%s: flow cookie = %+v, want name %q path %q secure %v", tc.url, flow, tc.name, tc.path, tc.secure)
		}
		// The callback finds and clears it under the same name.
		req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?code=c&state=s", nil)
		req.AddCookie(&http.Cookie{Name: tc.name, Value: flow.Value})
		rec = httptest.NewRecorder()
		svc.HandleCallback(rec, req)
		cleared := false
		for _, c := range rec.Result().Cookies() {
			if c.Name == tc.name && c.MaxAge < 0 && c.Path == tc.path {
				cleared = true
			}
		}
		if !cleared {
			t.Fatalf("%s: the callback did not clear the flow cookie %q", tc.url, tc.name)
		}
	}
}
