// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// keycloakToken makes the mock Keycloak answer the token request with a verified identity.
func keycloakToken(t *testing.T, servers map[string]*mockOIDCServer, clientID, sub string, extra map[string]any) {
	t.Helper()
	kc := servers["keycloak"]
	now := time.Now().Unix()
	claims := map[string]any{"iss": kc.issuer, "sub": sub, "aud": clientID, "exp": now + 3600, "iat": now, "nonce": "n", "email_verified": true}
	for k, v := range extra {
		claims[k] = v
	}
	kc.tokenResp = &TokenResponse{IDToken: kc.signClaims(t, claims)}
}

// Sign-ins refused for an identity with no account write no audit row of their own;
// the administrators get one summary row with the counts.
func TestRefusedUnknownIdentities_AreSummarisedNotAudited(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	keycloakToken(t, servers, cfg.OIDC.Providers["keycloak"].ClientID, "stranger", map[string]any{"email": "stranger@example.org"})

	for i := 0; i < 100; i++ {
		if rec := callbackWithState(svc, "keycloak", "flood-"+strconv.Itoa(i), "code=c"); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
	}
	if n := auditCount(t, repo, "UNKNOWN_ACCOUNT_LOGIN_REJECTED"); n != 0 {
		t.Fatalf("an unknown identity wrote %d audit rows", n)
	}
	svc.refusalSummary.flushNow()
	entries, _ := repo.ListAudit(repository.AuditFilter{Action: "OIDC_SIGNIN_REFUSED_SUMMARY"})
	if len(entries) != 1 || entries[0].Details["UNKNOWN_ACCOUNT_LOGIN_REJECTED"] != "100" {
		t.Fatalf("expected one summary row counting 100 refusals, got %+v", entries)
	}
	if _, leaked := entries[0].Details["email"]; leaked {
		t.Errorf("the summary must not carry addresses")
	}
}

// A refusal tied to an account is audited once per account and reason and window; the
// count of the others is kept.
func TestRefusedAccount_OneRowPerWindowAndTheRestIsCounted(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	// An active account with no identity: a new identity is never linked to it.
	if err := repo.SaveUser(&model.User{ID: "usr-act", Username: "act@example.org", Email: "act@example.org", Role: model.RoleDeclarant, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	keycloakToken(t, servers, cfg.OIDC.Providers["keycloak"].ClientID, "sub-act", map[string]any{"email": "act@example.org"})
	for i := 0; i < 50; i++ {
		callbackWithState(svc, "keycloak", "s-"+strconv.Itoa(i), "code=c")
	}
	if n := auditCount(t, repo, "IDENTITY_LINK_NOT_INVITED_REJECTED"); n != 1 {
		t.Fatalf("expected one audit row for 50 refusals, got %d", n)
	}
	svc.refusalSummary.flushNow()
	entries, _ := repo.ListAudit(repository.AuditFilter{Action: "OIDC_SIGNIN_REFUSED_SUMMARY"})
	if len(entries) != 1 || entries[0].Details["IDENTITY_LINK_NOT_INVITED_REJECTED"] != "50" {
		t.Fatalf("summary: %+v", entries)
	}
}

func TestRefusalLimiter(t *testing.T) {
	l := newRefusalLimiter(time.Minute, 2)
	t0 := time.Now()
	if ok, _, _ := l.allow("a", "", t0); !ok {
		t.Fatal("first event refused")
	}
	for i := 0; i < 3; i++ {
		if ok, _, _ := l.allow("a", "", t0.Add(time.Second)); ok {
			t.Fatal("event inside the window written")
		}
	}
	if ok, n, _ := l.allow("a", "", t0.Add(2*time.Minute)); !ok || n != 3 {
		t.Fatalf("after the window: ok=%v suppressed=%d, want true and 3", ok, n)
	}
	l.allow("b", "", t0.Add(2*time.Minute))
	if ok, _, _ := l.allow("c", "", t0.Add(2*time.Minute+time.Second)); ok {
		t.Fatal("the table of keys is not bounded")
	}
}

// Preferred_username is not an e-mail address for Keycloak and Google.
func TestKeycloak_PreferredUsernameIsNotAnAddress(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	// No "email" claim; the user-chosen preferred_username equals the invited address.
	keycloakToken(t, servers, cfg.OIDC.Providers["keycloak"].ClientID, "sub-x", map[string]any{"preferred_username": "declarant@partner.example"})
	rec := callbackWithState(svc, "keycloak", "s1", "code=c")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	if u, _ := repo.GetUser("usr-dec-1"); u.Status != model.UserStatusInvited || len(u.Identities) != 0 {
		t.Fatalf("the account was linked through preferred_username: %+v", u)
	}
}

// An address with a character that lower-cases to ASCII does not match the account.
func TestSignIn_NonASCIIAddressDoesNotMatch(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	keycloakToken(t, servers, cfg.OIDC.Providers["keycloak"].ClientID, "sub-k", map[string]any{"email": "declarant@partner.example\u212A"})
	if rec := callbackWithState(svc, "keycloak", "s1", "code=c"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if u, _ := repo.GetUser("usr-dec-1"); u.Status != model.UserStatusInvited {
		t.Fatalf("account linked: %+v", u)
	}
}

// The sign-in writes the status only, and only while the account is still invited.
func TestSignIn_DoesNotOverwriteAConcurrentChange(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	u := &model.User{ID: "usr-1", Username: "u1", Email: "u1@example.org", Role: model.RoleDeclarant, Status: model.UserStatusInvited}
	if err := repo.SaveUser(u); err != nil {
		t.Fatal(err)
	}
	// An administrator disables the account and changes its role after sign-in read it.
	changed := *u
	changed.Status, changed.Role = model.UserStatusDisabled, model.RoleOperator
	if err := repo.SaveUser(&changed); err != nil {
		t.Fatal(err)
	}
	ok, err := repo.ActivateInvitedUser("usr-1", time.Now())
	if err != nil || ok {
		t.Fatalf("activation of a disabled account: ok=%v err=%v", ok, err)
	}
	if got, _ := repo.GetUser("usr-1"); got.Status != model.UserStatusDisabled || got.Role != model.RoleOperator {
		t.Fatalf("the account was overwritten: %+v", got)
	}
}

// The session of an account put back to the invited state is refused and removed.
func TestSessionMiddleware_RefusesAnAccountThatIsNotActive(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	now := time.Now().UTC()
	_ = repo.SaveSession(&model.Session{ID: "sess-inv", UserID: "usr-op-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivityAt: now})
	var reached bool
	req := httptest.NewRequest(http.MethodGet, "/operator", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "sess-inv"})
	svc.SessionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	})).ServeHTTP(httptest.NewRecorder(), req)
	if !reached {
		t.Fatal("the handler was not called")
	}
	if s, err := repo.GetSession("sess-inv"); err == nil && s != nil {
		t.Fatal("the session of an invited account was kept")
	}
}

// Expired sessions are purged, at most once per interval.
func TestPurgeSessions(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	now := time.Now().UTC()
	_ = repo.SaveSession(&model.Session{ID: "old", UserID: "usr-admin-1", CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-24 * time.Hour), LastActivityAt: now.Add(-48 * time.Hour)})
	_ = repo.SaveSession(&model.Session{ID: "live", UserID: "usr-admin-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivityAt: now})
	svc.purgeSessions(now)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := repo.GetSession("old"); err != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := repo.GetSession("old"); err == nil {
		t.Fatal("the expired session was not purged")
	}
	if _, err := repo.GetSession("live"); err != nil {
		t.Fatal("a live session was purged")
	}
}

// Redirects of the identity provider endpoints are refused.
func TestProviderClientRefusesRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) }))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()
	resp, err := noRedirectClient(nil).Get(redirector.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("the redirect was followed")
	}
}

// A session that was saved for an account while it was being invited again (a sign-in in flight
// across the re-invitation) must not come back to life when the account becomes active: the
// activation of an invited account ends every session it still has, and the new session is the
// only one.
func TestSignIn_ActivationEndsTheSessionsLeftByAnEarlierSignIn(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	now := time.Now().UTC()
	stale := &model.Session{ID: "stale-session-of-the-old-holder", UserID: "usr-dec-1", CreatedAt: now, ExpiresAt: now.Add(8 * time.Hour), LastActivityAt: now}
	if err := repo.SaveSession(stale); err != nil {
		t.Fatal(err)
	}
	other := &model.Session{ID: "session-of-another-account", UserID: "usr-admin-1", CreatedAt: now, ExpiresAt: now.Add(8 * time.Hour), LastActivityAt: now}
	if err := repo.SaveSession(other); err != nil {
		t.Fatal(err)
	}
	keycloakToken(t, servers, cfg.OIDC.Providers["keycloak"].ClientID, "sub-new-holder", map[string]any{"email": "declarant@partner.example"})
	rec := callbackWithState(svc, "keycloak", "s1", "code=c")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("the invited account's first sign-in: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if u, _ := repo.GetUser("usr-dec-1"); u == nil || u.Status != model.UserStatusActive {
		t.Fatalf("the account is not active after its first sign-in: %+v", u)
	}
	if s, _ := repo.GetSession(stale.ID); s != nil {
		t.Errorf("the session of an earlier sign-in is still stored after the account was activated: the old holder's cookie would work again")
	}
	if s, _ := repo.GetSession(other.ID); s == nil {
		t.Errorf("the session of another account was ended by this activation")
	}
	var fresh int
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookieName {
			if s, _ := repo.GetSession(c.Value); s != nil && s.UserID == "usr-dec-1" {
				fresh++
			}
		}
	}
	if fresh != 1 {
		t.Errorf("the sign-in must leave exactly its own new session, found %d", fresh)
	}
}
