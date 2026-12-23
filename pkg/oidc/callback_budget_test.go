// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// captureLog collects the application log for the length of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(log.Writer()) })
	return &buf
}

func junkCallback(svc *Service, i int) {
	req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?state=junk-"+strconv.Itoa(i)+"&code=c", nil)
	svc.HandleCallback(httptest.NewRecorder(), req)
}

// Requests that carry no valid sign-in state have a budget of their own: however many arrive, the
// line of a rejected ID token (after a valid state) is still logged.
func TestCallback_JunkRequestsDoNotSuppressTheLogLineOfARejectedToken(t *testing.T) {
	svc, _, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	buf := captureLog(t)

	for i := 0; i < 5*maxAnonymousLogPerMinute; i++ {
		junkCallback(svc, i)
	}
	// An ID token for another audience: rejected after a valid state.
	keycloakToken(t, servers, "another-client", "sub-x", map[string]any{"email": "x@example.org"})
	_ = cfg
	if rec := callbackWithState(svc, "keycloak", "good-state", "code=c"); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if !strings.Contains(buf.String(), "OIDC_ID_TOKEN_REJECTED") {
		t.Fatalf("the rejection of the ID token was not logged after junk requests:\n%s", buf.String())
	}
	if n := strings.Count(buf.String(), "OIDC_CALLBACK_WITHOUT_FLOW") + strings.Count(buf.String(), "OIDC_FLOW_REJECTED"); n > maxAnonymousLogPerMinute {
		t.Fatalf("junk requests logged %d lines, more than their budget of %d", n, maxAnonymousLogPerMinute)
	}
}

// A mix-up attempt with a valid state is an event that matters: the junk of anonymous requests
// does not hide it; without a valid state it draws on the budget of anonymous requests.
func TestCallback_MixUpWithAValidStateKeepsItsLine(t *testing.T) {
	svc, _, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	buf := captureLog(t)
	for i := 0; i < 3*maxAnonymousLogPerMinute; i++ {
		junkCallback(svc, i)
	}
	if rec := callbackWithState(svc, "keycloak", "mix", "code=c&iss=https://evil.example"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
	if !strings.Contains(buf.String(), "OIDC_MIXUP_ATTACK_DETECTED") {
		t.Fatalf("the mix-up attempt was not logged:\n%s", buf.String())
	}
}

// Every class of refusal of the callback is counted in the summary row, so that none happens
// without a trace.
func TestCallback_EveryClassOfRefusalIsCountedInTheSummary(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	captureLog(t)
	clientID := cfg.OIDC.Providers["keycloak"].ClientID

	// No flow cookie, a forged cookie, a replayed state.
	svc.HandleCallback(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?state=s", nil))
	forged := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?state=s", nil)
	forged.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: "forged.value"})
	svc.HandleCallback(httptest.NewRecorder(), forged)
	keycloakToken(t, servers, "another-client", "sub-1", map[string]any{"email": "a@example.org"})
	callbackWithState(svc, "keycloak", "replayed", "code=c")
	callbackWithState(svc, "keycloak", "replayed", "code=c")
	// Provider error, mix-up, missing code, rejected ID token, unknown provider.
	callbackWithState(svc, "keycloak", "e1", "error=access_denied")
	callbackWithState(svc, "keycloak", "e2", "code=c&iss=https://evil.example")
	callbackWithState(svc, "keycloak", "e3", "")
	svc.HandleCallback(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/oidc/nowhere/callback?state=s", nil))
	// An identity with no account.
	keycloakToken(t, servers, clientID, "stranger", map[string]any{"email": "stranger@example.org"})
	callbackWithState(svc, "keycloak", "e4", "code=c")

	svc.refusalSummary.flushNow()
	entries, _ := repo.ListAudit(repository.AuditFilter{Action: "OIDC_SIGNIN_REFUSED_SUMMARY"})
	if len(entries) != 1 {
		t.Fatalf("expected one summary row, got %d", len(entries))
	}
	for _, class := range []string{
		"OIDC_CALLBACK_WITHOUT_FLOW", "OIDC_FLOW_REJECTED", "OIDC_FLOW_REPLAYED", "OIDC_AUTH_ERROR_RETURNED",
		"OIDC_MIXUP_ATTACK_DETECTED", "OIDC_CODE_MISSING", "OIDC_ID_TOKEN_REJECTED", "OIDC_UNKNOWN_PROVIDER",
		"UNKNOWN_ACCOUNT_LOGIN_REJECTED",
	} {
		if entries[0].Details[class] == "" {
			t.Errorf("class %s is missing from the summary row: %v", class, entries[0].Details)
		}
	}
}

// A refused sign-in tied to an account keeps, in the row of the window, a bounded sample of the
// distinct identities and addresses that tried, not only the first.
func TestRefusedAccount_KeepsABoundedSampleOfTheDistinctAttempts(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	captureLog(t)
	if err := repo.SaveUser(&model.User{ID: "usr-act", Username: "act@example.org", Email: "act@example.org", Role: model.RoleDeclarant, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	clientID := cfg.OIDC.Providers["keycloak"].ClientID
	for i := 0; i < 12; i++ {
		keycloakToken(t, servers, clientID, "sub-"+strconv.Itoa(i), map[string]any{"email": "act@example.org"})
		callbackWithState(svc, "keycloak", "s-"+strconv.Itoa(i), "code=c")
	}
	svc.refusalSummary.flushNow()
	entries, _ := repo.ListAudit(repository.AuditFilter{Action: "OIDC_SIGNIN_REFUSED_SUMMARY"})
	if len(entries) != 1 {
		t.Fatalf("expected one summary row, got %d", len(entries))
	}
	var sample []string
	for k, v := range entries[0].Details {
		if strings.HasPrefix(k, "sample_IDENTITY_LINK_NOT_INVITED_REJECTED_") {
			sample = append(sample, v)
		}
	}
	if len(sample) != maxRefusalSamples {
		t.Fatalf("the sample holds %d attempts, want %d (bounded): %q", len(sample), maxRefusalSamples, sample)
	}
	joined := strings.Join(sample, "|")
	if !strings.Contains(joined, "sub=sub-1 ") || !strings.Contains(joined, "email=act@example.org") || !strings.Contains(joined, "ip=") {
		t.Errorf("the sample lacks later identities, the address or the client address: %q", sample)
	}
	// The row of the account carries the sample of the attempts it left out, at the next window.
	rows, _ := repo.ListAudit(repository.AuditFilter{Action: "IDENTITY_LINK_NOT_INVITED_REJECTED"})
	if len(rows) != 1 {
		t.Fatalf("expected one account row, got %d", len(rows))
	}
}

func TestRefusalLimiter_CarriesTheSampleOfWhatItLeftOut(t *testing.T) {
	l := newRefusalLimiter(time.Minute, 4)
	t0 := time.Now()
	l.allow("a", "first", t0)
	for i := 0; i < 20; i++ {
		l.allow("a", "who-"+strconv.Itoa(i), t0.Add(time.Second))
	}
	ok, n, samples := l.allow("a", "next", t0.Add(2*time.Minute))
	if !ok || n != 20 || len(samples) != maxRefusalSamples || samples[0] != "who-0" {
		t.Fatalf("ok=%v suppressed=%d samples=%v", ok, n, samples)
	}
}

// A failed write of the summary is logged with its counts, not dropped.
type summaryFailingRepo struct{ repository.Repository }

func (summaryFailingRepo) LogAudit(*model.AuditEntry) error { return http.ErrAbortHandler }

func TestRefusalSummary_FailedWriteIsLogged(t *testing.T) {
	svc, repo, _, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	buf := captureLog(t)
	svc.repo = summaryFailingRepo{repo}
	svc.refusalSummary.add("OIDC_FLOW_REJECTED", "", time.Now())
	svc.refusalSummary.flushNow()
	if !strings.Contains(buf.String(), "summary of refused sign-ins") || !strings.Contains(buf.String(), "OIDC_FLOW_REJECTED:1") {
		t.Fatalf("the failed write was not logged:\n%s", buf.String())
	}
}

// A new sign-in ends the session the browser held before.
func TestCallback_NewSignInEndsThePreviousSession(t *testing.T) {
	svc, repo, cfg, servers := setupTestOIDCEnv(t)
	defer closeServers(servers)
	captureLog(t)
	now := time.Now().UTC()
	_ = repo.SaveSession(&model.Session{ID: "old-session", UserID: "usr-admin-1", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastActivityAt: now})
	keycloakToken(t, servers, cfg.OIDC.Providers["keycloak"].ClientID, "sub-dec", map[string]any{"email": "declarant@partner.example"})

	v, _ := svc.encodeFlowCookie(FlowState{ProviderID: "keycloak", State: "st", Nonce: "n", CodeVerifier: "v", CreatedAt: time.Now().UTC()})
	req := httptest.NewRequest(http.MethodGet, "/oidc/keycloak/callback?state=st&code=c", nil)
	req.AddCookie(&http.Cookie{Name: FlowCookiePrefix + "keycloak", Value: v})
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "old-session"})
	rec := httptest.NewRecorder()
	svc.HandleCallback(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("sign-in failed: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if s, err := repo.GetSession("old-session"); err == nil && s != nil {
		t.Fatal("the previous session of the browser is still valid")
	}
}
