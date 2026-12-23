// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func setupTestEnvironmentWithAuthMode(t *testing.T, authMode string) (http.Handler, *ui.UIHandler, *auth.Service) {
	t.Helper()
	tempDir := t.TempDir()

	usersJSON := `[
		{
			"username": "declarant_alice",
			"displayName": "Alice Dupont",
			"email": "alice.dupont@test-corp.example",
			"role": "declarant",
			"wrpIdentifiers": ["FR-SIREN-000000026"]
		},
		{
			"username": "admin_janedoe",
			"displayName": "Jane Doe",
			"email": "janedoe@example.org",
			"role": "admin",
			"wrpIdentifiers": []
		}
	]`
	if err := os.WriteFile(filepath.Join(tempDir, "users.json"), []byte(usersJSON), 0644); err != nil {
		t.Fatalf("writing users.json: %v", err)
	}

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("creating repo: %v", err)
	}

	authSvc := auth.NewService(repo, "test-secret-key-32b-at-least-!")
	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080")
	if err != nil {
		t.Fatalf("creating UIHandler: %v", err)
	}
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetAuthMode(authMode)

	oidcCfg := &config.OIDCConfig{
		Providers: map[string]*config.OIDCProviderConfig{
			"entraid": {
				Enabled: true,
				Name:    "Example Entra ID",
			},
			"google": {
				Enabled: true,
				Name:    "Google",
			},
		},
	}
	uiHandler.SetOIDCConfig(oidcCfg, authMode)

	apiHandler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	router := api.NewRouter(apiHandler, authSvc, uiHandler)
	return router, uiHandler, authSvc
}

func extractCSRFFromLogin(router http.Handler) (*http.Cookie, string) {
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	var csrfCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
			break
		}
	}
	csrfToken := ""
	if csrfCookie != nil {
		csrfToken = csrfCookie.Value
	}
	return csrfCookie, csrfToken
}

// 1. In mode oidc: POST /login with username=<admin> and valid CSRF -> 404, no session cookie.
func TestAuthSecurity_OIDCMode_POSTLogin404(t *testing.T) {
	router, _, _ := setupTestEnvironmentWithAuthMode(t, "oidc")
	csrfCookie, csrfToken := extractCSRFFromLogin(router)

	form := url.Values{}
	form.Set("username", "admin_janedoe")
	form.Set("csrf_token", csrfToken)

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if csrfCookie != nil {
		req.AddCookie(csrfCookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 Not Found on POST /login in oidc mode, got %d", rec.Code)
	}

	for _, c := range rec.Result().Cookies() {
		if c.Name == "session_token" {
			t.Fatalf("security violation: session_token cookie set on 404 POST /login")
		}
	}
}

// 2. In mode oidc: GET /login -> no email nor username in the rendered HTML.
func TestAuthSecurity_OIDCMode_GETLoginNoAccounts(t *testing.T) {
	router, _, _ := setupTestEnvironmentWithAuthMode(t, "oidc")

	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 on GET /login, got %d", rec.Code)
	}

	body := rec.Body.String()

	// Must NOT contain any account emails
	if strings.Contains(body, "alice.dupont@test-corp.example") {
		t.Errorf("security violation: found email alice.dupont@test-corp.example in HTML in oidc mode")
	}
	if strings.Contains(body, "janedoe@example.org") {
		t.Errorf("security violation: found email janedoe@example.org in HTML in oidc mode")
	}
	// Must NOT contain usernames
	if strings.Contains(body, "declarant_alice") {
		t.Errorf("security violation: found username declarant_alice in HTML in oidc mode")
	}
	if strings.Contains(body, "admin_janedoe") {
		t.Errorf("security violation: found username admin_janedoe in HTML in oidc mode")
	}
	// Must NOT contain local accounts section title
	if strings.Contains(body, "Comptes de développement") {
		t.Errorf("security violation: found 'Development accounts' in HTML in oidc mode")
	}

	// Must contain OIDC info and providers
	if !strings.Contains(body, "Secure OIDC authentication") {
		t.Errorf("expected 'Secure OIDC authentication' alert in oidc mode")
	}
	if !strings.Contains(body, "Example Entra ID") || !strings.Contains(body, "Google") {
		t.Errorf("expected OIDC provider buttons in HTML in oidc mode")
	}
}

// 3. Defense in depth: HandleLogin itself rejects POST with 403 Forbidden when AuthMode is not mock.
func TestAuthSecurity_DefenseInDepth_HandleLoginDirect403(t *testing.T) {
	_, uiHandler, _ := setupTestEnvironmentWithAuthMode(t, "oidc")

	// Even if someone bypasses router matching and invokes HandleLogin directly
	form := url.Values{}
	form.Set("username", "admin_janedoe")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	uiHandler.HandleLogin(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 Forbidden from HandleLogin direct call in oidc mode, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Local sign-in disabled") {
		t.Fatalf("expected 'Local sign-in disabled', got %q", rec.Body.String())
	}
}

// 4. In mock mode: local login works as expected on development environment.
func TestAuthSecurity_MockMode_AllowsLocalLogin(t *testing.T) {
	router, _, _ := setupTestEnvironmentWithAuthMode(t, "mock")
	csrfCookie, csrfToken := extractCSRFFromLogin(router)

	form := url.Values{}
	form.Set("username", "admin_janedoe")
	form.Set("csrf_token", csrfToken)

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if csrfCookie != nil {
		req.AddCookie(csrfCookie)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected HTTP 303 on valid mock login, got %d", rec.Code)
	}

	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "session_token" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		t.Fatalf("expected session_token cookie on mock login")
	}
}
