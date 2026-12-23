// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// A bearer credential (API key, mock bearer token) opens the JSON API but not the portal: the
// portal needs a session, and a CSRF token the caller chose never replaces the session's one.
func TestPortal_RefusesBearerCredentials(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	admin := &model.User{ID: "usr-admin", Username: "admin1", Email: "admin1@example.org", Role: model.RoleAdmin, Status: model.UserStatusActive}
	if err := repo.SaveUser(admin); err != nil {
		t.Fatalf("SaveUser: %v", err)
	}
	key, _, err := auth.CreateAPIKey(repo, "admin1", "ci", "test", 30)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	mockToken, _, err := authSvc.Authenticate("admin1")
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	uiHandler.SetAuthService(authSvc)
	router := api.NewRouter(api.NewAPIHandler(repo, nil, "http://localhost:8080"), authSvc, uiHandler)

	invite := func(configure func(*http.Request)) *httptest.ResponseRecorder {
		form := url.Values{"email": {"new-admin@example.org"}, "role": {"admin"}, "providers": {"keycloak"}, "csrf_token": {"aaaa"}}
		req := httptest.NewRequest(http.MethodPost, "/admin/accounts/invite", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "aaaa"})
		configure(req)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	created := func() bool { u, _ := repo.GetUserByEmail("new-admin@example.org"); return u != nil }

	for name, bearer := range map[string]string{"API key": key, "mock bearer token": mockToken} {
		w := invite(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+bearer) })
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s with a forged double-submit token: HTTP %d, want 403", name, w.Code)
		}
		if created() {
			t.Fatalf("%s: the account was created", name)
		}
		req := httptest.NewRequest(http.MethodGet, "/admin/accounts", nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		w = httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s on GET /admin/accounts: HTTP %d, want 403", name, w.Code)
		}
	}

	// The same key still works on the JSON API.
	req := httptest.NewRequest(http.MethodGet, "/api/requests/unknown/mandate", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
		t.Fatalf("JSON API with the key: HTTP %d, want the key accepted", w.Code)
	}

	// A session cookie with its own CSRF token still works.
	form := url.Values{"email": {"new-admin@example.org"}, "role": {"admin"}, "providers": {"keycloak"}, "csrf_token": {authSvc.GenerateCSRFToken(mockToken)}}
	req = httptest.NewRequest(http.MethodPost, "/admin/accounts/invite", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session_token", Value: mockToken})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("session invite: HTTP %d, want 303 (%s)", w.Code, w.Body.String())
	}
	if !created() {
		t.Fatalf("the session invite created nothing")
	}
}
