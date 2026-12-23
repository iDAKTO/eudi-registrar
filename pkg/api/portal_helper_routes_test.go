// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// The helper routes that only the pages of the portal call are refused to an API key and to a
// bearer token, like the pages themselves; a session cookie still opens them.
func TestPortal_HelperRoutesRefuseBearerCredentials(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	if err := repo.SaveUser(&model.User{ID: "usr-d", Username: "decl1", Email: "decl1@example.org", Role: model.RoleDeclarant, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	key, _, err := auth.CreateAPIKey(repo, "decl1", "ci", "test", 30)
	if err != nil {
		t.Fatal(err)
	}
	mockToken, _, err := authSvc.Authenticate("decl1")
	if err != nil {
		t.Fatal(err)
	}
	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatal(err)
	}
	uiHandler.SetAuthService(authSvc)
	router := api.NewRouter(api.NewAPIHandler(repo, nil, "http://localhost:8080"), authSvc, uiHandler)

	paths := []string{"/api/v1/ui/identifier-check?country=FR&type=SIREN&value=123456789", "/api/catalog/attestations"}
	for _, path := range paths {
		for name, bearer := range map[string]string{"API key": key, "mock bearer token": mockToken} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Authorization", "Bearer "+bearer)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s with %s: HTTP %d, want 403", path, name, w.Code)
			}
		}
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: "session_token", Value: mockToken})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code == http.StatusForbidden || w.Code == http.StatusUnauthorized {
			t.Errorf("%s with a session cookie: HTTP %d, want it opened", path, w.Code)
		}
	}
}
