// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/oidc"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// The signed tokens of the mock sign-in are a development facility. A registrar that
// signs users in with OIDC must not accept them, as a bearer token or as a cookie.
func TestRouter_MockTokensRefusedWithOIDCSignIn(t *testing.T) {
	const secret = "test-kek-secret-must-be-32-bytes!"
	build := func(t *testing.T, mode string) (http.Handler, string) {
		t.Helper()
		repo, err := repository.NewFileRepository(t.TempDir())
		if err != nil {
			t.Fatalf("NewFileRepository: %v", err)
		}
		if err := repo.SaveUser(&model.User{ID: "usr-oscar", Username: "oscar", Role: model.RoleOperator, Status: model.UserStatusActive}); err != nil {
			t.Fatalf("SaveUser: %v", err)
		}
		authSvc := auth.NewService(repo, secret)
		token, _, err := authSvc.Authenticate("oscar")
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080")
		if err != nil {
			t.Fatalf("NewUIHandler: %v", err)
		}
		uiHandler.SetAuthMode(mode)
		uiHandler.SetAuthService(authSvc)
		cfg := config.DefaultConfig()
		cfg.Security.KEKSecret = secret
		oidcSvc := oidc.NewService(repo, cfg, nil)
		apiHandler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
		return api.NewRouter(apiHandler, authSvc, uiHandler, oidcSvc), token
	}
	status := func(router http.Handler, decorate func(*http.Request)) int {
		// An authenticated route: 401 without a recognised user, 404 for this unknown request.
		req := httptest.NewRequest(http.MethodGet, "/api/requests/req-unknown/mandate", nil)
		decorate(req)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}

	t.Run("mock sign-in", func(t *testing.T) {
		router, token := build(t, "mock")
		if code := status(router, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }); code != http.StatusNotFound {
			t.Errorf("bearer token in mock mode: HTTP %d, want 404", code)
		}
	})
	t.Run("OIDC sign-in", func(t *testing.T) {
		router, token := build(t, "oidc")
		if code := status(router, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }); code != http.StatusUnauthorized {
			t.Errorf("bearer token in OIDC mode: HTTP %d, want 401", code)
		}
		if code := status(router, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "session_token", Value: token}) }); code != http.StatusUnauthorized {
			t.Errorf("cookie in OIDC mode: HTTP %d, want 401", code)
		}
	})
}
