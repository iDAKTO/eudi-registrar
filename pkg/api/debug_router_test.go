// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func TestRouter_DebugTools_Gating(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}

	t.Run("Router 404 when DebugEnabled is false", func(t *testing.T) {
		uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
		if err != nil {
			t.Fatalf("NewUIHandler: %v", err)
		}
		uiHandler.SetAuthService(authSvc)
		uiHandler.SetDebug(false, "dev")

		router := api.NewRouter(handler, authSvc, uiHandler)

		req := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
		req = req.WithContext(context.WithValue(req.Context(), auth.UserContextKey, admin))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 from router when debug is disabled, got %d", w.Code)
		}
	})

	t.Run("Router 200 when DebugEnabled is true", func(t *testing.T) {
		uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
		if err != nil {
			t.Fatalf("NewUIHandler: %v", err)
		}
		uiHandler.SetAuthService(authSvc)
		uiHandler.SetDebug(true, "dev")

		router := api.NewRouter(handler, authSvc, uiHandler)

		req := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
		req = req.WithContext(context.WithValue(req.Context(), auth.UserContextKey, admin))
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected 200 from router when debug is enabled for admin, got %d", w.Code)
		}
	})
}
