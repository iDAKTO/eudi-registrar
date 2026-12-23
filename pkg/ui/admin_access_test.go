// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestAdminRoutes_AccessControl_403(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	uiHandler, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)

	// Seed users
	declarant := &model.User{
		ID:       "usr-declarant",
		Username: "declarant1",
		Role:     model.RoleDeclarant,
		Status:   model.UserStatusActive,
	}
	operator := &model.User{
		ID:       "usr-operator",
		Username: "operator1",
		Role:     model.RoleOperator,
		Status:   model.UserStatusActive,
	}
	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}
	_ = repo.SaveUser(declarant)
	_ = repo.SaveUser(operator)
	_ = repo.SaveUser(admin)

	testCases := []struct {
		name         string
		user         *model.User
		targetURL    string
		expectedCode int
	}{
		{
			name:         "Unauthenticated -> redirect to /login",
			user:         nil,
			targetURL:    "/admin/accounts",
			expectedCode: http.StatusSeeOther,
		},
		{
			name:         "Declarant accessing /admin/accounts -> 403 Forbidden",
			user:         declarant,
			targetURL:    "/admin/accounts",
			expectedCode: http.StatusForbidden,
		},
		{
			name:         "Operator accessing /admin/accounts -> 403 Forbidden",
			user:         operator,
			targetURL:    "/admin/accounts",
			expectedCode: http.StatusForbidden,
		},
		{
			name:         "Admin accessing /admin/accounts -> 200 OK",
			user:         admin,
			targetURL:    "/admin/accounts",
			expectedCode: http.StatusOK,
		},
		{
			name:         "Operator accessing /admin/oidc -> 403 Forbidden",
			user:         operator,
			targetURL:    "/admin/oidc",
			expectedCode: http.StatusForbidden,
		},
		{
			name:         "Admin accessing /admin/oidc -> 200 OK",
			user:         admin,
			targetURL:    "/admin/oidc",
			expectedCode: http.StatusOK,
		},
		{
			name:         "Declarant accessing /admin/audit -> 403 Forbidden",
			user:         declarant,
			targetURL:    "/admin/audit",
			expectedCode: http.StatusForbidden,
		},
		{
			name:         "Operator accessing /admin/audit -> 200 OK (read only)",
			user:         operator,
			targetURL:    "/admin/audit",
			expectedCode: http.StatusOK,
		},
		{
			name:         "Admin accessing /admin/audit -> 200 OK",
			user:         admin,
			targetURL:    "/admin/audit",
			expectedCode: http.StatusOK,
		},
		{
			name:         "Operator accessing /admin/audit/export -> 403 Forbidden",
			user:         operator,
			targetURL:    "/admin/audit/export",
			expectedCode: http.StatusForbidden,
		},
		{
			name:         "Admin opening /admin/audit/export with a GET -> 405 (the export is a POST with a token)",
			user:         admin,
			targetURL:    "/admin/audit/export",
			expectedCode: http.StatusMethodNotAllowed,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.targetURL, nil)
			if tc.user != nil {
				ctx := context.WithValue(req.Context(), auth.UserContextKey, tc.user)
				req = req.WithContext(ctx)
			}
			w := httptest.NewRecorder()

			switch tc.targetURL {
			case "/admin/accounts":
				uiHandler.HandleAdminAccounts(w, req)
			case "/admin/oidc":
				uiHandler.HandleAdminOIDC(w, req)
			case "/admin/audit":
				uiHandler.HandleAdminAudit(w, req)
			case "/admin/audit/export":
				uiHandler.HandleAdminAuditExport(w, req)
			}

			if w.Code != tc.expectedCode {
				t.Fatalf("expected status %d, got %d", tc.expectedCode, w.Code)
			}
		})
	}
}

func TestOperator_SeparationOfDuties_SelfInstructionForbidden(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	uiHandler, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)

	// An operator who also submitted a request
	opUser := &model.User{
		ID:       "usr-op1",
		Username: "operator_and_applicant",
		Role:     model.RoleOperator,
		Status:   model.UserStatusActive,
	}
	_ = repo.SaveUser(opUser)

	reqID := "req-self-test-01"
	reqData := &model.Request{
		RequestID:   reqID,
		SubmittedBy: "operator_and_applicant", // Same user!
		Type:        model.ReqTypeCreate,
		Status:      model.ReqStatusUnderReview,
		Proposed: model.WalletRelyingParty{
			Identifier: "FR-SIREN-123456789",
			LegalName:  "Test Entity",
			Version:    1,
		},
		CreatedAt: time.Now().UTC(),
	}
	_ = repo.SaveRequest(reqData)

	// Attempt to inspect request
	req := httptest.NewRequest(http.MethodGet, "/operator/requests/"+reqID, nil)
	req.SetPathValue("id", reqID)
	ctx := context.WithValue(req.Context(), auth.UserContextKey, opUser)
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	uiHandler.HandleOperatorInstruction(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for self-instruction, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "Separation of duties") {
		t.Fatalf("expected message mentioning separation of duties, got %s", w.Body.String())
	}

	// Attempt to decide request
	form := url.Values{"action": {"ACCEPT"}, "csrf_token": {"valid-csrf-token"}}
	decReq := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/decision", strings.NewReader(form.Encode()))
	decReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	decReq.AddCookie(&http.Cookie{Name: "csrf_token", Value: "valid-csrf-token"})
	decReq.SetPathValue("id", reqID)
	decReq = decReq.WithContext(ctx)

	decW := httptest.NewRecorder()
	uiHandler.HandleOperatorDecision(decW, decReq)

	if decW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for self-decision, got %d", decW.Code)
	}
	if !strings.Contains(decW.Body.String(), "Separation of duties") {
		t.Fatalf("expected message mentioning separation of duties, got %s", decW.Body.String())
	}
}
