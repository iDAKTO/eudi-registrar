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

// The portal and the API accept a request under the same preconditions (workflow.CheckAcceptance):
// the portal also refuses to accept a creation for an organisation registered since.
func TestOperatorDecision_UsesTheSharedAcceptanceChecks(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	uiHandler, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	uiHandler.SetAuthService(auth.NewService(repo, "test-secret-32-bytes-long-key!!"))
	op := &model.User{ID: "usr-op", Username: "oscar", Role: model.RoleOperator, Status: model.UserStatusActive}
	_ = repo.SaveUser(op)

	const id = "FR-SIREN-000000125"
	if err := repo.SaveWRP(&model.WalletRelyingParty{Identifier: id, LegalName: "Registered SAS", Status: model.WRPStatusRegistered, Version: 3}); err != nil {
		t.Fatal(err)
	}
	save := func(reqID string, typ string, base int) {
		if err := repo.SaveRequest(&model.Request{
			RequestID: reqID, Type: typ, Status: model.ReqStatusUnderReview, SubmittedBy: "alice", BaseVersion: base,
			WRPIdentifier: id, Proposed: model.WalletRelyingParty{Identifier: id, LegalName: "Registered SAS"}, CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	save("req-dup", model.ReqTypeCreate, 0)
	save("req-stale", model.ReqTypeUpdateIdentity, 2)

	accept := func(reqID string) *httptest.ResponseRecorder {
		form := url.Values{"action": {"ACCEPT"}, "csrf_token": {"tok"}}
		for _, c := range []string{"check_legal_name", "check_identifiers", "check_url", "check_mandate", "check_entitlements", "check_intermediary", "check_no_other_registration"} {
			form.Set(c, "on")
		}
		req := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/decision", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "tok"})
		req.SetPathValue("id", reqID)
		req = req.WithContext(context.WithValue(req.Context(), auth.UserContextKey, op))
		rec := httptest.NewRecorder()
		uiHandler.HandleOperatorDecision(rec, req)
		return rec
	}

	if rec := accept("req-dup"); rec.Code != http.StatusConflict {
		t.Errorf("creation for a registered organisation: HTTP %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if rec := accept("req-stale"); rec.Code != http.StatusBadRequest {
		t.Errorf("request older than the registered version: HTTP %d, want 400: %s", rec.Code, rec.Body.String())
	}
	for _, reqID := range []string{"req-dup", "req-stale"} {
		if got, _ := repo.GetRequest(reqID); got.Status != model.ReqStatusUnderReview || got.Decision != nil {
			t.Errorf("%s must not change: %s", reqID, got.Status)
		}
	}
}
