// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"context"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// recordingIssuanceService records all lifecycle and issuance calls
type recordingIssuanceService struct {
	calls []string
}

func (r *recordingIssuanceService) RevokeAllForWRP(wrpID, reason, actor string) error {
	r.calls = append(r.calls, "RevokeAllForWRP:"+wrpID+":"+reason+":"+actor)
	return nil
}

func (r *recordingIssuanceService) ResumeWRPAndIssueNewCertificates(wrpID, actor string) error {
	r.calls = append(r.calls, "ResumeWRPAndIssueNewCertificates:"+wrpID+":"+actor)
	return nil
}

func (r *recordingIssuanceService) RevokeSingleCertificate(entityID, serialOrID, reason, actor string) error {
	r.calls = append(r.calls, "RevokeSingleCertificate:"+entityID+":"+serialOrID+":"+reason+":"+actor)
	return nil
}

func (r *recordingIssuanceService) ApplyAcceptedRequest(req *model.Request, actor string) error {
	r.calls = append(r.calls, "ApplyAcceptedRequest:"+req.RequestID+":"+actor)
	return nil
}

func (r *recordingIssuanceService) RemoveEntityFromRegistries(targetID string) {
	r.calls = append(r.calls, "RemoveEntityFromRegistries:"+targetID)
}

func (r *recordingIssuanceService) RemoveCertificateFromRegistries(certType, serial string) {
	r.calls = append(r.calls, "RemoveCertificateFromRegistries:"+certType+":"+serial)
}

func TestDebugMenu_Visibility(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}
	operator := &model.User{
		ID:       "usr-op",
		Username: "op1",
		Role:     model.RoleOperator,
		Status:   model.UserStatusActive,
	}
	_ = repo.SaveUser(admin)
	_ = repo.SaveUser(operator)

	tests := []struct {
		name         string
		brandMode    string
		user         *model.User
		debugEnabled bool
		shouldSee    bool
	}{
		{
			name:         "Idakto theme: Admin + Debug Enabled -> Menu Visible with red dot",
			brandMode:    "idakto",
			user:         admin,
			debugEnabled: true,
			shouldSee:    true,
		},
		{
			name:         "Idakto theme: Admin + Debug Disabled -> Menu Absent",
			brandMode:    "idakto",
			user:         admin,
			debugEnabled: false,
			shouldSee:    false,
		},
		{
			name:         "Idakto theme: Operator + Debug Enabled -> Menu Absent",
			brandMode:    "idakto",
			user:         operator,
			debugEnabled: true,
			shouldSee:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", tc.brandMode)
			if err != nil {
				t.Fatalf("NewUIHandler: %v", err)
			}
			authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
			uiHandler.SetAuthService(authSvc)
			uiHandler.SetDebug(tc.debugEnabled, "dev")

			req := httptest.NewRequest(http.MethodGet, "/declarant", nil)
			ctx := context.WithValue(req.Context(), auth.UserContextKey, tc.user)
			req = req.WithContext(ctx)

			w := httptest.NewRecorder()
			uiHandler.HandleDeclarantHome(w, req)

			body := w.Body.String()
			hasDebugLink := strings.Contains(body, "/admin/debug") && strings.Contains(body, "Debug (demo)")

			if tc.shouldSee {
				if !hasDebugLink {
					t.Fatalf("expected debug menu entry to be visible, but was not found in response")
				}
				if tc.brandMode == "idakto" {
					// Verify red dot
					if !strings.Contains(body, "#DC2626") && !strings.Contains(body, "border-radius:50%") {
						t.Fatalf("expected red indicator on debug menu entry in idakto theme")
					}
				}
			} else {
				if hasDebugLink {
					t.Fatalf("expected debug menu entry to be absent, but was found in response")
				}
			}
		})
	}
}

func TestDebugStatus_LifecycleTransitions(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin_tester",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}
	_ = repo.SaveUser(admin)

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetDebug(true, "dev")

	fakeIssuance := &recordingIssuanceService{}
	uiHandler.SetIssuanceService(fakeIssuance)

	transitions := []struct {
		name          string
		initialStatus string
		targetStatus  string
		expectedCall  string
		finalStatus   string
		expectSuccess bool
	}{
		{
			name:          "REGISTERED -> SUSPENDED: calls SUSPEND",
			initialStatus: model.WRPStatusRegistered,
			targetStatus:  model.WRPStatusSuspended,
			expectedCall:  "RevokeAllForWRP:org-test-01:Direct suspension (debug / demo tool):admin_tester",
			finalStatus:   model.WRPStatusSuspended,
			expectSuccess: true,
		},
		{
			name:          "SUSPENDED -> REGISTERED: calls RESUME",
			initialStatus: model.WRPStatusSuspended,
			targetStatus:  model.WRPStatusRegistered,
			expectedCall:  "ResumeWRPAndIssueNewCertificates:org-test-01:admin_tester",
			finalStatus:   model.WRPStatusRegistered,
			expectSuccess: true,
		},
		{
			name:          "REGISTERED -> CANCELLED: calls CANCEL with cessationOfOperation",
			initialStatus: model.WRPStatusRegistered,
			targetStatus:  model.WRPStatusCancelled,
			expectedCall:  "RevokeAllForWRP:org-test-01:cessationOfOperation:admin_tester",
			finalStatus:   model.WRPStatusCancelled,
			expectSuccess: true,
		},
		{
			name:          "CANCELLED -> REGISTERED : a cancellation is final, nothing is called",
			initialStatus: model.WRPStatusCancelled,
			targetStatus:  model.WRPStatusRegistered,
			expectedCall:  "",
			finalStatus:   model.WRPStatusCancelled,
			expectSuccess: false,
		},
		{
			name:          "CANCELLED -> SUSPENDED : invalid transition, should fail and not call lifecycle",
			initialStatus: model.WRPStatusCancelled,
			targetStatus:  model.WRPStatusSuspended,
			expectedCall:  "",
			finalStatus:   model.WRPStatusCancelled,
			expectSuccess: false,
		},
	}

	for _, tr := range transitions {
		t.Run(tr.name, func(t *testing.T) {
			fakeIssuance.calls = nil

			wrp := &model.WalletRelyingParty{
				Identifier: "org-test-01",
				LegalName:  "Test Entity SA",
				Status:     tr.initialStatus,
			}
			if err := repo.SaveWRP(wrp); err != nil {
				t.Fatalf("SaveWRP: %v", err)
			}

			csrfToken := authSvc.GetOrSetCSRFToken(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))

			form := url.Values{
				"status":     {tr.targetStatus},
				"csrf_token": {csrfToken},
			}
			req := httptest.NewRequest(http.MethodPost, "/admin/debug/entities/org-test-01/status", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
			req.SetPathValue("id", "org-test-01")
			ctx := context.WithValue(req.Context(), auth.UserContextKey, admin)
			req = req.WithContext(ctx)

			w := httptest.NewRecorder()
			uiHandler.HandleAdminDebugEntityStatus(w, req)

			if w.Code != http.StatusSeeOther {
				t.Fatalf("expected redirect (303), got %d (body: %s)", w.Code, w.Body.String())
			}

			loc := w.Header().Get("Location")
			if tr.expectSuccess {
				if !strings.Contains(loc, "success=") {
					t.Fatalf("expected success redirect, got %s", loc)
				}
				if tr.expectedCall != "" {
					if len(fakeIssuance.calls) == 0 || fakeIssuance.calls[0] != tr.expectedCall {
						t.Fatalf("expected call %q, got calls: %v", tr.expectedCall, fakeIssuance.calls)
					}
				}
			} else {
				if !strings.Contains(loc, "error=") {
					t.Fatalf("expected error redirect, got %s", loc)
				}
				if len(fakeIssuance.calls) > 0 {
					t.Fatalf("expected no lifecycle calls on invalid transition, got: %v", fakeIssuance.calls)
				}
			}

			// Verify entity in repo
			reloaded, err := repo.GetWRP("org-test-01")
			if err != nil {
				t.Fatalf("GetWRP: %v", err)
			}
			if reloaded.Status != tr.finalStatus {
				t.Fatalf("expected final status %s, got %s", tr.finalStatus, reloaded.Status)
			}

			// Verify audit log
			audits, err := repo.ListAudit(repository.AuditFilter{})
			if err != nil {
				t.Fatalf("ListAudit: %v", err)
			}
			var foundAudit *model.AuditEntry
			for _, a := range audits {
				if a.Action == "DEBUG_STATUS_CHANGE" && a.TargetID == "org-test-01" {
					foundAudit = a
					break
				}
			}
			if foundAudit == nil {
				t.Fatalf("expected DEBUG_STATUS_CHANGE audit entry to be recorded")
			}
			if tr.expectSuccess && foundAudit.Result != "SUCCESS" {
				t.Fatalf("expected audit result SUCCESS, got %s", foundAudit.Result)
			}
			if !tr.expectSuccess && foundAudit.Result != "FAILURE" {
				t.Fatalf("expected audit result FAILURE, got %s", foundAudit.Result)
			}
			if foundAudit.Details["prev_status"] != tr.initialStatus {
				t.Fatalf("expected audit prev_status %s, got %s", tr.initialStatus, foundAudit.Details["prev_status"])
			}
			if foundAudit.Details["new_status"] != tr.targetStatus {
				t.Fatalf("expected audit new_status %s, got %s", tr.targetStatus, foundAudit.Details["new_status"])
			}
		})
	}
}

func TestDebugStatus_CertificatesRevokedAfterCancellation(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatalf("finding caDir: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = tempDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "test-kek-secret-must-be-32-bytes!"
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating caLoader: %v", err)
	}
	realIssuance, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("creating issuanceService: %v", err)
	}

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(realIssuance)
	uiHandler.SetDebug(true, "dev")

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin_pki",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}
	_ = repo.SaveUser(admin)

	entityID := "FR-SIREN-987654321"
	seedWRP := &model.WalletRelyingParty{
		Identifier: entityID,
		LegalName:  "PKI Cancel Test Org",
		Status:     model.WRPStatusRegistered,
		Version:    1,
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-test",
				ServiceTradeName:  "Service Test",
				Status:            "ACTIVE",
				Entitlements:      []string{"Service_Provider"},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "iuse-test-01",
						Status:        "ACTIVE",
						Credentials: []model.Credential{
							{
								Format: "dc+sd-jwt",
								Type:   "urn:eudi:pid:1",
								Claims: []model.Claim{
									{Path: []any{"family_name"}},
								},
							},
						},
					},
				},
			},
		},
	}
	if err := repo.SaveWRP(seedWRP); err != nil {
		t.Fatalf("SaveWRP: %v", err)
	}

	reqInit := &model.Request{
		RequestID:     "req-pki-01",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: entityID,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant1",
		Proposed:      *seedWRP,
	}
	if err := repo.SaveRequest(reqInit); err != nil {
		t.Fatalf("SaveRequest: %v", err)
	}
	if err := realIssuance.ApplyAcceptedRequest(reqInit, "operator_init"); err != nil {
		t.Fatalf("ApplyAcceptedRequest: %v", err)
	}

	wrpAfterInit, err := repo.GetWRP(entityID)
	if err != nil || len(wrpAfterInit.Certificates) == 0 {
		t.Fatalf("expected certificates after ApplyAcceptedRequest: %v", err)
	}

	var wrpacSerial string
	for _, c := range wrpAfterInit.Certificates {
		if c.Type == "WRPAC" {
			wrpacSerial = c.SerialHex
			break
		}
	}
	if wrpacSerial == "" {
		t.Fatalf("no WRPAC certificate serial found")
	}

	csrfToken := authSvc.GetOrSetCSRFToken(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	form := url.Values{
		"status":     {model.WRPStatusCancelled},
		"csrf_token": {csrfToken},
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/debug/entities/"+entityID+"/status", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
	req.SetPathValue("id", entityID)
	ctx := context.WithValue(req.Context(), auth.UserContextKey, admin)
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	uiHandler.HandleAdminDebugEntityStatus(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303, got %d (body: %s)", w.Code, w.Body.String())
	}

	// 1. Verify WRP status in repository
	reloadedWRP, err := repo.GetWRP(entityID)
	if err != nil {
		t.Fatalf("GetWRP: %v", err)
	}
	if reloadedWRP.Status != model.WRPStatusCancelled {
		t.Fatalf("expected WRP status CANCELLED, got %s", reloadedWRP.Status)
	}

	// 2. Verify CRL contains revoked serial
	crlRec, err := repo.GetCRL("WRPAC")
	if err != nil {
		t.Fatalf("GetCRL: %v", err)
	}
	rl, err := x509.ParseRevocationList(crlRec.CRLBytes)
	if err != nil {
		t.Fatalf("ParseRevocationList: %v", err)
	}
	expBig, _ := new(big.Int).SetString(strings.TrimPrefix(wrpacSerial, "0x"), 16)
	foundInCRL := false
	for _, entry := range rl.RevokedCertificateEntries {
		if entry.SerialNumber != nil && entry.SerialNumber.Cmp(expBig) == 0 {
			foundInCRL = true
			break
		}
	}
	if !foundInCRL {
		t.Fatalf("expected serial %s to be revoked in published CRL", wrpacSerial)
	}

	// 3. Verify Status List contains revoked index
	slRec, err := repo.GetStatusList("wrprc")
	if err != nil {
		t.Fatalf("GetStatusList: %v", err)
	}
	revokedIndices, err := crypto.ExtractRevokedIndicesFromStatusListJWT(slRec.CurrentJWT)
	if err != nil {
		t.Fatalf("ExtractRevokedIndicesFromStatusListJWT: %v", err)
	}
	if len(revokedIndices) == 0 {
		t.Fatalf("expected at least one revoked index in published status list")
	}
}

func TestDebugStatus_SecurityAndFlag(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin_sec",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}
	operator := &model.User{
		ID:       "usr-op",
		Username: "op_sec",
		Role:     model.RoleOperator,
		Status:   model.UserStatusActive,
	}
	declarant := &model.User{
		ID:       "usr-dec",
		Username: "dec_sec",
		Role:     model.RoleDeclarant,
		Status:   model.UserStatusActive,
	}
	_ = repo.SaveUser(admin)
	_ = repo.SaveUser(operator)
	_ = repo.SaveUser(declarant)

	wrp := &model.WalletRelyingParty{
		Identifier: "org-sec-01",
		LegalName:  "Sec Org",
		Status:     model.WRPStatusRegistered,
		Version:    1,
	}
	_ = repo.SaveWRP(wrp)

	t.Run("403 Forbidden for Operator or Declarant", func(t *testing.T) {
		uiHandler, _ := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
		authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
		uiHandler.SetAuthService(authSvc)
		uiHandler.SetDebug(true, "dev")

		nonAdmins := []*model.User{operator, declarant}
		for _, user := range nonAdmins {
			csrfToken := authSvc.GetOrSetCSRFToken(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
			form := url.Values{"status": {model.WRPStatusSuspended}, "csrf_token": {csrfToken}}
			req := httptest.NewRequest(http.MethodPost, "/admin/debug/entities/org-sec-01/status", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
			req.SetPathValue("id", "org-sec-01")
			ctx := context.WithValue(req.Context(), auth.UserContextKey, user)
			req = req.WithContext(ctx)

			w := httptest.NewRecorder()
			uiHandler.HandleAdminDebugEntityStatus(w, req)

			if w.Code != http.StatusForbidden {
				t.Fatalf("expected 403 Forbidden for user %s (%s), got %d", user.Username, user.Role, w.Code)
			}
		}
	})

	t.Run("404 Not Found if Debug flag is disabled", func(t *testing.T) {
		uiHandler, _ := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
		authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
		uiHandler.SetAuthService(authSvc)
		uiHandler.SetDebug(false, "dev") // DISABLED

		csrfToken := authSvc.GetOrSetCSRFToken(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
		form := url.Values{"status": {model.WRPStatusSuspended}, "csrf_token": {csrfToken}}
		req := httptest.NewRequest(http.MethodPost, "/admin/debug/entities/org-sec-01/status", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
		req.SetPathValue("id", "org-sec-01")
		ctx := context.WithValue(req.Context(), auth.UserContextKey, admin)
		req = req.WithContext(ctx)

		w := httptest.NewRecorder()
		uiHandler.HandleAdminDebugEntityStatus(w, req)

		if w.Code != http.StatusNotFound {
			t.Fatalf("expected 404 Not Found when debug flag is off, got %d", w.Code)
		}

		// Also check GET /admin/debug
		getReq := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
		getReq = getReq.WithContext(ctx)
		getW := httptest.NewRecorder()
		uiHandler.HandleAdminDebug(getW, getReq)

		if getW.Code != http.StatusNotFound {
			t.Fatalf("expected 404 Not Found for GET /admin/debug when debug flag is off, got %d", getW.Code)
		}
	})
}
