// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// mockFailingSignerIssuer delegates everything except SignWRPRC, which returns an intentional error.
type mockFailingSignerIssuer struct {
	baseIssuer issuance.Issuer
	failError  error
}

func (m *mockFailingSignerIssuer) IssueWRPAC(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int) (*crypto.WRPACCertificateResult, error) {
	return m.baseIssuer.IssueWRPAC(ctx, wrp, publicURL, durationDays)
}

func (m *mockFailingSignerIssuer) SignWRPRC(ctx context.Context, wrp *model.WalletRelyingParty, service *model.WalletRelyingPartyService, intendedUse *model.IntendedUse, statusIndex int, publicURL string, validWRPACCert *x509.Certificate, intermediary *model.WalletRelyingParty, wrprcID string) (string, error) {
	if m.failError != nil {
		return "", m.failError
	}
	return m.baseIssuer.SignWRPRC(ctx, wrp, service, intendedUse, statusIndex, publicURL, validWRPACCert, intermediary, wrprcID)
}

func (m *mockFailingSignerIssuer) SignStatusList(ctx context.Context, publicURL string, revokedIndices []int) (string, error) {
	return m.baseIssuer.SignStatusList(ctx, publicURL, revokedIndices)
}

// TestFailedImmediateApplication_RejectsAutoAndWRPUnchanged verifies that:
// When an immediate request (e.g. transparency update on an existing WRP) fails during
// ApplyAcceptedRequest (simulated by a failing signer):
// - The request is NOT left UNDER_REVIEW or APPLIED, but set to AUTO_REJECTED
// - An explanatory history entry is added
// - The WRP in the repository is not altered
// - The user receives a 500 status with the error page
func TestFailedImmediateApplication_RejectsAutoAndWRPUnchanged(t *testing.T) {
	tempDir := t.TempDir()

	usersJSON := `[
		{
			"username": "declarant_alice",
			"displayName": "Alice Dupont",
			"email": "alice.dupont@test-corp.example",
			"role": "declarant",
			"wrpIdentifiers": ["FR-SIREN-000000026"]
		}
	]`
	_ = os.WriteFile(filepath.Join(tempDir, "users.json"), []byte(usersJSON), 0644)
	_ = os.MkdirAll(filepath.Join(tempDir, "wrp"), 0755)
	_ = os.MkdirAll(filepath.Join(tempDir, "requests"), 0755)

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository failed: %v", err)
	}
	authSvc := auth.NewService(repo, "test-kek-secret-must-be-32-bytes!")

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler failed: %v", err)
	}
	uiHandler.SetAuthService(authSvc)

	// Setup PKI issuance service
	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatalf("failed to get abs caDir: %v", err)
	}

	cfg := &config.Config{
		Paths: config.PathsConfig{
			DataDir: tempDir,
			CADir:   caDir,
		},
		Server: config.ServerConfig{
			PublicURL: "http://localhost:8080",
		},
		Security: config.SecurityConfig{
			KEKSecret:        "test-kek-passphrase-32bytes-secret!",
			KeyRetentionDays: 7,
		},
		PKI: config.PKIConfig{
			RegisterSignerName:   "registrar-signer-v1",
			WRPACCAName:          "ca-wrpac-v1",
			WRPRCSignerName:      "wrprc-signer-v2",
			StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
	}
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("failed to load CA: %v", err)
	}
	issSvc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("failed to create issuance service: %v", err)
	}

	// Attach failing signer to issuance service
	failingIssuer := &mockFailingSignerIssuer{
		baseIssuer: issSvc.Issuer(),
		failError:  errors.New("remote signer: 503 service unavailable / HSM timeout"),
	}
	issSvc.SetIssuer(failingIssuer)
	uiHandler.SetIssuanceService(issSvc)

	// Seed registered WRP FR-SIREN-000000026
	now := time.Now().UTC()
	mandateFuture := now.AddDate(1, 0, 0)
	orgID := "FR-SIREN-000000026"
	existingWRP := &model.WalletRelyingParty{
		Identifier: orgID,
		LegalName:  "Acme Transparence SAS",
		TradeName:  "Acme Transparence",
		Country:    "FR",
		URL:        "https://acme.example",
		Contact: &model.ElectronicAddress{
			Email: "contact@acme.example",
		},
		Status:  model.WRPStatusRegistered,
		Version: 1,
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000026"},
		},
		LegalRepresentative: &model.LegalRepresentative{
			Name:             "Alice Dupont",
			Role:             "Managing Director",
			Email:            "alice.dupont@test-corp.example",
			MandateExpiresAt: &mandateFuture,
		},
		SupervisoryAuthority: model.SupervisoryAuthority{
			Name:    "CNIL",
			Country: "FR",
			URI:     "https://dpa.example",
		},
		RegisteredAt: now.AddDate(0, -1, 0),
		UpdatedAt:    now.AddDate(0, -1, 0),
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-acme-login",
				ServiceTradeName:  "Acme Login",
				Entitlements:      []string{"Service_Provider"},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "use-login",
						Purpose: []model.LanguageString{
							{Lang: "fr", Value: "Authentification"},
						},
						PrivacyPolicy: model.Policy{
							PolicyURI: "https://acme.example/privacy",
						},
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
	if err := repo.SaveWRP(existingWRP); err != nil {
		t.Fatalf("failed to save seed WRP: %v", err)
	}

	// Capture JSON snapshot of WRP before request
	beforeWRP, err := repo.GetWRP(orgID)
	if err != nil {
		t.Fatalf("failed to get WRP: %v", err)
	}
	beforeJSON, _ := json.Marshal(beforeWRP)

	apiHandler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	router := api.NewRouter(apiHandler, authSvc, uiHandler)

	sessionToken, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}

	// CSRF
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)

	// Submit transparency change (updating only contact email and service description, no identity change)
	form := url.Values{}
	form.Set("csrf_token", csrfVal)
	form.Set("confirm_accuracy", "true") // commitment ticked
	form.Set("from_wrp", orgID)
	form.Set("wrp_identifier", orgID)
	form.Set("legal_name", existingWRP.LegalName)
	form.Set("trade_name", existingWRP.TradeName)
	form.Set("id_type", "SIREN")
	form.Set("id_value", "000000026")
	form.Set("country", "FR")
	form.Set("org_url", "https://acme.example")
	form.Set("org_email", "new-contact@acme.example") // Transparency diff!
	form.Set("rep_name", "Alice Dupont")
	form.Set("rep_role", "Managing Director")
	form.Set("rep_email", "alice.dupont@test-corp.example")
	form.Set("dpa_name", "CNIL")
	form.Set("dpa_country", "FR")
	form.Set("dpa_url", "https://dpa.example")
	form.Set("service_id", "srv-acme-login")
	form.Set("service_name", "Acme Login Modified") // Transparency diff!
	form.Add("entitlements", "Service_Provider")
	form.Set("intended_use_id", "use-login")
	form.Set("purpose_fr", "Authentification")
	form.Set("policy_url", "https://acme.example/privacy")
	form.Set("cred_format", "dc+sd-jwt")
	form.Add("claims", "family_name")

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(form.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recPost := httptest.NewRecorder()
	router.ServeHTTP(recPost, reqPost)

	// 1. User response must be the error page with 500 status
	if recPost.Code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500, got %d: %s", recPost.Code, recPost.Body.String())
	}
	body := recPost.Body.String()
	if !strings.Contains(body, "failed") || !strings.Contains(body, "applying your request") {
		t.Errorf("expected error page title 'Request application failed', got: %s", body)
	}
	if !strings.Contains(body, "An error occurred") || !strings.Contains(body, "automatically rejected") {
		t.Errorf("expected error page explanation, got: %s", body)
	}
	if !strings.Contains(body, "error-alert") {
		t.Errorf("expected error alert styling 'error-alert', got: %s", body)
	}

	// 2. Request in repository MUST be AUTO_REJECTED with explanatory history entry
	requests, _, err := repo.ListRequests(repository.RequestFilter{})
	if err != nil {
		t.Fatalf("ListRequests failed: %v", err)
	}
	if len(requests) == 0 {
		t.Fatalf("expected at least 1 request in repository, got 0")
	}

	var targetReq *model.Request
	for _, r := range requests {
		if r.WRPIdentifier == orgID {
			targetReq = r
			break
		}
	}
	if targetReq == nil {
		t.Fatalf("could not find request for WRP %s", orgID)
	}

	if targetReq.Status != model.ReqStatusAutoRejected {
		t.Errorf("expected request status %s, got %s", model.ReqStatusAutoRejected, targetReq.Status)
	}

	foundHistoryReject := false
	for _, h := range targetReq.History {
		if h.To == model.ReqStatusAutoRejected {
			foundHistoryReject = true
			if !strings.Contains(h.Comment, "Immediate application of the request failed") {
				t.Errorf("expected history comment to mention immediate application failure, got: %s", h.Comment)
			}
			break
		}
	}
	if !foundHistoryReject {
		t.Errorf("expected history entry transitioning to AUTO_REJECTED")
	}

	// 3. WRP in repository MUST NOT be altered
	afterWRP, err := repo.GetWRP(orgID)
	if err != nil {
		t.Fatalf("GetWRP failed: %v", err)
	}
	afterJSON, _ := json.Marshal(afterWRP)

	if string(beforeJSON) != string(afterJSON) {
		t.Errorf("WRP was altered! Before:\n%s\nAfter:\n%s", string(beforeJSON), string(afterJSON))
	}
}

// Dummy catalog validator mock to avoid catalog client imports if needed
type dummyCatalogValidator struct{}

func (d *dummyCatalogValidator) ValidateAttestation(format, attType string, claims []string) ([]model.CheckResult, error) {
	return nil, nil
}
