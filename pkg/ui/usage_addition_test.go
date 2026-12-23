// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func testCADir(t *testing.T) string {
	t.Helper()
	return testpki.Dir(t)
}

func TestUsageAddition_ServerIntegrity_ForgedFieldsIgnored(t *testing.T) {
	_, client := setupTestCatalogServer(t)
	router, repo, _, sessionToken := setupTestEnvWithCatalog(t, client)

	// Setup PKI issuance service
	caDir := testCADir(t)
	cfg := &config.Config{
		Paths: config.PathsConfig{
			DataDir: repo.BaseDir(),
			CADir:   caDir,
		},
		Server: config.ServerConfig{
			PublicURL: "https://registrar.example.org",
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
	issSvc, err := issuance.NewService(repo, loader, cfg, repo.BaseDir())
	if err != nil {
		t.Fatalf("failed to create issuance service: %v", err)
	}

	// 1. Seed existing registered WRP with official identity
	officialOrgID := "FR-SIREN-000000026"
	officialLegalName := "Acme Corp Official SAS"
	now := time.Now().UTC()
	mandateFuture := now.AddDate(1, 0, 0)

	wrp := &model.WalletRelyingParty{
		Identifier: officialOrgID,
		LegalName:  officialLegalName,
		TradeName:  "Acme Corp",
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
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("failed to save seed WRP: %v", err)
	}

	// Generate initial WRPAC and WRPRC 001 for this WRP
	reqInit := &model.Request{
		RequestID:     "req-initial-001",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrp.Identifier,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		Proposed:      *wrp,
	}
	if err := repo.SaveRequest(reqInit); err != nil {
		t.Fatalf("failed to save reqInit: %v", err)
	}
	if err := issSvc.ApplyAcceptedRequest(reqInit, "operator_bob"); err != nil {
		t.Fatalf("initial issuance failed: %v", err)
	}

	// Verify WRP after initial issuance
	wrpAfterInit, _ := repo.GetWRP(officialOrgID)
	if len(wrpAfterInit.Certificates) == 0 {
		t.Fatalf("expected certificates after initial issuance")
	}

	// 2. Submit POST /declarant/new-request with FORGED hidden fields
	form := url.Values{}
	form.Set("from_wrp", officialOrgID)
	form.Set("wrp_identifier", officialOrgID)
	// Forged fields:
	form.Set("legal_name", "Evil Hacker Corp Inc")
	form.Set("id_value", "666666666")
	form.Set("country", "RU")
	form.Set("rep_name", "Malicious Attacker")
	form.Set("rep_email", "attacker@evil.example")
	form.Set("dpa_name", "Fake Authority")
	// Legitimate usage addition:
	form.Set("service_id", "srv-acme-login")
	form.Set("service_name", "Acme Login")
	form.Add("entitlements", "Service_Provider")
	form.Set("intended_use_id", "use-kyc")
	form.Set("purpose_fr", "Vérification KYC complémentaire")
	form.Set("cred_format", "dc+sd-jwt")
	form.Add("claims", "family_name")
	sessionCookie, csrfToken := getSessionAndCSRF(router, sessionToken)
	form.Set("csrf_token", csrfToken)
	form.Set("confirm_accuracy", "true") // commitment ticked

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(form.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(sessionCookie)

	recPost := httptest.NewRecorder()
	router.ServeHTTP(recPost, reqPost)

	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected HTTP 303 SeeOther, got %d (body: %s)", recPost.Code, recPost.Body.String())
	}

	// 3. Inspect created request in repository
	reqs, _, err := repo.ListRequests(repository.RequestFilter{WRPIdentifier: officialOrgID})
	if err != nil {
		t.Fatalf("ListRequests failed: %v", err)
	}

	var newReq *model.Request
	for _, r := range reqs {
		if r.RequestID != "req-initial-001" {
			newReq = r
			break
		}
	}
	if newReq == nil {
		t.Fatalf("no new request found")
	}

	// Assert: Server ignored all forged identity fields and reloaded strictly from storage
	if newReq.Proposed.LegalName != officialLegalName {
		t.Errorf("FORGED LEAK! LegalName expected %q, got %q", officialLegalName, newReq.Proposed.LegalName)
	}
	if newReq.Proposed.Country != "FR" {
		t.Errorf("FORGED LEAK! Country expected FR, got %q", newReq.Proposed.Country)
	}
	if len(newReq.Proposed.Identifiers) > 0 && newReq.Proposed.Identifiers[0].Value != "000000026" {
		t.Errorf("FORGED LEAK! Identifier expected 000000026, got %q", newReq.Proposed.Identifiers[0].Value)
	}
	if newReq.Proposed.LegalRepresentative.Name != "Alice Dupont" {
		t.Errorf("FORGED LEAK! Rep Name expected Alice Dupont, got %q", newReq.Proposed.LegalRepresentative.Name)
	}

	// Assert: Classification is computed server-side as UPDATE_TRANSPARENCY
	if newReq.Type != model.ReqTypeUpdateTransparency {
		t.Errorf("expected request type UPDATE_TRANSPARENCY, got %s", newReq.Type)
	}

	// 4. Request was automatically applied (or if under review, accepted by operator)
	if newReq.Status == model.ReqStatusUnderReview {
		if err := issSvc.ApplyAcceptedRequest(newReq, "operator_bob"); err != nil {
			t.Fatalf("ApplyAcceptedRequest failed: %v", err)
		}
	} else if newReq.Status != model.ReqStatusApplied {
		t.Fatalf("expected request to be APPLIED, got %s (decision: %+v)", newReq.Status, newReq.Decision)
	}

	// 5. Verify issued WRPRC payload: must carry strictly official legal name and organizationIdentifier
	finalWRP, _ := repo.GetWRP(officialOrgID)
	var newWRPRCID string
	for _, c := range finalWRP.Certificates {
		if c.Type == "WRPRC" && c.IUseID == "use-kyc" {
			newWRPRCID = c.ID
			break
		}
	}
	if newWRPRCID == "" {
		t.Fatalf("no WRPRC found for use-kyc")
	}

	jwtBytes, err := repo.GetWRPRCJWS(officialOrgID, newWRPRCID)
	if err != nil {
		t.Fatalf("failed to read WRPRC JWS: %v", err)
	}
	parts := strings.Split(string(jwtBytes), ".")
	if len(parts) != 3 {
		t.Fatalf("invalid JWT format")
	}

	// Decode payload
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("failed to decode WRPRC payload: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("failed to parse WRPRC payload JSON: %v", err)
	}

	if payload["sub_ln"] != officialLegalName && payload["name"] != officialLegalName && payload["name"] != "Acme Corp" {
		t.Errorf("WRPRC payload carries forged legal name! sub_ln=%v, name=%v", payload["sub_ln"], payload["name"])
	}
	if payload["country"] != "FR" {
		t.Errorf("WRPRC payload carries forged country! country=%v", payload["country"])
	}
}

func TestUsageAddition_ConditionalShortcut(t *testing.T) {
	_, client := setupTestCatalogServer(t)
	router, repo, authSvc, _ := setupTestEnvWithCatalog(t, client)

	now := time.Now().UTC()
	validMandate := now.AddDate(1, 0, 0)
	expiredMandate := now.AddDate(0, 0, -5)

	tests := []struct {
		name                   string
		setupWRP               func(wrpID string)
		expectedAllowShortcut  bool
		expectedReasonContains string
	}{
		{
			name: "Case 1 - Validated version, valid mandate, no suspension, no pending change -> Shortcut offered",
			setupWRP: func(wrpID string) {
				_ = repo.SaveWRP(&model.WalletRelyingParty{
					Identifier: wrpID,
					LegalName:  "Test WRP Valid",
					Status:     model.WRPStatusRegistered,
					Version:    1,
					Country:    "FR",
					LegalRepresentative: &model.LegalRepresentative{
						Name:             "Director Valid",
						MandateExpiresAt: &validMandate,
					},
					RegisteredAt: now,
					UpdatedAt:    now,
				})
			},
			expectedAllowShortcut:  true,
			expectedReasonContains: "",
		},
		{
			name: "Case 2 - Entity without a validated version (version 0) -> Full process",
			setupWRP: func(wrpID string) {
				_ = repo.SaveWRP(&model.WalletRelyingParty{
					Identifier: wrpID,
					LegalName:  "Test WRP Unvalidated",
					Status:     "PENDING",
					Version:    0,
					Country:    "FR",
					LegalRepresentative: &model.LegalRepresentative{
						Name:             "Director Not Validated",
						MandateExpiresAt: &validMandate,
					},
				})
			},
			expectedAllowShortcut:  false,
			expectedReasonContains: "The entity has no validated version in the register",
		},
		{
			name: "Case 3 - Suspended entity -> Full process",
			setupWRP: func(wrpID string) {
				_ = repo.SaveWRP(&model.WalletRelyingParty{
					Identifier: wrpID,
					LegalName:  "Test WRP Suspended",
					Status:     model.WRPStatusSuspended,
					Version:    1,
					Country:    "FR",
					LegalRepresentative: &model.LegalRepresentative{
						Name:             "Director Suspended",
						MandateExpiresAt: &validMandate,
					},
				})
			},
			expectedAllowShortcut:  false,
			expectedReasonContains: "The entity's registration is currently suspended",
		},
		{
			name: "Case 4 - Entity modification request in progress -> Full process",
			setupWRP: func(wrpID string) {
				_ = repo.SaveWRP(&model.WalletRelyingParty{
					Identifier: wrpID,
					LegalName:  "Test WRP Pending Modif",
					Status:     model.WRPStatusRegistered,
					Version:    1,
					Country:    "FR",
					LegalRepresentative: &model.LegalRepresentative{
						Name:             "Director Pending Change",
						MandateExpiresAt: &validMandate,
					},
				})
				_ = repo.SaveRequest(&model.Request{
					RequestID:     "req-pending-modif-01",
					Type:          model.ReqTypeUpdateIdentity,
					Status:        model.ReqStatusSubmitted,
					WRPIdentifier: wrpID,
					SubmittedBy:   "declarant_alice",
				})
			},
			expectedAllowShortcut:  false,
			expectedReasonContains: "A change request for the entity is already under review",
		},
		{
			name: "Case 5 - Representative mandate expired -> Full process",
			setupWRP: func(wrpID string) {
				_ = repo.SaveWRP(&model.WalletRelyingParty{
					Identifier: wrpID,
					LegalName:  "Test WRP Expired Mandate",
					Status:     model.WRPStatusRegistered,
					Version:    1,
					Country:    "FR",
					LegalRepresentative: &model.LegalRepresentative{
						Name:             "Director Expired",
						MandateExpiresAt: &expiredMandate,
					},
				})
			},
			expectedAllowShortcut:  false,
			expectedReasonContains: "The legal representative's power of attorney expired",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wrpID := "FR-SIREN-" + crypto.GenerateUUIDv4()[:8]
			tt.setupWRP(wrpID)

			// Authenticate user with access to this wrpID
			username := "user_" + wrpID
			_ = repo.SaveUser(&model.User{
				Username:       username,
				Role:           "declarant",
				WRPIdentifiers: []string{wrpID},
			})
			token, _, err := authSvc.Authenticate(username)
			if err != nil {
				t.Fatalf("Authenticate failed: %v", err)
			}

			sessionCookie, _ := getSessionAndCSRF(router, token)
			req := httptest.NewRequest(http.MethodGet, "/declarant/new-request?from_wrp="+wrpID, nil)
			req.AddCookie(sessionCookie)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected HTTP 200, got %d", rec.Code)
			}

			body := rec.Body.String()

			// Text verification: must NEVER contain "Regulation (EU) 2025/848 art. 6(3a)"
			if strings.Contains(body, "2025/848 art. 6(3a)") || strings.Contains(body, "art. 6(3a)") {
				t.Errorf("Found forbidden citation 'art. 6(3a)' in HTML output!")
			}
			// Must never contain "certifiée" (certified)
			if strings.Contains(body, "Entité déjà certifiée") || strings.Contains(body, "Informations certifiées vérifiées") {
				t.Errorf("Found forbidden term 'certifiée' in HTML output!")
			}

			unescapedBody := html.UnescapeString(body)
			if tt.expectedAllowShortcut {
				// Must display the shortcut banner with exact wording
				if !strings.Contains(unescapedBody, "Identity already registered and validated on") {
					t.Errorf("Expected shortcut banner 'Identity already registered and validated on...', got body: %s", body[:300])
				}
				if !strings.Contains(unescapedBody, "Service declaration & intended uses") {
					t.Errorf("Expected 2-step stepper title 'Service declaration & intended uses'")
				}
			} else {
				// Must display the warning banner with blocked reason
				if !strings.Contains(unescapedBody, "Full process required") {
					t.Errorf("Expected full path banner 'Full process required'")
				}
				if !strings.Contains(unescapedBody, tt.expectedReasonContains) {
					t.Errorf("Expected reason containing %q, not found in body", tt.expectedReasonContains)
				}
				if !strings.Contains(unescapedBody, "Legal identity of the organisation") {
					t.Errorf("Expected 5-step stepper title 'Legal identity of the organisation'")
				}
			}
		})
	}
}

func TestUsageAddition_Scenario_FR_SIREN_000000018(t *testing.T) {
	caDir := testCADir(t)
	_, client := setupTestCatalogServer(t)
	router, repo, authSvc, _ := setupTestEnvWithCatalog(t, client)

	wrpID := "FR-SIREN-000000018"

	cfg := &config.Config{
		Paths: config.PathsConfig{
			DataDir: repo.BaseDir(),
			CADir:   caDir,
		},
		Server: config.ServerConfig{
			PublicURL: "https://registrar.example.test",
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
	issSvc, err := issuance.NewService(repo, loader, cfg, repo.BaseDir())
	if err != nil {
		t.Fatalf("failed to create issuance service: %v", err)
	}

	// 1. Copy seed WRPs (FR-SIREN-000000042 intermediary + FR-SIREN-000000018) into temp repo and seed real certificates
	for _, seedID := range []string{"FR-SIREN-000000042", wrpID} {
		seedPath := filepath.Join("..", "..", "data", "seed", "wrp", seedID+".json")
		seedData, err := os.ReadFile(seedPath)
		if err != nil {
			t.Fatalf("failed to read seed WRP %s: %v", seedID, err)
		}
		var seedWRP model.WalletRelyingParty
		if err := json.Unmarshal(seedData, &seedWRP); err != nil {
			t.Fatalf("failed to unmarshal seed WRP %s: %v", seedID, err)
		}
		if err := repo.SaveWRP(&seedWRP); err != nil {
			t.Fatalf("SaveWRP(%s) failed: %v", seedID, err)
		}
	}

	if err := issuance.SeedRealCertificates(issSvc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates failed: %v", err)
	}

	wrpPtr, err := repo.GetWRP(wrpID)
	if err != nil || wrpPtr == nil {
		t.Fatalf("GetWRP(%s) after seed failed: %v", wrpID, err)
	}
	wrp := *wrpPtr
	wrp.Status = model.WRPStatusRegistered
	if err := repo.SaveWRP(&wrp); err != nil {
		t.Fatalf("SaveWRP failed: %v", err)
	}

	var activeWRPACSerial, activeWRPRCID string
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" && activeWRPACSerial == "" {
			activeWRPACSerial = c.SerialHex
		}
		if c.Type == "WRPRC" && c.Status == "VALID" && activeWRPRCID == "" {
			activeWRPRCID = c.ID
		}
	}
	if activeWRPACSerial == "" || activeWRPRCID == "" {
		t.Fatalf("missing active WRPAC (%q) or WRPRC (%q) after SeedRealCertificates", activeWRPACSerial, activeWRPRCID)
	}

	hashFile := func(p string) string {
		d, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("hashFile failed for %s: %v", p, err)
		}
		h := sha256.Sum256(d)
		return fmt.Sprintf("%x", h)
	}

	destCertsDir := filepath.Join(repo.BaseDir(), "certs", wrpID)
	wrpacPath := filepath.Join(destCertsDir, "wrpac", activeWRPACSerial+".crt")
	wrprc001Path := filepath.Join(destCertsDir, "wrprc", activeWRPRCID+".jwt")

	shaWRPACBefore := hashFile(wrpacPath)
	shaWRPRC001Before := hashFile(wrprc001Path)
	versionBefore := wrp.Version

	fmt.Printf("\n=== [BEFORE ADDING AN INTENDED USE: %s] ===\n", wrpID)
	fmt.Printf("Entity version        : %d\n", versionBefore)
	fmt.Printf("sha256sum WRPAC       : %s  %s\n", shaWRPACBefore, filepath.Base(wrpacPath))
	fmt.Printf("sha256sum WRPRC 001   : %s  %s\n", shaWRPRC001Before, filepath.Base(wrprc001Path))

	// 3. User & Session
	username := "declarant_acme"
	_ = repo.SaveUser(&model.User{
		Username:       username,
		Role:           "declarant",
		WRPIdentifiers: []string{wrpID},
	})
	token, _, err := authSvc.Authenticate(username)
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}
	sessionCookie, csrfToken := getSessionAndCSRF(router, token)

	// 4. Submit POST /declarant/new-request (adding instant loan intended use)
	form := url.Values{}
	form.Set("csrf_token", csrfToken)
	form.Set("confirm_accuracy", "true") // commitment ticked
	form.Set("from_wrp", wrpID)
	form.Set("wrp_identifier", wrpID)
	form.Set("service_id", "srv-acme-onboarding")
	form.Set("service_name", "Service Onboarding Client")
	form.Add("entitlements", "Service_Provider")
	form.Set("intended_use_id", "iuse-instant-loan-02")
	form.Set("purpose_fr", "Souscription de crédit instantané en ligne")
	form.Set("cred_format", "dc+sd-jwt")
	form.Set("catalog_attestation", "__custom__")
	form.Set("custom_cred_type", "urn:eudi:pid:1")
	form.Set("custom_claims_lines", "[\"family_name\"]\n[\"given_name\"]\n[\"age_equal_or_over\"]")

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(form.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(sessionCookie)

	recPost := httptest.NewRecorder()
	router.ServeHTTP(recPost, reqPost)

	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected HTTP 303, got %d (body: %s)", recPost.Code, recPost.Body.String())
	}

	// 5. Retrieve created request
	reqs, _, err := repo.ListRequests(repository.RequestFilter{WRPIdentifier: wrpID})
	if err != nil || len(reqs) == 0 {
		t.Fatalf("no request found for %s", wrpID)
	}
	latestReq := reqs[0]

	// 6. Request was automatically applied (or if under review, accepted by operator)
	if latestReq.Status == model.ReqStatusUnderReview {
		if err := issSvc.ApplyAcceptedRequest(latestReq, "operator_bob"); err != nil {
			t.Fatalf("ApplyAcceptedRequest failed: %v", err)
		}
	} else if latestReq.Status != model.ReqStatusApplied {
		t.Fatalf("expected request to be APPLIED, got %s (decision: %+v)", latestReq.Status, latestReq.Decision)
	}

	// Record decision & history on request
	now := time.Now().UTC()
	latestReq.Status = model.ReqStatusApplied
	latestReq.Decision = &model.Decision{
		DecidedAt: now,
		DecidedBy: "operator_bob",
		Outcome:   "ACCEPTED",
		Reason:    "File compliant - added intended use approved.",
	}
	latestReq.History = append(latestReq.History, model.RequestHistoryEntry{
		At:      now,
		By:      "operator_bob",
		From:    model.ReqStatusUnderReview,
		To:      model.ReqStatusApplied,
		Comment: "Request accepted by the operator (new WRPRC issued)",
	})
	_ = repo.SaveRequest(latestReq)

	// 7. Verify effects
	shaWRPACAfter := hashFile(wrpacPath)
	shaWRPRC001After := hashFile(wrprc001Path)
	finalWRP, _ := repo.GetWRP(wrpID)

	fmt.Printf("\n=== [AFTER ACCEPTANCE AND ISSUANCE OF THE NEW WRPRC] ===\n")
	fmt.Printf("Entity version        : %d (incremented from %d to %d)\n", finalWRP.Version, versionBefore, finalWRP.Version)
	fmt.Printf("sha256sum WRPAC       : %s  %s\n", shaWRPACAfter, filepath.Base(wrpacPath))
	fmt.Printf("sha256sum WRPRC 001   : %s  %s\n", shaWRPRC001After, filepath.Base(wrprc001Path))

	if shaWRPACBefore != shaWRPACAfter {
		t.Errorf("FAIL: sha256 of WRPAC changed! before=%s after=%s", shaWRPACBefore, shaWRPACAfter)
	}
	if shaWRPRC001Before != shaWRPRC001After {
		t.Errorf("FAIL: sha256 of WRPRC 001 changed! before=%s after=%s", shaWRPRC001Before, shaWRPRC001After)
	}
	if finalWRP.Version != versionBefore+1 {
		t.Errorf("FAIL: expected version %d, got %d", versionBefore+1, finalWRP.Version)
	}

	// 8. Find new WRPRC and decode payload
	var newWRPRCID string
	for _, c := range finalWRP.Certificates {
		if c.Type == "WRPRC" && c.IUseID == "iuse-instant-loan-02" {
			newWRPRCID = c.ID
			break
		}
	}
	if newWRPRCID == "" {
		t.Fatalf("FAIL: no new WRPRC found in certificates for iuse-instant-loan-02")
	}

	newWRPRCJWS, err := repo.GetWRPRCJWS(wrpID, newWRPRCID)
	if err != nil {
		t.Fatalf("failed to read new WRPRC JWS: %v", err)
	}
	jwsParts := strings.Split(string(newWRPRCJWS), ".")
	if len(jwsParts) != 3 {
		t.Fatalf("invalid JWS format for new WRPRC")
	}
	newPayloadBytes, err := base64.RawURLEncoding.DecodeString(jwsParts[1])
	if err != nil {
		t.Fatalf("failed to decode new WRPRC payload: %v", err)
	}

	var formattedJSON bytes.Buffer
	_ = json.Indent(&formattedJSON, newPayloadBytes, "", "  ")

	fmt.Printf("\n=== [DECODED PAYLOAD OF THE NEW WRPRC: %s] ===\n", newWRPRCID)
	fmt.Printf("%s\n", formattedJSON.String())
}
