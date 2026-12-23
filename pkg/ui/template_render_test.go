// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// TestTemplateRender_AllPages validates that every template in the UI handler can be rendered
// without errors across every shipped theme, with special assertions on operator_review.html.
func TestTemplateRender_AllPages(t *testing.T) {
	themes := shippedThemes()
	for _, theme := range themes {
		t.Run("Theme_"+theme, func(t *testing.T) {
			tempDir := t.TempDir()
			repo, err := repository.NewFileRepository(tempDir)
			if err != nil {
				t.Fatalf("creating repo: %v", err)
			}
			h, err := ui.NewUIHandler(repo, "http://localhost:8080", theme)
			if err != nil {
				t.Fatalf("creating UIHandler for theme %s: %v", theme, err)
			}

			now := time.Now().UTC()
			userDeclarant := &model.User{
				ID:             "usr-1",
				Username:       "declarant_alice",
				DisplayName:    "Alice Dupont",
				Email:          "alice@test-corp.example",
				Role:           model.RoleDeclarant,
				WRPIdentifiers: []string{"FR-SIREN-000000026"},
			}
			userOperator := &model.User{
				ID:          "usr-2",
				Username:    "operator_bob",
				DisplayName: "Bob Martin",
				Email:       "bob@eudi-registry.example",
				Role:        model.RoleOperator,
			}
			userAdmin := &model.User{
				ID:          "usr-3",
				Username:    "admin_root",
				DisplayName: "Admin Root",
				Email:       "admin@eudi-registry.example",
				Role:        model.RoleAdmin,
			}

			wrpSample := &model.WalletRelyingParty{
				Identifier:   "FR-SIREN-000000026",
				LegalName:    "Test Corporation SAS",
				TradeName:    "Test Corp",
				Country:      "FR",
				URL:          "https://test-corp.example",
				Status:       model.WRPStatusRegistered,
				Version:      1,
				RegisteredAt: now,
				UpdatedAt:    now,
				Identifiers: []model.Identifier{
					{Type: "SIREN", Value: "000000026"},
				},
				Services: []model.WalletRelyingPartyService{
					{
						ServiceIdentifier: "srv-auth",
						ServiceTradeName:  "Auth Service",
						DNSNames:          []string{"auth.test-corp.example", "api.test-corp.example"},
						Entitlements:      []string{"Service_Provider"},
						Status:            "ACTIVE",
					},
				},
			}

			// Request with 3 domain validations: 1 pending, 1 verified, 1 manual_override
			pendingToken := "tok-challenge-pending-999"
			reqSample := &model.Request{
				RequestID:     "req-test-123",
				WRPIdentifier: "FR-SIREN-000000026",
				Type:          model.ReqTypeUpdateIdentity,
				Status:        model.ReqStatusUnderReview,
				SubmittedBy:   "declarant_alice",
				SubmittedAt:   &now,
				InitiatorRole: "DECLARANT",
				Proposed:      *wrpSample,
				DomainValidations: map[string]*model.DomainValidationEntry{
					"pending.test-corp.example": {
						Domain:      "pending.test-corp.example",
						TXTRecord:   "_eudi-registrar.pending.test-corp.example",
						ExpectedTXT: pendingToken,
						Status:      "pending",
					},
					"auth.test-corp.example": {
						Domain:      "auth.test-corp.example",
						TXTRecord:   "_eudi-registrar.auth.test-corp.example",
						ExpectedTXT: "tok-verified-888",
						Status:      "verified",
						VerifiedBy:  "operator_bob",
						VerifiedAt:  &now,
					},
					"override.test-corp.example": {
						Domain:      "override.test-corp.example",
						TXTRecord:   "_eudi-registrar.override.test-corp.example",
						ExpectedTXT: "tok-override-777",
						Status:      "manual_override",
						VerifiedBy:  "operator_bob",
						VerifiedAt:  &now,
						Comment:     "WHOIS exemption granted",
					},
				},
				CreatedAt: now,
				UpdatedAt: now,
			}

			// Map of template tests
			templateDataMap := map[string]any{
				"home.html": ui.BaseViewData{
					Lang:       "fr",
					CurrentNav: "home",
					PageTitle:  "Home",
					User:       userDeclarant,
					Stats: ui.StatsData{
						WRPCount:         1,
						ServiceCount:     1,
						IntendedUseCount: 1,
					},
					DebugEnabled: true,
				},
				"services.html": ui.ServicesViewData{
					Lang:          "fr",
					CurrentNav:    "services",
					PageTitle:     "Services",
					TotalServices: 1,
					TotalPages:    1,
					CurrentPage:   1,
				},
				"service_detail.html": ui.ServiceDetailViewData{
					Lang:       "fr",
					CurrentNav: "services",
					PageTitle:  "Service detail",
					Service:    &wrpSample.Services[0],
					WRP:        wrpSample,
				},
				"wrp_detail.html": ui.WRPDetailViewData{
					Lang:       "fr",
					CurrentNav: "services",
					PageTitle:  "WRP detail",
					WRP:        wrpSample,
				},
				"trust.html": ui.BaseViewData{
					Lang:       "fr",
					CurrentNav: "trust",
					PageTitle:  "Trust information",
				},
				"registration_policy.html": ui.BaseViewData{
					Lang:       "fr",
					CurrentNav: "policy",
					PageTitle:  "Policy",
				},
				"policies_general_access.html": ui.BaseViewData{
					Lang:       "fr",
					CurrentNav: "policy",
					PageTitle:  "General access policy",
				},
				"accessibility.html": ui.BaseViewData{
					Lang:       "fr",
					CurrentNav: "accessibility",
					PageTitle:  "Accessibility",
				},
				"legal_notice.html": ui.BaseViewData{
					Lang:       "fr",
					CurrentNav: "legal-notice",
					PageTitle:  "Legal notice",
				},
				"personal_data.html": ui.PersonalDataViewData{
					BaseViewData: ui.BaseViewData{
						Lang:       "fr",
						CurrentNav: "personal-data",
						PageTitle:  "Personal data",
					},
					KeyRetention: "7 jours", DeliveredRetention: "30 jours", UndeliveredRetention: "90 jours",
				},
				"cookies.html": ui.CookiesViewData{
					BaseViewData: ui.BaseViewData{
						Lang:       "fr",
						CurrentNav: "cookies",
						PageTitle:  "Cookies",
					},
					OIDCSessionMax:  "8 heures",
					OIDCSessionIdle: "30 minutes",
				},
				"login.html": ui.LoginViewData{
					Lang:       "fr",
					CurrentNav: "login",
					PageTitle:  "Sign in",
					CSRFToken:  "dummy-csrf",
					AuthMode:   "mock",
				},
				"declarant_home.html": ui.DeclarantHomeViewData{
					Lang:       "fr",
					CurrentNav: "declarant",
					PageTitle:  "My area",
					User:       userDeclarant,
					WRPs:       []*model.WalletRelyingParty{wrpSample},
					CSRFToken:  "dummy-csrf",
				},
				"new_request.html": ui.NewRequestViewData{
					BaseViewData: ui.BaseViewData{
						Lang:       "fr",
						CurrentNav: "new-request",
						PageTitle:  "New request",
						User:       userDeclarant,
						CSRFToken:  "dummy-csrf",
					},
				},
				"request_detail.html": ui.RequestDetailViewData{
					Lang:       "fr",
					CurrentNav: "declarant",
					PageTitle:  "Request detail",
					User:       userDeclarant,
					Request:    reqSample,
					CSRFToken:  "dummy-csrf",
				},
				"certificates.html": ui.CertificatesViewData{
					Lang:         "fr",
					CurrentNav:   "declarant",
					PageTitle:    "My certificates",
					User:         userDeclarant,
					SelectedWRP:  wrpSample,
					SANDNSNames:  []string{"auth.test-corp.example", "api.test-corp.example"},
					CSRFToken:    "dummy-csrf",
					DebugEnabled: true,
				},
				"domains.html": ui.DomainsViewData{
					Lang:       "fr",
					CurrentNav: "declarant",
					PageTitle:  "Service domain names",
					User:       userDeclarant,
					WRP:        wrpSample,
					Service:    &wrpSample.Services[0],
					CSRFToken:  "dummy-csrf",
				},
				"operator_queue.html": ui.OperatorFileViewData{
					Lang:       "fr",
					CurrentNav: "operator",
					PageTitle:  "Operator queue",
					User:       userOperator,
					CSRFToken:  "dummy-csrf",
				},
				"operator_review.html": ui.OperatorInstructionViewData{
					Lang:        "fr",
					CurrentNav:  "operator",
					PageTitle:   "Request review",
					User:        userOperator,
					Request:     reqSample,
					ExistingWRP: wrpSample,
					CSRFToken:   "dummy-csrf",
				},
				"operator_wrp.html": ui.OperatorWRPViewData{
					Lang:       "fr",
					CurrentNav: "operator",
					PageTitle:  "WRP management",
					User:       userOperator,
					WRP:        wrpSample,
					CSRFToken:  "dummy-csrf",
				},
				"operator_surveillance.html": ui.OperatorSurveillanceViewData{
					Lang:       "fr",
					CurrentNav: "operator",
					PageTitle:  "Post-registration monitoring",
					User:       userOperator,
					CSRFToken:  "dummy-csrf",
				},
				"admin_accounts.html": map[string]any{
					"Lang":       "fr",
					"CurrentNav": "admin",
					"PageTitle":  "Account management",
					"User":       userAdmin,
					"Users":      []*model.User{userAdmin, userOperator, userDeclarant},
					"CSRFToken":  "dummy-csrf",
				},
				"admin_oidc.html": map[string]any{
					"Lang":       "fr",
					"CurrentNav": "admin",
					"PageTitle":  "OIDC providers",
					"User":       userAdmin,
					"CSRFToken":  "dummy-csrf",
					"Providers": map[string]ui.AdminOIDCProviderView{
						"entraid": {Enabled: true, TenantID: "00000000-0000-4000-8000-000000000001", ClientID: "00000000-0000-4000-8000-000000000002", AllowedDomains: []string{"example.org"}},
					},
				},
				"admin_audit.html": map[string]any{
					"Lang":       "fr",
					"CurrentNav": "admin",
					"PageTitle":  "Audit log",
					"User":       userAdmin,
					"CSRFToken":  "dummy-csrf",
				},
				"admin_debug.html": map[string]any{
					"Lang":         "fr",
					"CurrentNav":   "admin",
					"PageTitle":    "Debug",
					"User":         userAdmin,
					"CSRFToken":    "dummy-csrf",
					"WRPs":         []*model.WalletRelyingParty{wrpSample},
					"Requests":     []*model.Request{reqSample},
					"Certificates": []model.CertificateHistoryEntry{},
					"DebugEnabled": true,
				},
				"admin_debug_preview.html": map[string]any{
					"Lang":       "fr",
					"CurrentNav": "admin",
					"PageTitle":  "Preview debug",
					"User":       userAdmin,
					"CSRFToken":  "dummy-csrf",
					"Preview": &model.EntityDeletePreview{
						EntityID:  "FR-SIREN-000000026",
						LegalName: "Test Corporation SAS",
						TableCounts: map[string]int{
							"wrp_entities":   1,
							"wrp_versions":   1,
							"certificates":   1,
							"encrypted_keys": 1,
							"requests":       1,
							"sessions":       1,
						},
						RevokedIndices: []int{0},
						RevokedSerials: []string{"0123456789ABCDEF"},
					},
					"DebugEnabled": true,
				},
				"error.html": ui.ErrorPageViewData{
					BaseViewData: ui.BaseViewData{
						Lang:      "fr",
						PageTitle: "Error",
					},
					Title:   "An error occurred",
					Message: "Detailed description of the incident",
					Detail:  "Internal error code 500",
				},
			}

			// Render every template
			for pageName, viewData := range templateDataMap {
				t.Run(pageName, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodGet, "/test", nil)
					rec := httptest.NewRecorder()

					// Call handler's renderTemplate
					h.RenderTemplateForTest(rec, req, pageName, viewData)

					if rec.Code != http.StatusOK {
						t.Fatalf("template %s failed with HTTP status %d: %s", pageName, rec.Code, rec.Body.String())
					}

					body := rec.Body.String()
					if len(body) == 0 {
						t.Fatalf("template %s produced empty body", pageName)
					}
					assertNoInlineCode(t, theme+"/"+pageName, body)

					// Specific assertions for operator_review.html
					if pageName == "operator_review.html" {
						// 1. ExpectedTXT token must be present in HTML
						if !strings.Contains(body, pendingToken) {
							t.Errorf("operator_review.html: expected HTML to contain ExpectedTXT %q", pendingToken)
						}

						// 2. Expected DNS record text
						expectedRecord := "_eudi-registrar.pending.test-corp.example IN TXT \"" + pendingToken + "\""
						if !strings.Contains(body, expectedRecord) {
							t.Errorf("operator_review.html: expected HTML to contain %q", expectedRecord)
						}

						// 3. Exemption form present for the pending domain
						if !strings.Contains(body, "/domains/override") {
							t.Errorf("operator_review.html: expected override form action /domains/override")
						}

						// 4. Badges ✓ DNS TXT and ✓ Dérogation (French catalogue text)
						if !strings.Contains(body, "✓ DNS TXT") {
							t.Errorf("operator_review.html: expected badge '✓ DNS TXT'")
						}
						if !strings.Contains(body, "✓ Dérogation") {
							t.Errorf("operator_review.html: expected badge '✓ Dérogation'")
						}

						// 5. Comment and verifier present
						if !strings.Contains(body, "WHOIS exemption granted") {
							t.Errorf("operator_review.html: expected comment 'WHOIS exemption granted'")
						}
						if !strings.Contains(body, "operator_bob") {
							t.Errorf("operator_review.html: expected verified by 'operator_bob'")
						}

						// 6. Decision buttons present
						if !strings.Contains(body, "btnAccept") && !strings.Contains(body, "Accepter") {
							t.Errorf("operator_review.html: expected decision button ACCEPT")
						}
						if !strings.Contains(body, "✕ Refuser") {
							t.Errorf("operator_review.html: expected decision button Refuser")
						}
					}
				})
			}
		})
	}
}

// TestEndToEnd_ManualOverride_Issuance_SAN tests the complete lifecycle:
// Unverified domain -> ACCEPT blocked (400) -> Manual override granted -> ACCEPT succeeds ->
// WRPAC certificate is issued and contains the domain in SAN dNSName (verified via OpenSSL).
func TestEndToEnd_ManualOverride_Issuance_SAN(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	seedRegisteredWRP(t, repo)

	// Add second operator charlie for four-eyes requirement
	charlie := &model.User{
		ID:          "usr-charlie-san",
		Username:    "operator_charlie",
		DisplayName: "Charlie Operator",
		Email:       "charlie@eudi-registry.example",
		Role:        model.RoleOperator,
		Status:      model.UserStatusActive,
	}
	_ = repo.SaveUser(charlie)

	now := time.Now().UTC()
	reqID := "req-e2e-override-san"
	targetDomain := "portal.test-corp.example"

	req := &model.Request{
		RequestID:     reqID,
		WRPIdentifier: "FR-SIREN-000000026",
		Type:          model.ReqTypeUpdateIdentity,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		SubmittedAt:   &now,
		InitiatorRole: "DECLARANT",
		Proposed: model.WalletRelyingParty{
			Identifier: "FR-SIREN-000000026",
			LegalName:  "Test Corporation SAS",
			TradeName:  "Test Corp",
			Country:    "FR",
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-auth",
					ServiceTradeName:  "Auth Portal",
					DNSNames:          []string{targetDomain},
					Entitlements:      []string{"Service_Provider"},
					Status:            "ACTIVE",
				},
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	req.InitDomainValidations()
	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("saving request: %v", err)
	}

	bobToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("auth bob failed: %v", err)
	}
	charlieToken, _, err := authSvc.Authenticate("operator_charlie")
	if err != nil {
		t.Fatalf("auth charlie failed: %v", err)
	}

	csrfBob := authSvc.GenerateCSRFToken(bobToken)
	csrfCharlie := authSvc.GenerateCSRFToken(charlieToken)

	// Step 1: Decision ACCEPT while domain is pending -> MUST return HTTP 400
	decForm := url.Values{}
	decForm.Set("csrf_token", csrfBob)
	decForm.Set("action", "ACCEPT")
	decForm.Set("check_legal_name", "1")
	decForm.Set("check_identifiers", "1")
	decForm.Set("check_url", "1")
	decForm.Set("check_mandate", "1")
	decForm.Set("check_entitlements", "1")
	decForm.Set("check_intermediary", "1")
	decForm.Set("check_no_other_registration", "1")

	httpReq1 := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/decision", strings.NewReader(decForm.Encode()))
	httpReq1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq1.AddCookie(&http.Cookie{Name: "session_token", Value: bobToken})
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, httpReq1)

	if rec1.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 when deciding unvalidated domain, got %d", rec1.Code)
	}
	if !strings.Contains(rec1.Body.String(), targetDomain) {
		t.Errorf("expected rejection to mention unverified domain %q, got: %s", targetDomain, rec1.Body.String())
	}

	// Step 2: Operator grants manual override with justified comment
	overrideForm := url.Values{}
	overrideForm.Set("csrf_token", csrfBob)
	overrideForm.Set("domain", targetDomain)
	overrideForm.Set("comment", "Exemption granted after WHOIS check and national authority review")

	httpReq2 := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/domains/override", strings.NewReader(overrideForm.Encode()))
	httpReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq2.AddCookie(&http.Cookie{Name: "session_token", Value: bobToken})
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, httpReq2)

	if rec2.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect after override, got %d", rec2.Code)
	}

	// Verify request state in repo
	updatedReq, _ := repo.GetRequest(reqID)
	valEntry := updatedReq.DomainValidations[targetDomain]
	if valEntry == nil || valEntry.Status != "manual_override" {
		t.Fatalf("expected domain validation status manual_override, got %+v", valEntry)
	}

	// Step 3: Operator charlie submits ACCEPT decision -> MUST succeed
	decForm.Set("csrf_token", csrfCharlie)
	httpReq3 := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/decision", strings.NewReader(decForm.Encode()))
	httpReq3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq3.AddCookie(&http.Cookie{Name: "session_token", Value: charlieToken})
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, httpReq3)

	if rec3.Code != http.StatusSeeOther && rec3.Code != http.StatusOK {
		t.Fatalf("expected decision acceptance to succeed, got %d (body: %s)", rec3.Code, rec3.Body.String())
	}

	// Step 4: Verify that WRPAC certificate was issued with SAN dNSName = targetDomain
	wrp, err := repo.GetWRP("FR-SIREN-000000026")
	if err != nil || wrp == nil || len(wrp.Certificates) == 0 {
		t.Fatalf("expected issued certificates in repo for WRP, err=%v wrp=%v", err, wrp)
	}

	var wrpacCertBytes []byte
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" {
			data, err := repo.GetWRPACCert("FR-SIREN-000000026", c.SerialHex)
			if err == nil && len(data) > 0 {
				wrpacCertBytes = data
				break
			}
		}
	}
	if len(wrpacCertBytes) == 0 {
		t.Fatalf("active WRPAC certificate not found among certificates: %+v", wrp.Certificates)
	}

	// Verify with Go crypto/x509
	block, _ := pem.Decode(wrpacCertBytes)
	if block == nil {
		t.Fatalf("failed decoding WRPAC PEM block")
	}
	parsedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed parsing WRPAC X.509 cert: %v", err)
	}

	foundInX509 := false
	for _, dns := range parsedCert.DNSNames {
		if dns == targetDomain {
			foundInX509 = true
			break
		}
	}
	if !foundInX509 {
		t.Errorf("parsed X.509 DNSNames does not contain %q: got %v", targetDomain, parsedCert.DNSNames)
	}

	// Verify using system openssl command: openssl x509 -noout -ext subjectAltName
	cmd := exec.Command("openssl", "x509", "-noout", "-ext", "subjectAltName")
	cmd.Stdin = bytes.NewReader(wrpacCertBytes)
	opensslOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("executing openssl command: %v (output: %s)", err, string(opensslOut))
	}
	opensslStr := string(opensslOut)
	if !strings.Contains(opensslStr, "DNS:"+targetDomain) {
		t.Errorf("openssl x509 -noout -ext subjectAltName output does not contain DNS:%s\nOutput:\n%s", targetDomain, opensslStr)
	}
}
