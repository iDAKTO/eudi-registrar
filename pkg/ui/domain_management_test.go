// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func getCSRFToken(authSvc *auth.Service, token string) string {
	return authSvc.GenerateCSRFToken(token)
}

func seedRegisteredWRP(t *testing.T, repo *repository.FileRepository) *model.WalletRelyingParty {
	t.Helper()
	now := time.Now().UTC()
	wrp := &model.WalletRelyingParty{
		Identifier:   "FR-SIREN-000000026",
		LegalName:    "Test Corporation SAS",
		TradeName:    "Test Corp",
		Country:      "FR",
		URL:          "https://test-corp.example",
		Contact:      &model.ElectronicAddress{Email: "contact@test-corp.example"},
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
				DNSNames:          []string{"auth.test-corp.example"},
				Entitlements:      []string{"Service_Provider"},
				Status:            "ACTIVE",
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "use-01",
						Status:        "ACTIVE",
						Purpose: []model.LanguageString{
							{Lang: "fr", Value: "Authentification"},
						},
						PrivacyPolicy: model.Policy{PolicyURI: "https://test-corp.example/privacy"},
						Credentials: []model.Credential{{
							Format: "dc+sd-jwt",
							Type:   "urn:eudi:pid:1",
							Claims: []model.Claim{{Path: []any{"family_name"}}},
						}},
					},
				},
			},
		},
	}
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("saving registered WRP: %v", err)
	}
	return wrp
}

func TestDeclarant_DomainManagement_Page(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	seedRegisteredWRP(t, repo)

	token, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("auth failed: %v", err)
	}

	csrfVal := getCSRFToken(authSvc, token)

	// 1. GET /declarant/domains
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/domains?wrp=FR-SIREN-000000026", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /declarant/domains, got %d", recGet.Code)
	}
	if !strings.Contains(recGet.Body.String(), "auth.test-corp.example") {
		t.Errorf("expected GET page to contain auth.test-corp.example")
	}

	// 2. POST with invalid domain (wildcard)
	formBad := url.Values{}
	formBad.Set("csrf_token", csrfVal)
	formBad.Set("wrp", "FR-SIREN-000000026")
	formBad.Set("service_id", "srv-auth")
	formBad.Add("dns_names[]", "*.test-corp.example")

	reqBad := httptest.NewRequest(http.MethodPost, "/declarant/domains", strings.NewReader(formBad.Encode()))
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBad.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	recBad := httptest.NewRecorder()
	router.ServeHTTP(recBad, reqBad)

	if !strings.Contains(recBad.Body.String(), "wildcard") && !strings.Contains(recBad.Body.String(), "invalid") {
		t.Errorf("expected wildcard rejection error message, got %s", recBad.Body.String())
	}

	// 3. POST with valid domains (1 existing + 1 new)
	formOK := url.Values{}
	formOK.Set("csrf_token", csrfVal)
	formOK.Set("wrp", "FR-SIREN-000000026")
	formOK.Set("service_id", "srv-auth")
	formOK.Add("dns_names[]", "auth.test-corp.example")
	formOK.Add("dns_names[]", "sso.test-corp.example")

	reqOK := httptest.NewRequest(http.MethodPost, "/declarant/domains", strings.NewReader(formOK.Encode()))
	reqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOK.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	recOK := httptest.NewRecorder()
	router.ServeHTTP(recOK, reqOK)

	if recOK.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303 after submission, got %d (body: %s)", recOK.Code, recOK.Body.String())
	}

	// Verify request was created in repo
	reqs, _, err := repo.ListRequests(repository.RequestFilter{WRPIdentifier: "FR-SIREN-000000026"})
	if err != nil || len(reqs) == 0 {
		t.Fatalf("expected request in repo, got err=%v count=%d", err, len(reqs))
	}
	submittedReq := reqs[0]
	if submittedReq.Type != model.ReqTypeUpdateIdentity {
		t.Errorf("expected UPDATE_IDENTITY request type, got %s", submittedReq.Type)
	}
	if submittedReq.InitiatorRole != "DECLARANT" {
		t.Errorf("expected initiator role DECLARANT, got %s", submittedReq.InitiatorRole)
	}

	// Check domain validations
	if len(submittedReq.DomainValidations) != 2 {
		t.Fatalf("expected 2 domain validations, got %d", len(submittedReq.DomainValidations))
	}
	existingEntry := submittedReq.DomainValidations["auth.test-corp.example"]
	if existingEntry == nil || existingEntry.Status != "verified" {
		t.Errorf("expected existing domain to be verified, got %+v", existingEntry)
	}
	newEntry := submittedReq.DomainValidations["sso.test-corp.example"]
	if newEntry == nil || newEntry.Status != "pending" || newEntry.ExpectedTXT == "" {
		t.Errorf("expected new domain to be pending with non-empty token, got %+v", newEntry)
	}

	// Check audit log
	audits, _ := repo.ListAudit(repository.AuditFilter{})
	foundAudit := false
	for _, a := range audits {
		if a.Action == "DNS_NAMES_CHANGED" && a.TargetID == submittedReq.RequestID {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Errorf("expected DNS_NAMES_CHANGED audit log for request %s", submittedReq.RequestID)
	}
}

func TestOperator_DNSVerification_And_ManualOverride(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	seedRegisteredWRP(t, repo)

	// Create request with 1 pending domain
	now := time.Now().UTC()
	reqID := "req-domain-test-01"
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
			Country:    "FR",
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-auth",
					DNSNames:          []string{"auth.test-corp.example", "api.test-corp.example"},
					Entitlements:      []string{"Service_Provider"},
				},
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	req.InitDomainValidations()
	tokenAPI := "token-challenge-api-12345"
	req.DomainValidations["api.test-corp.example"].ExpectedTXT = tokenAPI
	req.DomainValidations["auth.test-corp.example"].Status = "verified"

	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("saving request: %v", err)
	}

	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("auth failed: %v", err)
	}
	csrfVal := getCSRFToken(authSvc, opToken)

	// 1. Mock LookupTXTFunc to return matching token for api.test-corp.example
	oldLookup := ui.LookupTXTFunc
	defer func() { ui.LookupTXTFunc = oldLookup }()

	ui.LookupTXTFunc = func(name string) ([]string, error) {
		if strings.HasPrefix(name, "_eudi-registrar.api.test-corp.example") {
			return []string{fmt.Sprintf(`"%s"`, tokenAPI)}, nil
		}
		return nil, fmt.Errorf("domain not found: %s", name)
	}

	// Trigger POST /operator/requests/{id}/domains/verify
	verifyForm := url.Values{}
	verifyForm.Set("csrf_token", csrfVal)
	reqVerify := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/domains/verify", strings.NewReader(verifyForm.Encode()))
	reqVerify.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqVerify.AddCookie(&http.Cookie{Name: "session_token", Value: opToken})
	recVerify := httptest.NewRecorder()
	router.ServeHTTP(recVerify, reqVerify)

	if recVerify.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303 after DNS verify, got %d", recVerify.Code)
	}

	updatedReq, _ := repo.GetRequest(reqID)
	if updatedReq.DomainValidations["api.test-corp.example"].Status != "verified" {
		t.Errorf("expected api.test-corp.example to be verified, got %s", updatedReq.DomainValidations["api.test-corp.example"].Status)
	}
	if updatedReq.DomainValidations["api.test-corp.example"].VerifiedBy != "operator_bob" {
		t.Errorf("expected VerifiedBy operator_bob, got %s", updatedReq.DomainValidations["api.test-corp.example"].VerifiedBy)
	}

	// 2. Test manual override
	// Reset to pending
	updatedReq.DomainValidations["api.test-corp.example"].Status = "pending"
	_ = repo.SaveRequest(updatedReq)

	// Empty comment -> rejected 400
	overrideBad := url.Values{}
	overrideBad.Set("csrf_token", csrfVal)
	overrideBad.Set("domain", "api.test-corp.example")
	overrideBad.Set("comment", "")

	reqOverrideBad := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/domains/override", strings.NewReader(overrideBad.Encode()))
	reqOverrideBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOverrideBad.AddCookie(&http.Cookie{Name: "session_token", Value: opToken})
	recOverrideBad := httptest.NewRecorder()
	router.ServeHTTP(recOverrideBad, reqOverrideBad)

	if recOverrideBad.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 when override comment is empty, got %d", recOverrideBad.Code)
	}

	// Valid comment -> status "manual_override"
	overrideOK := url.Values{}
	overrideOK.Set("csrf_token", csrfVal)
	overrideOK.Set("domain", "api.test-corp.example")
	overrideOK.Set("comment", "Manual WHOIS check certified compliant")

	reqOverrideOK := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/domains/override", strings.NewReader(overrideOK.Encode()))
	reqOverrideOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOverrideOK.AddCookie(&http.Cookie{Name: "session_token", Value: opToken})
	recOverrideOK := httptest.NewRecorder()
	router.ServeHTTP(recOverrideOK, reqOverrideOK)

	if recOverrideOK.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect 303 after manual override, got %d", recOverrideOK.Code)
	}

	overrideReq, _ := repo.GetRequest(reqID)
	entry := overrideReq.DomainValidations["api.test-corp.example"]
	if entry.Status != "manual_override" {
		t.Errorf("expected status manual_override, got %s", entry.Status)
	}
	if entry.Comment != "Manual WHOIS check certified compliant" {
		t.Errorf("expected override comment, got %s", entry.Comment)
	}

	// Check audit log for DOMAIN_VALIDATION_OVERRIDE
	audits, _ := repo.ListAudit(repository.AuditFilter{})
	foundOverrideAudit := false
	for _, a := range audits {
		if a.Action == "DOMAIN_VALIDATION_OVERRIDE" && a.TargetID == reqID {
			foundOverrideAudit = true
			break
		}
	}
	if !foundOverrideAudit {
		t.Errorf("expected DOMAIN_VALIDATION_OVERRIDE audit log")
	}
}

func TestOperator_Decision_BlocksOnUnvalidatedDomains(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	seedRegisteredWRP(t, repo)

	now := time.Now().UTC()
	reqID := "req-domain-decision-01"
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
			Country:    "FR",
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-auth",
					DNSNames:          []string{"unverified.test-corp.example"},
					Entitlements:      []string{"Service_Provider"},
				},
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	req.InitDomainValidations()
	_ = repo.SaveRequest(req)

	opToken, _, _ := authSvc.Authenticate("operator_bob")
	csrfVal := getCSRFToken(authSvc, opToken)

	// Attempt ACCEPT while unverified.test-corp.example is pending
	decisionForm := url.Values{}
	decisionForm.Set("csrf_token", csrfVal)
	decisionForm.Set("action", "ACCEPT")
	decisionForm.Set("check_legal_name", "1")
	decisionForm.Set("check_identifiers", "1")
	decisionForm.Set("check_url", "1")
	decisionForm.Set("check_mandate", "1")
	decisionForm.Set("check_entitlements", "1")
	decisionForm.Set("check_intermediary", "1")
	decisionForm.Set("check_no_other_registration", "1")

	reqDec := httptest.NewRequest(http.MethodPost, "/operator/requests/"+reqID+"/decision", strings.NewReader(decisionForm.Encode()))
	reqDec.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDec.AddCookie(&http.Cookie{Name: "session_token", Value: opToken})
	recDec := httptest.NewRecorder()
	router.ServeHTTP(recDec, reqDec)

	if recDec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 blocking ACCEPT when domain is pending, got %d (body: %s)", recDec.Code, recDec.Body.String())
	}
	if !strings.Contains(recDec.Body.String(), "unverified.test-corp.example") {
		t.Errorf("expected missing domain name in error message, got %s", recDec.Body.String())
	}
}

func TestOperator_FourEyes_And_Initiative(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	seedRegisteredWRP(t, repo)

	// Add second operator charlie
	charlie := &model.User{
		ID:          "usr-charlie",
		Username:    "operator_charlie",
		DisplayName: "Charlie Durand",
		Email:       "charlie.durand@eudi-registry.example",
		Role:        model.RoleOperator,
		Status:      model.UserStatusActive,
	}
	if err := repo.SaveUser(charlie); err != nil {
		t.Fatalf("saving operator charlie: %v", err)
	}

	bobToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("auth bob failed: %v", err)
	}
	charlieToken, _, err := authSvc.Authenticate("operator_charlie")
	if err != nil {
		t.Fatalf("auth charlie failed: %v", err)
	}

	csrfVal := getCSRFToken(authSvc, bobToken)

	// 1. Bob initiates domain modification on registered WRP
	formInit := url.Values{}
	formInit.Set("csrf_token", csrfVal)
	formInit.Set("service_id", "srv-auth")
	formInit.Set("dns_names", "auth.test-corp.example, new-sso.test-corp.example")
	formInit.Set("comment", "Update following infrastructure audit")

	reqInit := httptest.NewRequest(http.MethodPost, "/operator/wrp/FR-SIREN-000000026/domains", strings.NewReader(formInit.Encode()))
	reqInit.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqInit.AddCookie(&http.Cookie{Name: "session_token", Value: bobToken})
	recInit := httptest.NewRecorder()
	router.ServeHTTP(recInit, reqInit)

	if recInit.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect after operator domain initiative, got %d", recInit.Code)
	}

	reqs, _, _ := repo.ListRequests(repository.RequestFilter{WRPIdentifier: "FR-SIREN-000000026"})
	var opReq *model.Request
	for _, r := range reqs {
		if r.InitiatorRole == "OPERATOR_INITIATIVE" {
			opReq = r
			break
		}
	}
	if opReq == nil {
		t.Fatalf("expected request with InitiatorRole OPERATOR_INITIATIVE")
	}
	if opReq.SubmittedBy != "operator_bob" {
		t.Errorf("expected SubmittedBy operator_bob, got %s", opReq.SubmittedBy)
	}
	if !opReq.OperatorModified {
		t.Errorf("expected OperatorModified=true")
	}

	// Advance status to UNDER_REVIEW so decision can be processed
	opReq.Status = model.ReqStatusUnderReview
	// Mark new domain as manual override so domain validation passes
	opReq.DomainValidations["new-sso.test-corp.example"].Status = "manual_override"
	_ = repo.SaveRequest(opReq)

	// 2. Bob attempts to ACCEPT his OWN request -> 403 Forbidden (Four-eyes rule!)
	decisionForm := url.Values{}
	decisionForm.Set("csrf_token", csrfVal)
	decisionForm.Set("action", "ACCEPT")
	decisionForm.Set("check_legal_name", "1")
	decisionForm.Set("check_identifiers", "1")
	decisionForm.Set("check_url", "1")
	decisionForm.Set("check_mandate", "1")
	decisionForm.Set("check_entitlements", "1")
	decisionForm.Set("check_intermediary", "1")
	decisionForm.Set("check_no_other_registration", "1")

	reqBobAccept := httptest.NewRequest(http.MethodPost, "/operator/requests/"+opReq.RequestID+"/decision", strings.NewReader(decisionForm.Encode()))
	reqBobAccept.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBobAccept.AddCookie(&http.Cookie{Name: "session_token", Value: bobToken})
	recBobAccept := httptest.NewRecorder()
	router.ServeHTTP(recBobAccept, reqBobAccept)

	if recBobAccept.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 Forbidden for operator accepting own request, got %d", recBobAccept.Code)
	}
	if !strings.Contains(recBobAccept.Body.String(), "four-eyes") && !strings.Contains(recBobAccept.Body.String(), "decide on their own request") {
		t.Errorf("expected four-eyes error message, got %s", recBobAccept.Body.String())
	}

	// 3. Charlie (second operator) accepts -> SUCCESS
	csrfCharlie := getCSRFToken(authSvc, charlieToken)
	decisionForm.Set("csrf_token", csrfCharlie)

	reqCharlieAccept := httptest.NewRequest(http.MethodPost, "/operator/requests/"+opReq.RequestID+"/decision", strings.NewReader(decisionForm.Encode()))
	reqCharlieAccept.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCharlieAccept.AddCookie(&http.Cookie{Name: "session_token", Value: charlieToken})
	recCharlieAccept := httptest.NewRecorder()
	router.ServeHTTP(recCharlieAccept, reqCharlieAccept)

	if recCharlieAccept.Code != http.StatusSeeOther && recCharlieAccept.Code != http.StatusOK {
		t.Fatalf("expected success for second operator accepting request, got %d (body: %s)", recCharlieAccept.Code, recCharlieAccept.Body.String())
	}
}
