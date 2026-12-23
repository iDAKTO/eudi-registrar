// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/workflow"
)

// TestOperator_DeclarantForbidden verifies that a declarant cannot access any operator endpoint (403 Forbidden).
func TestOperator_DeclarantForbidden(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)

	declarantToken, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("authenticating declarant: %v", err)
	}
	cookie, csrfToken := getSessionAndCSRF(router, declarantToken)

	// Seed a test request
	testReq := &model.Request{
		RequestID:     "req-test-forbidden",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: "FR-SIREN-000000026",
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		CreatedAt:     time.Now().UTC(),
		Proposed: model.WalletRelyingParty{
			Identifier: "FR-SIREN-000000026",
			LegalName:  "Forbidden Test Corp",
		},
	}
	_ = repo.SaveRequest(testReq)

	endpoints := []struct {
		method string
		path   string
		body   url.Values
	}{
		{"GET", "/operator", nil},
		{"GET", "/operator/requests/req-test-forbidden", nil},
		{"POST", "/operator/requests/req-test-forbidden/assign", url.Values{"assignee": {"declarant_alice"}}},
		{"POST", "/operator/requests/req-test-forbidden/decision", url.Values{"action": {"ACCEPT"}}},
		{"POST", "/operator/requests/req-test-forbidden/comment", url.Values{"comment_message": {"test"}}},
		{"GET", "/operator/requests/req-test-forbidden/mandate", nil},
		{"GET", "/operator/wrp/FR-SIREN-000000026", nil},
		{"POST", "/operator/wrp/FR-SIREN-000000026/revoke-cert", url.Values{"cert_id": {"123"}}},
		{"POST", "/operator/wrp/FR-SIREN-000000026/lifecycle", url.Values{"action": {"SUSPEND"}}},
		{"GET", "/operator/surveillance", nil},
	}

	for _, ep := range endpoints {
		t.Run(fmt.Sprintf("%s %s", ep.method, ep.path), func(t *testing.T) {
			var req *http.Request
			if ep.method == "POST" {
				ep.body.Set("csrf_token", csrfToken)
				req = httptest.NewRequest(ep.method, ep.path, strings.NewReader(ep.body.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			} else {
				req = httptest.NewRequest(ep.method, ep.path, nil)
			}
			req.AddCookie(cookie)

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 Forbidden for declarant on %s %s, got %d", ep.method, ep.path, rec.Code)
			}
		})
	}

	// Also verify unauthenticated access redirects to /login
	t.Run("Unauthenticated Redirects to Login", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/operator", nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 SeeOther for unauthenticated user, got %d", rec.Code)
		}
		loc := rec.Header().Get("Location")
		if !strings.HasPrefix(loc, "/login") {
			t.Fatalf("expected redirect to /login, got %s", loc)
		}
	})
}

// TestOperator_AcceptanceGridEnforcement tests that acceptance requires all 7 checklist items.
func TestOperator_AcceptanceGridEnforcement(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)

	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("authenticating operator: %v", err)
	}
	opCookie, opCSRF := getSessionAndCSRF(router, opToken)

	// Create request with valid Luhn SIREN and contacts
	reqID := "req-grid-test-01"
	wrpID := "FR-SIREN-000000091"
	now := time.Now().UTC()
	reqObj := &model.Request{
		RequestID:     reqID,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrpID,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		CreatedAt:     now,
		BaseVersion:   0,
		Proposed: model.WalletRelyingParty{
			Identifier: wrpID,
			LegalName:  "Verification Grid SA",
			Country:    "FR",
			URL:        "https://grid.example.com",
			SupervisoryAuthority: model.SupervisoryAuthority{
				Name:    "CNIL",
				Country: "FR",
			},
			PostalAddress: &model.PostalAddress{
				StreetAddress: "10 Verification Street",
				PostalCode:    "75001",
				Locality:      "Paris",
				Country:       "FR",
			},
			LegalRepresentative: &model.LegalRepresentative{
				Name:  "Chief Executive Officer",
				Role:  "Directeur",
				Email: "dg@grid.example.com",
			},
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-grid",
					ServiceTradeName:  "Authenticated Grid Service",
					Entitlements:      []string{"Service_Provider"},
					Contact: &model.ElectronicAddress{
						Email: "contact@grid.example.com",
					},
					IntendedUses: []model.IntendedUse{
						{
							IntendedUseID: "iu-grid",
							Purpose:       []model.LanguageString{{Lang: "fr", Value: "Portal access"}},
							PrivacyPolicy: model.Policy{PolicyURI: "https://grid.example.com/privacy"},
							Credentials: []model.Credential{
								{
									Format: "dc+sd-jwt",
									Type:   "urn:eudi:pid:1",
									Claims: []model.Claim{{Path: []any{"family_name"}}},
								},
							},
							Status: "ACTIVE",
						},
					},
					Status: "ACTIVE",
				},
			},
		},
	}
	if err := repo.SaveRequest(reqObj); err != nil {
		t.Fatalf("saving request: %v", err)
	}

	// 1. Operator attempts to accept with only 5 of 7 checkboxes checked -> Must return 400 Bad Request
	incompleteForm := url.Values{
		"csrf_token":         {opCSRF},
		"action":             {"ACCEPT"},
		"check_legal_name":   {"on"},
		"check_identifiers":  {"on"},
		"check_url":          {"on"},
		"check_mandate":      {"on"},
		"check_entitlements": {"on"},
		// missing check_intermediary and check_no_other_registration!
	}
	r1 := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/requests/%s/decision", reqID), strings.NewReader(incompleteForm.Encode()))
	r1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r1.AddCookie(opCookie)
	w1 := httptest.NewRecorder()
	router.ServeHTTP(w1, r1)

	if w1.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request when checklist is incomplete, got %d", w1.Code)
	}

	// 2. Operator posts all 7 criteria checked -> Acceptance succeeds
	completeForm := url.Values{
		"csrf_token":                  {opCSRF},
		"action":                      {"ACCEPT"},
		"check_legal_name":            {"on"},
		"check_identifiers":           {"on"},
		"check_url":                   {"on"},
		"check_mandate":               {"on"},
		"check_entitlements":          {"on"},
		"check_intermediary":          {"on"},
		"check_no_other_registration": {"on"},
	}
	r2 := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/requests/%s/decision", reqID), strings.NewReader(completeForm.Encode()))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2.AddCookie(opCookie)
	w2 := httptest.NewRecorder()
	router.ServeHTTP(w2, r2)

	if w2.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect on successful accept, got %d: %s", w2.Code, w2.Body.String())
	}

	// Verify request is applied
	updatedReq, err := repo.GetRequest(reqID)
	if err != nil || updatedReq == nil {
		t.Fatalf("fetching updated request: %v", err)
	}
	if updatedReq.Status != model.ReqStatusApplied {
		t.Fatalf("expected request status %s, got %s", model.ReqStatusApplied, updatedReq.Status)
	}
	if updatedReq.Decision == nil || updatedReq.Decision.Outcome != "ACCEPTED" {
		t.Fatalf("expected decision outcome ACCEPTED, got %+v", updatedReq.Decision)
	}
	if got := updatedReq.Decision.Reason; got != workflow.AcceptedDecisionReason || strings.Contains(strings.ToLower(got), "complian") {
		t.Fatalf("the stored reason of an acceptance states what was done, not a conformity: %q", got)
	}

	// Verify WRP is created and certificates issued
	wrp, err := repo.GetWRP(wrpID)
	if err != nil || wrp == nil {
		t.Fatalf("fetching WRP: %v", err)
	}
	if wrp.Status != model.WRPStatusRegistered {
		t.Fatalf("expected WRP status %s, got %s", model.WRPStatusRegistered, wrp.Status)
	}
	if len(wrp.Certificates) == 0 {
		t.Fatalf("expected certificates issued for accepted WRP, got 0")
	}

	hasWRPAC := false
	hasWRPRC := false
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" {
			hasWRPAC = true
		}
		if c.Type == "WRPRC" && c.Status == "VALID" {
			hasWRPRC = true
		}
	}
	if !hasWRPAC || !hasWRPRC {
		t.Fatalf("expected at least 1 valid WRPAC and 1 valid WRPRC, got certificates: %+v", wrp.Certificates)
	}
}

// TestOperator_SuspensionWithProportionality tests suspension by operator initiative requiring proportionality assessment.
func TestOperator_SuspensionWithProportionality(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)

	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("authenticating operator: %v", err)
	}
	opCookie, opCSRF := getSessionAndCSRF(router, opToken)

	// Create and accept a WRP first
	wrpID := "FR-SIREN-000000091"
	reqID := "req-prop-test-01"
	reqObj := &model.Request{
		RequestID:     reqID,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrpID,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		CreatedAt:     time.Now().UTC(),
		Proposed: model.WalletRelyingParty{
			Identifier: wrpID,
			LegalName:  "Proportionality Test Corp",
			Country:    "FR",
			URL:        "https://prop.example.com",
			SupervisoryAuthority: model.SupervisoryAuthority{
				Name:    "CNIL",
				Country: "FR",
			},
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-prop",
					ServiceTradeName:  "Service Proport",
					Entitlements:      []string{"Service_Provider"},
					Contact: &model.ElectronicAddress{
						Email: "contact@prop.example.com",
					},
					IntendedUses: []model.IntendedUse{
						{
							IntendedUseID: "iu-prop",
							Purpose:       []model.LanguageString{{Lang: "fr", Value: "Age verification"}},
							PrivacyPolicy: model.Policy{PolicyURI: "https://prop.example.com/privacy"},
							Credentials: []model.Credential{
								{
									Format: "dc+sd-jwt",
									Type:   "urn:eudi:pid:1",
									Claims: []model.Claim{{Path: []any{"family_name"}}},
								},
							},
							Status: "ACTIVE",
						},
					},
					Status: "ACTIVE",
				},
			},
		},
	}
	_ = repo.SaveRequest(reqObj)

	// Accept request
	acceptForm := url.Values{
		"csrf_token":                  {opCSRF},
		"action":                      {"ACCEPT"},
		"check_legal_name":            {"on"},
		"check_identifiers":           {"on"},
		"check_url":                   {"on"},
		"check_mandate":               {"on"},
		"check_entitlements":          {"on"},
		"check_intermediary":          {"on"},
		"check_no_other_registration": {"on"},
	}
	rAccept := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/requests/%s/decision", reqID), strings.NewReader(acceptForm.Encode()))
	rAccept.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rAccept.AddCookie(opCookie)
	wAccept := httptest.NewRecorder()
	router.ServeHTTP(wAccept, rAccept)
	if wAccept.Code != http.StatusSeeOther {
		t.Fatalf("accept failed: %d", wAccept.Code)
	}

	// 1. Suspension without proportionality evaluation (empty fields) -> Must fail with 400 Bad Request
	noPropForm := url.Values{
		"csrf_token":       {opCSRF},
		"action":           {"SUSPEND"},
		"origin":           {"OPERATOR_INITIATIVE"},
		"lifecycle_reason": {"Suspected excessive use of attributes"},
		// Missing prop_impact, prop_severity, prop_costs!
	}
	rNoProp := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/wrp/%s/lifecycle", wrpID), strings.NewReader(noPropForm.Encode()))
	rNoProp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rNoProp.AddCookie(opCookie)
	wNoProp := httptest.NewRecorder()
	router.ServeHTTP(wNoProp, rNoProp)

	if wNoProp.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for operator initiative suspension without proportionality, got %d", wNoProp.Code)
	}

	// 2. Suspension with full proportionality evaluation -> Must succeed
	propForm := url.Values{
		"csrf_token":        {opCSRF},
		"action":            {"SUSPEND"},
		"origin":            {"OPERATOR_INITIATIVE"},
		"lifecycle_reason":  {"Article 9(2)(c) - Request for sensitive attributes without a proportionate legal basis"},
		"prop_impact":       {"Impact limited to new users, continuity ensured through other channels"},
		"prop_severity":     {"Established seriousness: unjustified request for the national ID number for a commercial service"},
		"prop_costs":        {"Low adaptation costs for the organisation, justified by data protection"},
		"prop_prior_notice": {"true"},
	}
	rProp := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/wrp/%s/lifecycle", wrpID), strings.NewReader(propForm.Encode()))
	rProp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rProp.AddCookie(opCookie)
	wProp := httptest.NewRecorder()
	router.ServeHTTP(wProp, rProp)

	if wProp.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid suspension, got %d: %s", wProp.Code, wProp.Body.String())
	}

	// Verify WRP status is SUSPENDED
	wrpSusp, err := repo.GetWRP(wrpID)
	if err != nil || wrpSusp == nil {
		t.Fatalf("fetching suspended WRP: %v", err)
	}
	if wrpSusp.Status != model.WRPStatusSuspended {
		t.Fatalf("expected WRP status %s, got %s", model.WRPStatusSuspended, wrpSusp.Status)
	}

	// Verify all certificates revoked
	for _, c := range wrpSusp.Certificates {
		if c.Status != "REVOKED" {
			t.Fatalf("expected certificate %s to be REVOKED, got %s", c.ID, c.Status)
		}
	}

	// Verify notification timestamped in StatusHistory (art. 9(5))
	if len(wrpSusp.StatusHistory) == 0 {
		t.Fatalf("expected status history entry")
	}
	lastHist := wrpSusp.StatusHistory[len(wrpSusp.StatusHistory)-1]
	if lastHist.NotifiedWRPAt == nil || lastHist.NotifiedProvidersAt == nil {
		t.Fatalf("expected NotifiedWRPAt and NotifiedProvidersAt to be timestamped (art. 9(5))")
	}
	if lastHist.ProportionalityAssessment == nil {
		t.Fatalf("expected ProportionalityAssessment recorded in status history")
	}

	// Verify CRL contains the revoked certificate
	rCRL := httptest.NewRequest(http.MethodGet, "/crl/ca-wrpac.crl", nil)
	wCRL := httptest.NewRecorder()
	router.ServeHTTP(wCRL, rCRL)
	if wCRL.Code != http.StatusOK {
		t.Fatalf("fetching CRL: %d", wCRL.Code)
	}
	crl, err := x509.ParseRevocationList(wCRL.Body.Bytes())
	if err != nil {
		t.Fatalf("parsing CRL: %v", err)
	}
	if len(crl.RevokedCertificateEntries) == 0 {
		t.Fatalf("expected at least 1 revoked certificate in CRL")
	}
}

// TestOperator_RefusalWithLegalAppeals verifies refusal records detailed reason and legal appeals.
func TestOperator_RefusalWithLegalAppeals(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)

	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("authenticating operator: %v", err)
	}
	opCookie, opCSRF := getSessionAndCSRF(router, opToken)

	reqID := "req-refusal-test-01"
	wrpID := "FR-SIREN-000000091"
	reqObj := &model.Request{
		RequestID:     reqID,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrpID,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		CreatedAt:     time.Now().UTC(),
		Proposed: model.WalletRelyingParty{
			Identifier: wrpID,
			LegalName:  "Refusal Test Corp",
		},
	}
	_ = repo.SaveRequest(reqObj)

	refusalForm := url.Values{
		"csrf_token":     {opCSRF},
		"action":         {"REFUSE"},
		"refusal_reason": {"Obvious inconsistency between the declared identity and the commercial register (art. 6(3))."},
	}
	rRef := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/requests/%s/decision", reqID), strings.NewReader(refusalForm.Encode()))
	rRef.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rRef.AddCookie(opCookie)
	wRef := httptest.NewRecorder()
	router.ServeHTTP(wRef, rRef)

	if wRef.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on refusal, got %d", wRef.Code)
	}

	updatedReq, err := repo.GetRequest(reqID)
	if err != nil || updatedReq == nil {
		t.Fatalf("fetching refused request: %v", err)
	}
	if updatedReq.Status != model.ReqStatusRefused {
		t.Fatalf("expected status %s, got %s", model.ReqStatusRefused, updatedReq.Status)
	}
	if updatedReq.Decision == nil || updatedReq.Decision.Outcome != "REFUSED" {
		t.Fatalf("expected decision outcome REFUSED")
	}
	if !strings.Contains(updatedReq.Decision.Reason, "Obvious inconsistency") {
		t.Fatalf("expected operator reason in decision: %s", updatedReq.Decision.Reason)
	}
	if !strings.Contains(updatedReq.Decision.Reason, "Means and deadlines for appeal") {
		t.Fatalf("expected legal appeals in decision: %s", updatedReq.Decision.Reason)
	}

	// Verify declarant viewing the request sees refusal and appeals
	decToken, _, _ := authSvc.Authenticate("declarant_alice")
	decCookie, _ := getSessionAndCSRF(router, decToken)

	rView := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/declarant/requests/%s", reqID), nil)
	rView.AddCookie(decCookie)
	wView := httptest.NewRecorder()
	router.ServeHTTP(wView, rView)

	if wView.Code != http.StatusOK {
		t.Fatalf("declarant viewing refused request: %d", wView.Code)
	}
	bodyStr := wView.Body.String()
	if !strings.Contains(bodyStr, "REFUSED") && !strings.Contains(bodyStr, "Refused") {
		t.Fatalf("expected refusal badge in declarant view")
	}
	if !strings.Contains(bodyStr, "Obvious inconsistency") {
		t.Fatalf("expected operator reason visible to declarant")
	}
}

// TestOperator_ResumeSuspensionIssuesNewCertificates verifies that resuming suspension issues brand new certificates without un-revoking old ones.
func TestOperator_ResumeSuspensionIssuesNewCertificates(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)

	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("authenticating operator: %v", err)
	}
	opCookie, opCSRF := getSessionAndCSRF(router, opToken)

	wrpID := "FR-SIREN-000000091"
	reqID := "req-resume-test-01"
	reqObj := &model.Request{
		RequestID:     reqID,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrpID,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		CreatedAt:     time.Now().UTC(),
		Proposed: model.WalletRelyingParty{
			Identifier: wrpID,
			LegalName:  "Resume Test Corp",
			Country:    "FR",
			URL:        "https://resume.example.com",
			SupervisoryAuthority: model.SupervisoryAuthority{
				Name:    "CNIL",
				Country: "FR",
			},
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-resume",
					ServiceTradeName:  "Service Resume",
					Entitlements:      []string{"Service_Provider"},
					Contact: &model.ElectronicAddress{
						Email: "contact@resume.example.com",
					},
					IntendedUses: []model.IntendedUse{
						{
							IntendedUseID: "iu-resume",
							Purpose:       []model.LanguageString{{Lang: "fr", Value: "Resume portal"}},
							PrivacyPolicy: model.Policy{PolicyURI: "https://resume.example.com/privacy"},
							Credentials: []model.Credential{
								{
									Format: "dc+sd-jwt",
									Type:   "urn:eudi:pid:1",
									Claims: []model.Claim{{Path: []any{"family_name"}}},
								},
							},
							Status: "ACTIVE",
						},
					},
					Status: "ACTIVE",
				},
			},
		},
	}
	_ = repo.SaveRequest(reqObj)

	// 1. Accept request -> issues cert v1
	acceptForm := url.Values{
		"csrf_token":                  {opCSRF},
		"action":                      {"ACCEPT"},
		"check_legal_name":            {"on"},
		"check_identifiers":           {"on"},
		"check_url":                   {"on"},
		"check_mandate":               {"on"},
		"check_entitlements":          {"on"},
		"check_intermediary":          {"on"},
		"check_no_other_registration": {"on"},
	}
	rAccept := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/requests/%s/decision", reqID), strings.NewReader(acceptForm.Encode()))
	rAccept.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rAccept.AddCookie(opCookie)
	wAccept := httptest.NewRecorder()
	router.ServeHTTP(wAccept, rAccept)
	if wAccept.Code != http.StatusSeeOther {
		t.Fatalf("accept failed: %d", wAccept.Code)
	}

	wrpBeforeSusp, _ := repo.GetWRP(wrpID)
	oldWRPACSerial := ""
	for _, c := range wrpBeforeSusp.Certificates {
		if c.Type == "WRPAC" {
			oldWRPACSerial = c.SerialHex
			break
		}
	}
	if oldWRPACSerial == "" {
		t.Fatalf("no WRPAC found before suspension")
	}

	// 2. Suspend WRP
	suspendForm := url.Values{
		"csrf_token":       {opCSRF},
		"action":           {"SUSPEND"},
		"origin":           {"CONTROL_BODY"},
		"control_ref":      {"DECISION-CNIL-2026-42"},
		"lifecycle_reason": {"Suspension administrative temporaire"},
	}
	rSusp := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/wrp/%s/lifecycle", wrpID), strings.NewReader(suspendForm.Encode()))
	rSusp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rSusp.AddCookie(opCookie)
	wSusp := httptest.NewRecorder()
	router.ServeHTTP(wSusp, rSusp)
	if wSusp.Code != http.StatusSeeOther {
		t.Fatalf("suspension failed: %d", wSusp.Code)
	}

	// 3. Resume WRP
	resumeForm := url.Values{
		"csrf_token":       {opCSRF},
		"action":           {"RESUME"},
		"origin":           {"CONTROL_BODY"},
		"control_ref":      {"DECISION-CNIL-2026-42-LEVEE"},
		"lifecycle_reason": {"Suspension lifted after regularisation"},
	}
	rResume := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/wrp/%s/lifecycle", wrpID), strings.NewReader(resumeForm.Encode()))
	rResume.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rResume.AddCookie(opCookie)
	wResume := httptest.NewRecorder()
	router.ServeHTTP(wResume, rResume)
	if wResume.Code != http.StatusSeeOther {
		t.Fatalf("resume failed: %d", wResume.Code)
	}

	// Verify WRP status is REGISTERED
	wrpResumed, err := repo.GetWRP(wrpID)
	if err != nil || wrpResumed == nil {
		t.Fatalf("fetching resumed WRP: %v", err)
	}
	if wrpResumed.Status != model.WRPStatusRegistered {
		t.Fatalf("expected WRP status %s, got %s", model.WRPStatusRegistered, wrpResumed.Status)
	}

	// Verify old certificate is STILL REVOKED and a NEW certificate has been issued
	foundOldRevoked := false
	foundNewValid := false
	newWRPACSerial := ""

	for _, c := range wrpResumed.Certificates {
		if c.Type == "WRPAC" {
			if c.SerialHex == oldWRPACSerial {
				if c.Status != "REVOKED" {
					t.Fatalf("expected old certificate %s to stay REVOKED, got %s", oldWRPACSerial, c.Status)
				}
				foundOldRevoked = true
			} else if c.Status == "VALID" {
				foundNewValid = true
				newWRPACSerial = c.SerialHex
			}
		}
	}

	if !foundOldRevoked {
		t.Fatalf("old revoked certificate not preserved in history")
	}
	if !foundNewValid {
		t.Fatalf("new valid certificate was not issued on resume")
	}
	if newWRPACSerial == oldWRPACSerial {
		t.Fatalf("new certificate serial should differ from old revoked serial")
	}
}

// TestOperator_Article9_5_EmailNotifications verifies that mandatory Article 9(5)
// and comfort email notifications are properly dispatched with correct recipients and legal content.
func TestOperator_Article9_5_EmailNotifications(t *testing.T) {
	router, repo, authSvc, mockNotifier, _ := setupFullTestEnvWithNotifier(t)

	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("authenticating operator: %v", err)
	}
	opCookie, opCSRF := getSessionAndCSRF(router, opToken)

	// 1. Create a request for an entity
	wrpID := "FR-SIREN-000000091"
	reqID := "req-notify-test-01"
	reqObj := &model.Request{
		RequestID:     reqID,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrpID,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		CreatedAt:     time.Now().UTC(),
		Proposed: model.WalletRelyingParty{
			Identifier: wrpID,
			LegalName:  "French Mutual Bank",
			Country:    "FR",
			URL:        "https://bmf.example",
			Contact: &model.ElectronicAddress{
				Email: "securite@bmf.example",
			},
			SupervisoryAuthority: model.SupervisoryAuthority{
				Name:    "CNIL",
				Country: "FR",
			},
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-bmf",
					ServiceTradeName:  "Online Bank",
					Entitlements:      []string{"Service_Provider"},
					Contact: &model.ElectronicAddress{
						Email: "support-eudi@bmf.example",
					},
					IntendedUses: []model.IntendedUse{
						{
							IntendedUseID: "iu-bmf",
							Purpose:       []model.LanguageString{{Lang: "fr", Value: "Ouverture de compte"}},
							PrivacyPolicy: model.Policy{PolicyURI: "https://bmf.example/privacy"},
							Credentials: []model.Credential{
								{
									Format: "dc+sd-jwt",
									Type:   "urn:eudi:pid:1",
									Claims: []model.Claim{{Path: []any{"family_name"}}},
								},
							},
							Status: "ACTIVE",
						},
					},
					Status: "ACTIVE",
				},
			},
		},
	}
	if err := repo.SaveRequest(reqObj); err != nil {
		t.Fatalf("saving request: %v", err)
	}

	// 2. Operator ACCEPTS request -> Comfort emails (request status + certificates ready)
	acceptForm := url.Values{
		"action":                      {"ACCEPT"},
		"check_legal_name":            {"1"},
		"check_identifiers":           {"1"},
		"check_url":                   {"1"},
		"check_mandate":               {"1"},
		"check_entitlements":          {"1"},
		"check_intermediary":          {"1"},
		"check_no_other_registration": {"1"},
	}
	rAccept := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/requests/%s/decision", reqID), strings.NewReader(acceptForm.Encode()))
	rAccept.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rAccept.Header.Set("X-CSRF-Token", opCSRF)
	rAccept.AddCookie(opCookie)
	wAccept := httptest.NewRecorder()
	router.ServeHTTP(wAccept, rAccept)
	if wAccept.Code != http.StatusSeeOther {
		t.Fatalf("accepting request: %d", wAccept.Code)
	}

	messages := mockNotifier.GetMessages()
	if len(messages) < 2 {
		t.Fatalf("expected at least 2 comfort emails sent on acceptance, got %d", len(messages))
	}

	// Verify request accepted comfort email
	foundAcceptEmail := false
	foundCertsReadyEmail := false
	for _, m := range messages {
		if strings.Contains(m.Subject, "Request ACCEPTED") {
			foundAcceptEmail = true
			if len(m.To) == 0 || m.To[0] != "alice.dupont@test-corp.example" {
				t.Errorf("expected declarant email destination, got: %v", m.To)
			}
		}
		if strings.Contains(m.Subject, "Certificates available for") {
			foundCertsReadyEmail = true
		}
	}
	if !foundAcceptEmail || !foundCertsReadyEmail {
		t.Errorf("missing acceptance or certificates ready emails")
	}

	// Reset mock for next step
	mockNotifier.Reset()

	// 3. Operator SUSPENDS WRP -> Mandatory Article 9(5) notification within 24h
	suspForm := url.Values{
		"csrf_token":        {opCSRF},
		"action":            {"SUSPEND"},
		"origin":            {"OPERATOR_INITIATIVE"},
		"lifecycle_reason":  {"Serious breach of the processing purposes found during a compliance audit"},
		"prop_impact":       {"Necessary to protect the data of citizens."},
		"prop_severity":     {"Limited to the opening of new accounts."},
		"prop_costs":        {"Reasonable adaptation costs for the entity."},
		"prop_prior_notice": {"true"},
	}
	rSusp := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/wrp/%s/lifecycle", wrpID), strings.NewReader(suspForm.Encode()))
	rSusp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rSusp.AddCookie(opCookie)
	wSusp := httptest.NewRecorder()
	router.ServeHTTP(wSusp, rSusp)
	if wSusp.Code != http.StatusSeeOther {
		t.Fatalf("suspending WRP: %d - %s", wSusp.Code, wSusp.Body.String())
	}

	suspMessages := mockNotifier.GetMessages()
	if len(suspMessages) < 2 {
		t.Fatalf("expected at least 2 mandatory Article 9(5) notifications to be sent, got %d", len(suspMessages))
	}

	// One message per legal recipient: one per contact of the organisation, one per provider.
	var wrpMsg, providerMsg, wrprcMsg *notify.EmailMessage
	var wrpRecipients []string
	for i := range suspMessages {
		msg := &suspMessages[i]
		switch msg.Category {
		case notify.CategoryLegalWRP:
			if wrpMsg == nil {
				wrpMsg = msg
			}
			wrpRecipients = append(wrpRecipients, msg.To...)
		case notify.CategoryLegalWRPACProvider:
			providerMsg = msg
		case notify.CategoryLegalWRPRCProvider:
			wrprcMsg = msg
		}
	}
	if wrprcMsg == nil {
		t.Fatalf("expected a notification to the provider of registration certificates")
	}

	if wrpMsg == nil {
		t.Fatalf("expected legal_art9_5_wrp notification")
	}
	if providerMsg == nil {
		t.Fatalf("expected a notification to the provider of access certificates")
	}

	// 1. Assertions on WRP email
	if !wrpMsg.IsMandatory {
		t.Errorf("expected wrpMsg.IsMandatory to be true")
	}
	if !strings.Contains(wrpMsg.Subject, "SUSPENSION") {
		t.Errorf("expected SUSPENSION in WRP subject, got: %s", wrpMsg.Subject)
	}
	if !strings.Contains(wrpMsg.TextBody, "Article 9(5)") {
		t.Errorf("expected citation of Article 9(5) in body")
	}
	if !strings.Contains(wrpMsg.HTMLBody, "Serious breach of the processing purposes") {
		t.Errorf("expected reason in WRP HTML body")
	}
	// Appeal routes section (e-mails are in English by default).
	if !strings.Contains(wrpMsg.HTMLBody, "Means of redress") {
		t.Errorf("expected appeals in WRP HTML body")
	}
	// Verify no proportionality in WRP email
	if strings.Contains(strings.ToLower(wrpMsg.TextBody), "proportionality") {
		t.Errorf("internal proportionality assessment must NOT be sent to WRP")
	}
	// Verify recipient
	hasWRPContact := false
	for _, to := range wrpRecipients {
		if to == "securite@bmf.example" {
			hasWRPContact = true
		}
	}
	if !hasWRPContact {
		t.Errorf("expected WRP contact securite@bmf.example in WRP email recipients, got %v", wrpRecipients)
	}

	// 2. Assertions on Providers email
	if !providerMsg.IsMandatory {
		t.Errorf("expected providerMsg.IsMandatory to be true")
	}
	if !strings.Contains(providerMsg.Subject, "WRP FR-SIREN-000000091") {
		t.Errorf("expected WRP identifier in provider subject, got: %s", providerMsg.Subject)
	}
	if strings.Contains(providerMsg.TextBody, "Serious breach of the processing purposes") {
		t.Errorf("detailed grounds must NOT be sent to certificate providers")
	}
	if strings.Contains(strings.ToLower(providerMsg.TextBody), "proportionality") {
		t.Errorf("internal proportionality assessment must NOT be sent to certificate providers")
	}
	hasWRPACProvider := false
	hasWRPRCProvider := false
	for _, to := range providerMsg.To {
		if to == "provider-wrpac@example.org" {
			hasWRPACProvider = true
		}
	}
	for _, to := range wrprcMsg.To {
		if to == "provider-wrprc@example.org" {
			hasWRPRCProvider = true
		}
	}
	if !hasWRPACProvider || !hasWRPRCProvider {
		t.Errorf("missing provider recipients in providers email: WRPAC=%v WRPRC=%v, got: %v", hasWRPACProvider, hasWRPRCProvider, providerMsg.To)
	}
}
