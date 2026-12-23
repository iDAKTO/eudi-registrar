// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/ui"
	"eudi-registrar/pkg/workflow"
)

func TestSupervisoryAuthority_WRPRCPayload(t *testing.T) {
	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank",
		Country:    "FR",
		SupervisoryAuthority: model.SupervisoryAuthority{
			Name:    "CNIL",
			Country: "FR",
			URI:     "https://dpa.example",
			Contact: &model.ElectronicAddress{
				Email: "contact@dpa.example",
				Phone: "+33199002222",
			},
		},
	}
	service := &model.WalletRelyingPartyService{
		ServiceIdentifier: "srv-01",
		Entitlements:      []string{"Service_Provider"},
	}
	intendedUse := &model.IntendedUse{
		IntendedUseID: "use-01",
	}
	now := time.Now().UTC()
	publicURL := "https://registrar.example.org"

	payload, err := crypto.BuildWRPRCPayload(wrp, service, intendedUse, 0, publicURL, "", nil, "wrprc-sa-01", now)
	if err != nil {
		t.Fatalf("BuildWRPRCPayload failed: %v", err)
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}

	var m map[string]any
	if err := json.Unmarshal(payloadBytes, &m); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}

	saRaw, ok := m["supervisory_authority"]
	if !ok {
		t.Fatalf("missing 'supervisory_authority' in payload: %s", string(payloadBytes))
	}
	sa, ok := saRaw.(map[string]any)
	if !ok {
		t.Fatalf("'supervisory_authority' is not a JSON object: %v", saRaw)
	}

	if sa["email"] != "contact@dpa.example" {
		t.Errorf("expected SA email 'contact@dpa.example', got %v", sa["email"])
	}
	if sa["phone"] != "+33199002222" {
		t.Errorf("expected SA phone '+33199002222', got %v", sa["phone"])
	}
	if sa["uri"] != "https://dpa.example" {
		t.Errorf("expected SA uri 'https://dpa.example', got %v", sa["uri"])
	}
}

func TestSupervisoryAuthority_ClassifyDiff_Identity(t *testing.T) {
	registered := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank",
		Country:    "FR",
		SupervisoryAuthority: model.SupervisoryAuthority{
			Name:    "CNIL",
			Country: "FR",
			URI:     "https://dpa.example",
			Contact: &model.ElectronicAddress{
				Email: "contact@dpa.example",
				Phone: "+33199002222",
			},
		},
	}

	// 1. Same authority -> no identity diff
	same := *registered
	diffSame := workflow.ClassifyDiff(registered, &same)
	if diffSame.HasIdentityDiff {
		t.Errorf("expected no identity diff when supervisory authority is identical, got: %+v", diffSame)
	}

	// 2. Change email -> classified as IDENTITY
	withNewEmail := *registered
	withNewEmail.SupervisoryAuthority.Contact = &model.ElectronicAddress{
		Email: "complaints@dpa.example",
		Phone: "+33199002222",
	}
	diffEmail := workflow.ClassifyDiff(registered, &withNewEmail)
	if !diffEmail.HasIdentityDiff {
		t.Errorf("expected identity diff when supervisory authority email changes, got: %+v", diffEmail)
	}
	hasField := false
	for _, f := range diffEmail.IdentityFields {
		if f == "supervisoryAuthority" {
			hasField = true
			break
		}
	}
	if !hasField {
		t.Errorf("expected 'supervisoryAuthority' in IdentityFields, got: %v", diffEmail.IdentityFields)
	}

	// 3. Change phone -> classified as IDENTITY
	withNewPhone := *registered
	withNewPhone.SupervisoryAuthority.Contact = &model.ElectronicAddress{
		Email: "contact@dpa.example",
		Phone: "+33199009999",
	}
	diffPhone := workflow.ClassifyDiff(registered, &withNewPhone)
	if !diffPhone.HasIdentityDiff {
		t.Errorf("expected identity diff when supervisory authority phone changes, got: %+v", diffPhone)
	}

	// 4. Change DPA name or URI -> classified as IDENTITY
	withNewURI := *registered
	withNewURI.SupervisoryAuthority.URI = "https://other-dpa.example"
	diffURI := workflow.ClassifyDiff(registered, &withNewURI)
	if !diffURI.HasIdentityDiff {
		t.Errorf("expected identity diff when supervisory authority URI changes, got: %+v", diffURI)
	}
}

func TestSupervisoryAuthority_PhoneValidation(t *testing.T) {
	invalidPhones := []string{
		"0199002222",      // missing +
		"153732222",       // missing +
		"+012345678",      // leading 0 after +
		"+33199002222abc", // non-digits
		"+",               // just plus
		"+33 1 99 00 22",  // spaces
	}

	for _, p := range invalidPhones {
		if ui.E164Regex.MatchString(p) {
			t.Errorf("phone %q should NOT match E.164 pattern", p)
		}
	}

	validPhones := []string{
		"+33199002222",
		"+12125550142",
		"+12025550123",
		"+12125550143",
	}

	for _, p := range validPhones {
		if !ui.E164Regex.MatchString(p) {
			t.Errorf("phone %q SHOULD match E.164 pattern", p)
		}
	}
}

func TestSupervisoryAuthority_FormRejection(t *testing.T) {
	router, _, authSvc, _ := setupFullTestEnvironment(t)
	token, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	var csrfCookie *http.Cookie
	for _, c := range recGet.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
			break
		}
	}
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)

	// POST /declarant/new-request with invalid phone
	form := url.Values{}
	form.Set("csrf_token", csrfVal)
	form.Set("legal_name", "Test Org")
	form.Set("country", "FR")
	form.Set("id_type", "VAT")
	form.Set("id_value", "FR000000018")
	form.Set("url", "https://test.example")
	form.Set("rep_name", "Jean Dupont")
	form.Set("rep_role", "Directeur")
	form.Set("rep_email", "jean@test.example")
	form.Set("rep_phone", "+33199001234")
	form.Set("mandate_ref", "MANDAT-2026-001")
	form.Set("no_other_registration", "on")
	form.Set("dpa_name", "CNIL")
	form.Set("dpa_country", "FR")
	form.Set("dpa_uri", "https://dpa.example")
	form.Set("dpa_email", "contact@dpa.example")
	form.Set("dpa_phone", "0199002222") // INVALID phone: missing +
	form.Set("service_name", "Service Test")
	form.Set("entitlements", "Service_Provider")
	form.Set("catalog_attestation", "eu.europa.ec.eudi.pid.1-sdjwt")
	form.Set("cred_format", "dc+sd-jwt")
	form.Set("cred_type", "urn:eudi:pid:1")
	form.Add("claims", `["family_name"]`)
	form.Set("purpose_fr", "Finalité de test")
	form.Set("purpose_en", "Test purpose")

	req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{
		Name:  "session_token",
		Value: token,
		Path:  "/",
	})
	if csrfCookie != nil {
		req.AddCookie(csrfCookie)
	}
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 for invalid DPA phone, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "E.164") {
		t.Errorf("expected error message to mention E.164, got %q", rec.Body.String())
	}
}
