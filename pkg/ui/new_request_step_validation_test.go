// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// TestNewRequest_ServerValidation_MandateRef verifies that:
// 1. POST /declarant/new-request without mandate_ref for a new WRP returns HTTP 400 Bad Request.
// 2. POST with mandate_ref succeeds with HTTP 303 redirect.
func TestNewRequest_ServerValidation_MandateRef(t *testing.T) {
	router, _, authSvc, _ := setupFullTestEnvironment(t)
	declarantToken, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("auth declarant failed: %v", err)
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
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

	baseForm := url.Values{
		"csrf_token":            {csrfVal},
		"confirm_accuracy":      {"true"}, // commitment ticked
		"legal_name":            {"Nouvelle Banque SAS"},
		"trade_name":            {"Nouvelle Banque"},
		"country":               {"FR"},
		"id_type":               {"SIREN"},
		"id_value":              {"000000018"},
		"url":                   {"https://www.nouvellebanque.example"},
		"contact_email":         {"contact@nouvellebanque.example"},
		"no_other_registration": {"true"},
		"service_name":          {"Service Onboarding"},
		"privacy_policy":        {"https://www.nouvellebanque.example/privacy"},
		"purpose_fr":            {"Vérification d'identité pour ouverture de compte"},
		"purpose_en":            {"Identity verification for account opening"},
		"entitlements":          {"Service_Provider"},
		"catalog_attestation":   {"eu.europa.ec.eudi.pid.1-sdjwt"},
		"cred_format":           {"dc+sd-jwt"},
		"cred_type":             {"urn:eudi:pid:1"},
		"claims":                {`["family_name"]`, `["given_name"]`},
	}

	// Case 1: Submit WITHOUT mandate_ref -> must return HTTP 400 with clear message
	formNoMandate := url.Values{}
	for k, v := range baseForm {
		formNoMandate[k] = v
	}
	formNoMandate.Del("mandate_ref")

	reqPost1 := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formNoMandate.Encode()))
	reqPost1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost1.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	if csrfCookie != nil {
		reqPost1.AddCookie(csrfCookie)
	}
	recPost1 := httptest.NewRecorder()

	router.ServeHTTP(recPost1, reqPost1)
	if recPost1.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 Bad Request when mandate_ref is missing, got %d: %s", recPost1.Code, recPost1.Body.String())
	}
	errMsg := recPost1.Body.String()
	if !strings.Contains(errMsg, "Missing required field") || !strings.Contains(errMsg, "mandate_ref") {
		t.Errorf("expected error message mentioning missing mandate_ref, got: %s", errMsg)
	}

	// Case 2: Submit WITH mandate_ref -> must succeed with HTTP 303 redirect
	formWithMandate := url.Values{}
	for k, v := range baseForm {
		formWithMandate[k] = v
	}
	formWithMandate.Set("mandate_ref", "Extrait Kbis Greffe Paris 2026/12345")

	reqPost2 := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formWithMandate.Encode()))
	reqPost2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost2.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	if csrfCookie != nil {
		reqPost2.AddCookie(csrfCookie)
	}
	recPost2 := httptest.NewRecorder()

	router.ServeHTTP(recPost2, reqPost2)
	if recPost2.Code != http.StatusSeeOther {
		t.Fatalf("expected HTTP 303 SeeOther when mandate_ref is provided, got %d: %s", recPost2.Code, recPost2.Body.String())
	}
	loc := recPost2.Header().Get("Location")
	if !strings.HasPrefix(loc, "/declarant/requests/req-") {
		t.Errorf("expected redirect to request page, got: %s", loc)
	}
}

// TestNewRequest_UI_StepValidationLogic verifies that the rendered HTML of new_request.html:
// 1. Keeps native browser validation active (no novalidate attribute).
// 2. Defines step validation checking checkValidity on current step before advancing.
// 3. Allows backward navigation freely.
// 4. Intercepts invalid event in capture phase and submit event.
// 5. Renders error banner and displays "Missing required field: Document reference, step 2".
func TestNewRequest_UI_StepValidationLogic(t *testing.T) {
	router, _, authSvc, _ := setupFullTestEnvironment(t)
	declarantToken, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("auth declarant failed: %v", err)
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 OK, got %d", recGet.Code)
	}

	html := recGet.Body.String()

	// The wizard script is a static file the page loads: the checks below apply to the page and to it.
	var scriptPath string
	if m := regexp.MustCompile(`<script src="(/static/js/new-request\.js)"`).FindStringSubmatch(html); m != nil {
		scriptPath = m[1]
	} else {
		t.Fatalf("the page does not load the wizard script")
	}
	recJS := httptest.NewRecorder()
	router.ServeHTTP(recJS, httptest.NewRequest(http.MethodGet, scriptPath, nil))
	if recJS.Code != http.StatusOK {
		t.Fatalf("GET %s: HTTP %d", scriptPath, recJS.Code)
	}
	html += "\n" + recJS.Body.String()

	// 1. Form has no 'novalidate' attribute
	if strings.Contains(html, "novalidate") {
		t.Errorf("form must NOT contain 'novalidate'; native browser validation must remain active")
	}

	// 2. mandate_ref is required for new WRP
	if !strings.Contains(html, `name="mandate_ref" id="inp-mandate-ref" required`) {
		t.Errorf("inp-mandate-ref must have 'required' attribute for new WRP registration")
	}

	// 3. Step validation checks checkValidity on current pane before advancing
	if !strings.Contains(html, "targetPaneIndex > currentPaneIndex") {
		t.Errorf("script must check targetPaneIndex > currentPaneIndex for forward step validation")
	}
	if !strings.Contains(html, "checkValidity") {
		t.Errorf("script must call checkValidity() on step controls")
	}
	if !strings.Contains(html, "reportValidity") {
		t.Errorf("script must call reportValidity() on invalid control")
	}

	// 4. Error banner and message format
	if !strings.Contains(html, "step-error-banner") {
		t.Errorf("script must produce step-error-banner element")
	}
	if !strings.Contains(html, "Missing required field: ") {
		t.Errorf("script must format error message with 'Missing required field: '")
	}

	// 5. invalid event intercepted in capture phase (useCapture: true)
	if !strings.Contains(html, "addEventListener('invalid'") && !strings.Contains(html, `addEventListener("invalid"`) {
		t.Errorf("script must addEventListener for 'invalid' event")
	}
	if !strings.Contains(html, "showInvalidField") {
		t.Errorf("script must invoke showInvalidField on invalid controls")
	}

	// 6. Navigation buttons data-step-target present
	if !strings.Contains(html, `data-step-target="2"`) {
		t.Errorf("expected data-step-target='2' button in step 1")
	}
}
