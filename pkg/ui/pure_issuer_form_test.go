// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/repository"
)

// TestPureIssuer_FormSubmission_WithoutServiceProvider verifies that
// a declaration with only an issuer entitlement (e.g. PID_Provider) and provided attestations,
// without purpose_fr, without privacy_policy, without credentials, is accepted by the UI handler.
func TestPureIssuer_FormSubmission_WithoutServiceProvider(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// CSRF
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)

	// Post without Service_Provider entitlement, without purpose_fr, without privacy_policy, without credentials
	form := url.Values{}
	form.Set("csrf_token", csrfVal)
	form.Set("confirm_accuracy", "true")    // commitment ticked
	form.Set("no_other_registration", "on") // commitment ticked
	form.Set("legal_name", "National Identity Agency")
	form.Set("trade_name", "National ID")
	form.Set("id_type", "SIREN")
	form.Set("id_value", "000000091")
	form.Set("country", "FR")
	form.Set("org_url", "https://identity-agency.example")
	form.Set("org_email", "contact@identity-agency.example")
	form.Set("rep_name", "Hélène Marchand")
	form.Set("rep_role", "Directeur")
	form.Set("rep_email", "direction@identity-agency.example")
	form.Set("mandate_ref", "Founding act of the National Identity Agency")
	form.Set("dpa_name", "CNIL")
	form.Set("dpa_country", "FR")
	form.Set("dpa_url", "https://dpa.example")

	// Service configuration: Pure Issuer
	form.Set("service_id", "srv-national-pid")
	form.Set("service_name", "National PID Issuance Service")
	form.Add("entitlements", "PID_Provider") // Only PID_Provider, NO Service_Provider!
	form.Set("entitlement_source_pid", "https://ec.europa.eu/digital-building-blocks/eudi-trusted-lists")

	// Provided attestations
	form.Add("provided_attestation_format", "mso_mdoc")
	form.Add("provided_attestation_type", "eu.europa.ec.eudi.pid.1")

	// No purpose_fr, no purpose_en, no privacy_policy, no credentials!

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(form.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recPost := httptest.NewRecorder()
	router.ServeHTTP(recPost, reqPost)

	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect (303 SeeOther) on successful submission, got %d: %s", recPost.Code, recPost.Body.String())
	}

	// Verify request in repository
	reqs, _, err := repo.ListRequests(repository.RequestFilter{WRPIdentifier: "FR-SIREN-000000091"})
	if err != nil {
		t.Fatalf("ListRequests failed: %v", err)
	}
	if len(reqs) == 0 {
		t.Fatalf("expected at least 1 request in repository for FR-SIREN-000000091")
	}

	createdReq := reqs[0]
	if len(createdReq.Proposed.Services) == 0 {
		t.Fatalf("expected proposed service in request")
	}
	srv := createdReq.Proposed.Services[0]
	if len(srv.Entitlements) != 1 || srv.Entitlements[0] != "PID_Provider" {
		t.Errorf("expected entitlements ['PID_Provider'], got %v", srv.Entitlements)
	}
	if len(srv.ProvidesAttestations) != 1 {
		t.Errorf("expected 1 provides_attestation, got %d", len(srv.ProvidesAttestations))
	}
	if len(srv.IntendedUses) != 0 {
		t.Errorf("pure issuer should have 0 intended_uses, got %d", len(srv.IntendedUses))
	}
}
