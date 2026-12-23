// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// A declarant who files a service whose name has an accent, an apostrophe, an
// ampersand or Greek letters, and does not choose an identifier, gets
// identifiers the registrar accepts: the request is not rejected by the
// format check of the validator.
func TestNewRequest_DefaultIdentifiersFromAccentedAndGreekNames(t *testing.T) {
	localID := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	tests := []struct {
		name, siren, serviceName, legalName string
	}{
		{"french", "000000026", "L'Équipe d'Énergie & Cie — Café", "Société Générale d'Énergie"},
		{"greek", "000000034", "Ψηφιακή Υπηρεσία Πολιτών", "Ελληνική Τράπεζα Α.Ε."},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := setupGuardEnv(t, false)
			form := url.Values{
				"confirm_accuracy":      {"true"},
				"identifier_type":       {"SIREN"},
				"identifier_val":        {tc.siren},
				"legal_name":            {tc.legalName},
				"trade_name":            {tc.legalName},
				"country":               {"FR"},
				"site_url":              {"https://www.example.test"},
				"contact_email":         {"contact@example.test"},
				"rep_name":              {"Alice Dupont"},
				"rep_role":              {"Managing Director"},
				"rep_email":             {"alice.dupont@example.test"},
				"rep_phone":             {"+33 1 99 00 00 00"},
				"mandate_ref":           {"Legal mandate 2026-01"},
				"no_other_registration": {"on"},
				"service_name":          {tc.serviceName},
				"entitlements":          {"Service_Provider"},
				"purpose":               {"Ouverture de compte"},
				"policy_url":            {"https://www.example.test/privacy"},
				"claims":                {"family_name"},
				"cred_format":           {"dc+sd-jwt"},
				"cred_type":             {"urn:eudi:pid:1"},
			}
			rec := e.do(http.MethodPost, "/declarant/new-request", "carol", form)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("POST: HTTP %d: %s", rec.Code, rec.Body.String())
			}
			reqs, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: "FR-SIREN-" + tc.siren})
			if len(reqs) != 1 {
				t.Fatalf("%d requests for the organisation, want 1", len(reqs))
			}
			req := reqs[0]
			for _, c := range req.Checks {
				if c.ID == "field_format_valid" && c.Result != "PASS" && c.Result != "OK" {
					t.Errorf("format check failed: %+v", c)
				}
			}
			if len(req.Proposed.Services) != 1 {
				t.Fatalf("%d services", len(req.Proposed.Services))
			}
			srv := req.Proposed.Services[0]
			if !localID.MatchString(srv.ServiceIdentifier) {
				t.Errorf("service identifier %q is not valid", srv.ServiceIdentifier)
			}
			if len(srv.IntendedUses) != 1 || !localID.MatchString(srv.IntendedUses[0].IntendedUseID) {
				t.Errorf("intended uses: %+v", srv.IntendedUses)
			}
			if req.Status == model.ReqStatusAutoRejected {
				t.Errorf("the request was rejected automatically: %+v", req.Checks)
			}
		})
	}
}
