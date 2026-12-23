// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator_test

import (
	"errors"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
)

func checkByID(t *testing.T, checks []model.CheckResult, id string) model.CheckResult {
	t.Helper()
	for _, c := range checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %s not produced", id)
	return model.CheckResult{}
}

func defaultValidator(t *testing.T) *validator.Validator {
	t.Helper()
	v, err := validator.NewDefaultValidator()
	if err != nil {
		t.Fatalf("NewDefaultValidator: %v", err)
	}
	return v
}

func TestDefaultValidator_ServiceDescriptionConformsToSchema(t *testing.T) {
	wrp := fieldFormatWRP()
	wrp.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Online banking"}}
	wrp.Services[0].IntendedUses[0].Credentials[1].Claims = []model.Claim{{Path: []any{"given_name"}}}
	c := checkByID(t, defaultValidator(t).ValidateWRP(wrp), "ts5_schema_valid")
	if c.Result != "PASS" {
		t.Fatalf("schema check failed: %s", c.Detail)
	}
}

func TestDefaultValidator_RefusesWhatTheSchemaRefuses(t *testing.T) {
	wrp := fieldFormatWRP()
	wrp.Services[0].IntendedUses[0].Credentials[0].Claims = nil
	c := checkByID(t, defaultValidator(t).ValidateWRP(wrp), "ts5_schema_valid")
	if c.Result != "FAIL" || !c.Blocking {
		t.Fatalf("expected a blocking schema failure, got %s", c.Result)
	}
}

func TestCertifiedValues_Rules(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*model.WalletRelyingParty)
	}{
		{"markup in the legal name", func(w *model.WalletRelyingParty) { w.LegalName = "Acme <script>" }},
		{"control character in the trade name", func(w *model.WalletRelyingParty) { w.TradeName = "Acme\x00Bank" }},
		{"bidi override in the service name", func(w *model.WalletRelyingParty) { w.Services[0].ServiceTradeName = "Acme\u202Eservice" }},
		{"zero-width character in the service name", func(w *model.WalletRelyingParty) { w.Services[0].ServiceTradeName = "Ac\u200Bme" }},
		{"over-long name", func(w *model.WalletRelyingParty) { w.LegalName = strings.Repeat("a", 500) }},
		{"malformed e-mail", func(w *model.WalletRelyingParty) { w.Contact.Email = "not an address" }},
		{"e-mail with a line break", func(w *model.WalletRelyingParty) { w.Contact.Email = "a@b.example\r\nBcc: x@y.example" }},
		{"malformed phone", func(w *model.WalletRelyingParty) { w.Contact.Phone = "call me <now>" }},
		{"support URI with a script scheme", func(w *model.WalletRelyingParty) { w.Services[0].SupportURI = "javascript:alert(1)" }},
		{"privacy policy over http", func(w *model.WalletRelyingParty) {
			w.Services[0].IntendedUses[0].PrivacyPolicy.PolicyURI = "http://acme.example/privacy"
		}},
	}
	v := defaultValidator(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrp := fieldFormatWRP()
			tc.mutate(wrp)
			c := checkByID(t, v.ValidateWRP(wrp), "certified_values_valid")
			if c.Result != "FAIL" || !c.Blocking {
				t.Fatalf("expected a blocking FAIL, got %s: %s", c.Result, c.Detail)
			}
		})
	}
}

func TestClaimPaths_Rules(t *testing.T) {
	deep := make([]any, 17)
	for i := range deep {
		deep[i] = "a"
	}
	cases := []struct {
		name string
		path []any
		ok   bool
	}{
		{"plain path", []any{"address", "street"}, true},
		{"null element kept", []any{"nationalities", nil}, true},
		{"markup", []any{"<img src=x>"}, false},
		{"bidi override", []any{"name\u202E"}, false},
		{"zero width", []any{"na\u200Bme"}, false},
		{"control character", []any{"na\nme"}, false},
		{"too long element", []any{strings.Repeat("a", 300)}, false},
		{"too deep", deep, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrp := fieldFormatWRP()
			wrp.Services[0].IntendedUses[0].Credentials[0].Claims = []model.Claim{{Path: tc.path}}
			failed := false
			for _, c := range defaultValidator(t).ValidateWRP(wrp) {
				if c.ID == "claim_path_valid" && c.Result == "FAIL" && c.Blocking {
					failed = true
				}
			}
			if failed == tc.ok {
				t.Fatalf("claim path %v: refused=%v, want refused=%v", tc.path, failed, !tc.ok)
			}
		})
	}
}

func TestClaimPaths_ModelValidation(t *testing.T) {
	if err := model.ValidateClaimPath([]any{"a", nil, "b"}); err != nil {
		t.Errorf("a null element must stay valid: %v", err)
	}
	if err := model.ValidateClaimPath([]any{"<b>"}); err == nil {
		t.Errorf("markup in a path element must be refused")
	}
}

func TestCountryCodes(t *testing.T) {
	for _, code := range []string{"FR", "DE", "EL", "GR", "BE"} {
		if !validator.IsKnownCountryCode(code) {
			t.Errorf("%s must be accepted", code)
		}
	}
	for _, code := range []string{"ZZ", "AA", "fr", "FRA", ""} {
		if validator.IsKnownCountryCode(code) {
			t.Errorf("%q must be refused", code)
		}
	}
}

func TestFieldFormats_UnknownCountryRefused(t *testing.T) {
	wrp := fieldFormatWRP()
	wrp.Country = "ZZ"
	if c := fieldFormatCheck(t, wrp); c.Result != "FAIL" {
		t.Fatalf("expected FAIL for an unassigned country code, got %s", c.Result)
	}
	wrp.Country = "EL"
	if c := fieldFormatCheck(t, wrp); c.Result != "PASS" {
		t.Fatalf("expected PASS for EL, got %s: %s", c.Result, c.Detail)
	}
}

// A record registered before a rule existed stays updatable: only values that are
// new or changed must satisfy the strict rules.
func TestRegisteredValuesStayValid(t *testing.T) {
	v := defaultValidator(t)
	registered := fieldFormatWRP()
	registered.Country = "ZZ"
	registered.Services[0].IntendedUses[0].PrivacyPolicy.PolicyURI = "http://acme.example/privacy"
	registered.Services[0].SupportURI = "ftp://old.example/support"

	proposed := fieldFormatWRP()
	proposed.Country = "ZZ"
	proposed.Services[0].IntendedUses[0].PrivacyPolicy.PolicyURI = "http://acme.example/privacy"
	proposed.Services[0].SupportURI = "ftp://old.example/support"

	checks := v.ValidateWRPAgainst(registered, proposed)
	for _, id := range []string{"field_format_valid", "certified_values_valid"} {
		if c := checkByID(t, checks, id); c.Result != "PASS" {
			t.Errorf("%s: unchanged registered values must stay valid, got %s: %s", id, c.Result, c.Detail)
		}
	}

	proposed.Services[0].IntendedUses[0].PrivacyPolicy.PolicyURI = "http://acme.example/other"
	if c := checkByID(t, v.ValidateWRPAgainst(registered, proposed), "certified_values_valid"); c.Result != "FAIL" {
		t.Errorf("a changed value must satisfy the rules, got %s", c.Result)
	}
}

func TestUniqueIdentifiers(t *testing.T) {
	v := defaultValidator(t)

	dupService := fieldFormatWRP()
	dupService.Services = append(dupService.Services, dupService.Services[0])
	if c := checkByID(t, v.ValidateWRP(dupService), "service_identifiers_unique"); c.Result != "FAIL" || !c.Blocking {
		t.Errorf("duplicate service identifiers must block, got %s", c.Result)
	}

	dupUse := fieldFormatWRP()
	second := dupUse.Services[0]
	second.ServiceIdentifier = "srv-02"
	dupUse.Services = append(dupUse.Services, second)
	if c := checkByID(t, v.ValidateWRP(dupUse), "service_identifiers_unique"); c.Result != "FAIL" || !c.Blocking {
		t.Errorf("an intended-use identifier shared by two services must block, got %s", c.Result)
	}

	if c := checkByID(t, v.ValidateWRP(fieldFormatWRP()), "service_identifiers_unique"); c.Result != "PASS" {
		t.Errorf("unique identifiers must pass, got %s", c.Result)
	}
}

func TestIntendedUsesNeedServiceProviderEntitlement(t *testing.T) {
	v := defaultValidator(t)
	wrp := fieldFormatWRP()
	wrp.Services[0].Entitlements = []string{"PID_Provider"}
	if c := checkByID(t, v.ValidateWRP(wrp), "intended_uses_entitlement"); c.Result != "FAIL" || !c.Blocking {
		t.Fatalf("intended uses on a non-verifier service must block, got %s", c.Result)
	}
	for _, c := range v.ValidateWRP(fieldFormatWRP()) {
		if c.ID == "intended_uses_entitlement" {
			t.Fatalf("a Service_Provider service may carry intended uses, got %s", c.Result)
		}
	}
}

func TestCheckDeclaredIntermediaries(t *testing.T) {
	wrp := fieldFormatWRP()
	wrp.UsesIntermediaries = []string{"FR-SIREN-000000042"}
	known := map[string]*model.WalletRelyingParty{
		"FR-SIREN-000000042": {Identifier: "FR-SIREN-000000042", IsIntermediary: true},
	}
	lookup := func(id string) (*model.WalletRelyingParty, error) {
		if w, ok := known[id]; ok {
			return w, nil
		}
		return nil, errNotFoundForTest
	}
	for _, c := range validator.CheckDeclaredIntermediaries(wrp, lookup) {
		if c.Result != "PASS" {
			t.Errorf("%s: expected PASS, got %s", c.ID, c.Result)
		}
	}
	wrp.UsesIntermediaries = []string{"FR-SIREN-000000999"}
	blocked := false
	for _, c := range validator.CheckDeclaredIntermediaries(wrp, lookup) {
		if c.Result == "FAIL" && c.Blocking {
			blocked = true
		}
	}
	if !blocked {
		t.Errorf("an unknown intermediary must block")
	}
	known["FR-SIREN-000000042"].IsIntermediary = false
	wrp.UsesIntermediaries = []string{"FR-SIREN-000000042"}
	blocked = false
	for _, c := range validator.CheckDeclaredIntermediaries(wrp, lookup) {
		if c.Result == "FAIL" && c.Blocking {
			blocked = true
		}
	}
	if !blocked {
		t.Errorf("an organisation that is not an intermediary must block")
	}
}

var errNotFoundForTest = errors.New("not found")

// A DNS name under a special-use or internal name is refused everywhere; one under .example,
// .test or .invalid is refused in production only.
func TestNormalizeAndValidateDomainReservedNames(t *testing.T) {
	t.Cleanup(func() { model.SetProductionNames(false) })
	for _, production := range []bool{false, true} {
		model.SetProductionNames(production)
		for _, bad := range []string{"auth.corp", "x.internal", "a.local", "a.home.arpa", "1.0.0.127.in-addr.arpa", "x.onion", "localhost.localdomain", "x.lan"} {
			if _, err := validator.NormalizeAndValidateDomain(bad); err == nil {
				t.Errorf("production=%v: %q accepted", production, bad)
			}
		}
		for _, name := range []string{"a.example", "a.test", "a.invalid", "example.com", "a.example.net", "a.example.org"} {
			_, err := validator.NormalizeAndValidateDomain(name)
			if (err != nil) != production {
				t.Errorf("production=%v: %q: %v", production, name, err)
			}
		}
	}
}
