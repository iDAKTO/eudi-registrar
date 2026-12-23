// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator_test

import (
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
)

func fieldFormatWRP() *model.WalletRelyingParty {
	return &model.WalletRelyingParty{
		Identifier:  "FR-SIREN-000000018",
		LegalName:   "Acme Bank",
		Country:     "FR",
		Identifiers: []model.Identifier{{Type: "SIREN", Value: "000000018"}},
		Contact:     &model.ElectronicAddress{Email: "contact@acme.example"},
		Services: []model.WalletRelyingPartyService{{
			ServiceIdentifier:    "srv-01",
			ServiceTradeName:     "Acme Service",
			Entitlements:         []string{"Service_Provider"},
			ProvidesAttestations: []model.ProvidedAttestation{{Format: "mso_mdoc", Type: "eu.europa.ec.eudi.pid.1"}},
			IntendedUses: []model.IntendedUse{{
				IntendedUseID: "iuse-01",
				Purpose:       []model.LanguageString{{Lang: "en", Value: "Account opening"}},
				PrivacyPolicy: model.Policy{PolicyURI: "https://acme.example/privacy"},
				Credentials: []model.Credential{
					{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}},
					{Format: "dc+sd-jwt", Type: "https://credentials.example.org/identity_credential"},
				},
			}},
		}},
	}
}

func fieldFormatCheck(t *testing.T, wrp *model.WalletRelyingParty) model.CheckResult {
	t.Helper()
	v, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	for _, c := range v.ValidateWRP(wrp) {
		if c.ID == "field_format_valid" {
			return c
		}
	}
	t.Fatal("check field_format_valid not produced")
	return model.CheckResult{}
}

func TestFieldFormats_AcceptsRegularValues(t *testing.T) {
	if c := fieldFormatCheck(t, fieldFormatWRP()); c.Result != "PASS" {
		t.Fatalf("expected PASS, got %s: %s", c.Result, c.Detail)
	}
}

// Machine-readable fields are displayed on public and operator pages: a value
// carrying markup, spaces or control characters must block the request.
func TestFieldFormats_RefusesMarkupAndMalformedValues(t *testing.T) {
	const payload = `x<img src=x onerror=alert(1)>`
	cases := []struct {
		name   string
		mutate func(*model.WalletRelyingParty)
		field  string
	}{
		{"country with markup", func(w *model.WalletRelyingParty) { w.Country = `<B>` }, "country"},
		{"country in lower case", func(w *model.WalletRelyingParty) { w.Country = "fr" }, "country"},
		{"country too long", func(w *model.WalletRelyingParty) { w.Country = "FRA" }, "country"},
		{"main identifier", func(w *model.WalletRelyingParty) { w.Identifier = "FR-SIREN-" + payload }, "identifier"},
		{"identifier type", func(w *model.WalletRelyingParty) { w.Identifiers[0].Type = payload }, "identifiers[0].type"},
		{"identifier value", func(w *model.WalletRelyingParty) { w.Identifiers[0].Value = payload }, "identifiers[0].value"},
		{"service identifier", func(w *model.WalletRelyingParty) { w.Services[0].ServiceIdentifier = payload }, "serviceIdentifier"},
		{"service identifier with a path", func(w *model.WalletRelyingParty) { w.Services[0].ServiceIdentifier = "../srv" }, "serviceIdentifier"},
		{"intended-use identifier", func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses[0].IntendedUseID = "iuse-poc" + payload }, "intendedUseIdentifier"},
		{"empty intended-use identifier", func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses[0].IntendedUseID = "" }, "intendedUseIdentifier"},
		{"credential format", func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses[0].Credentials[0].Format = payload }, "credentials[0].format"},
		{"credential type", func(w *model.WalletRelyingParty) {
			w.Services[0].IntendedUses[0].Credentials[0].Type = `urn:x"><script>`
		}, "credentials[0].type"},
		{"provided attestation format", func(w *model.WalletRelyingParty) { w.Services[0].ProvidesAttestations[0].Format = "dc sd jwt" }, "providesAttestations[0].format"},
		{"provided attestation type", func(w *model.WalletRelyingParty) { w.Services[0].ProvidesAttestations[0].Type = "a\nb" }, "providesAttestations[0].type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrp := fieldFormatWRP()
			tc.mutate(wrp)
			c := fieldFormatCheck(t, wrp)
			if c.Result != "FAIL" || !c.Blocking {
				t.Fatalf("expected a blocking FAIL, got %s (blocking=%v): %s", c.Result, c.Blocking, c.Detail)
			}
			if !strings.Contains(c.Detail, tc.field) {
				t.Errorf("the detail must name %q, got %q", tc.field, c.Detail)
			}
		})
	}
}

func TestFieldFormats_DetailIsBounded(t *testing.T) {
	wrp := fieldFormatWRP()
	wrp.Country = strings.Repeat("A", 5000)
	if c := fieldFormatCheck(t, wrp); len(c.Detail) > 400 {
		t.Errorf("the detail repeats an oversized value (%d bytes)", len(c.Detail))
	}
}

// The identifier of an organisation is the key of its record, stored in 64-character columns: a
// longer one must be refused at submission, not at acceptance.
func TestFieldFormats_IdentifierLengthMatchesTheDatabaseColumns(t *testing.T) {
	wrp := fieldFormatWRP()
	wrp.Identifier = "FR-" + strings.Repeat("1", 61) // 64 characters
	if c := fieldFormatCheck(t, wrp); c.Result != "PASS" {
		t.Fatalf("a 64-character identifier must be accepted, got %s: %s", c.Result, c.Detail)
	}
	wrp.Identifier += "1" // 65 characters
	if c := fieldFormatCheck(t, wrp); c.Result != "FAIL" {
		t.Fatalf("a 65-character identifier must be refused, got %s", c.Result)
	}
}

// Fields that were outside the format rules: the legal representative, the postal address, the
// sub-entitlements and the served services.
func TestFieldFormats_CoversTheRemainingFields(t *testing.T) {
	const payload = `x<img src=x onerror=alert(1)>`
	cases := []struct {
		name   string
		mutate func(*model.WalletRelyingParty)
		field  string
	}{
		{"representative name", func(w *model.WalletRelyingParty) {
			w.LegalRepresentative = &model.LegalRepresentative{Name: payload}
		}, "legalRepresentative.name"},
		{"representative e-mail", func(w *model.WalletRelyingParty) {
			w.LegalRepresentative = &model.LegalRepresentative{Name: "Alice", Email: "not an address"}
		}, "legalRepresentative.email"},
		{"representative phone", func(w *model.WalletRelyingParty) {
			w.LegalRepresentative = &model.LegalRepresentative{Name: "Alice", Phone: "call me"}
		}, "legalRepresentative.phone"},
		{"postal street", func(w *model.WalletRelyingParty) {
			w.PostalAddress = &model.PostalAddress{StreetAddress: "1 rue\nde la Paix", Country: "FR"}
		}, "postalAddress.streetAddress"},
		{"postal country", func(w *model.WalletRelyingParty) {
			w.PostalAddress = &model.PostalAddress{Locality: "Paris", Country: "ZZ"}
		}, "postalAddress.country"},
		{"sub-entitlement", func(w *model.WalletRelyingParty) { w.Services[0].SubEntitlements = []string{"psp as"} }, "subEntitlements[0]"},
		{"served service", func(w *model.WalletRelyingParty) { w.Services[0].ServedWRPServices = []string{payload} }, "servedWRPServices[0]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrp := fieldFormatWRP()
			tc.mutate(wrp)
			v, err := validator.NewValidator("")
			if err != nil {
				t.Fatal(err)
			}
			var found bool
			for _, c := range v.ValidateWRP(wrp) {
				if (c.ID == "field_format_valid" || c.ID == "certified_values_valid") && c.Result == "FAIL" && strings.Contains(c.Detail, tc.field) {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected a blocking failure naming %q", tc.field)
			}
		})
	}

	wrp := fieldFormatWRP()
	wrp.LegalRepresentative = &model.LegalRepresentative{Name: "Alice Martin", Email: "alice@acme.example", Phone: "+33 1 99 00 12 34", Role: "Chief Executive Officer"}
	wrp.PostalAddress = &model.PostalAddress{StreetAddress: "1 Rue de l'Exemple", PostalCode: "75002", Locality: "Paris", Country: "FR"}
	wrp.Services[0].SubEntitlements = []string{"psp_as", "https://uri.etsi.org/19475/SubEntitlement/psp/psp_pi"}
	for _, c := range fieldCheckAll(t, wrp) {
		if c.Result == "FAIL" && (c.ID == "field_format_valid" || c.ID == "certified_values_valid") {
			t.Errorf("regular values refused: %s: %s", c.ID, c.Detail)
		}
	}
}

func fieldCheckAll(t *testing.T, wrp *model.WalletRelyingParty) []model.CheckResult {
	t.Helper()
	v, err := validator.NewValidator("")
	if err != nil {
		t.Fatal(err)
	}
	return v.ValidateWRP(wrp)
}

func certifiedValuesCheck(t *testing.T, wrp *model.WalletRelyingParty) model.CheckResult {
	t.Helper()
	v, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}
	for _, c := range v.ValidateWRP(wrp) {
		if c.ID == "certified_values_valid" {
			return c
		}
	}
	t.Fatal("check certified_values_valid not produced")
	return model.CheckResult{}
}

// A contact address is accepted or refused by the rule that sending uses: an apostrophe is
// valid in an unquoted local part, an address literal is refused with a field error, and a URL
// whose host cannot be converted to its ASCII form is refused.
func TestFieldFormats_ContactAddressesFollowTheSendingRule(t *testing.T) {
	for _, ok := range []string{"o'brien@acme.example", "user@bücher.example"} {
		wrp := fieldFormatWRP()
		wrp.Contact.Email = ok
		if c := certifiedValuesCheck(t, wrp); c.Result != "PASS" {
			t.Errorf("%q: expected PASS, got %s: %s", ok, c.Result, c.Detail)
		}
	}
	for _, tc := range []struct{ field, value string }{
		{"contact.email", "a@[1.2.3.4]"},
		{"contact.uri", "https://xn--.example/é"},
	} {
		wrp := fieldFormatWRP()
		if tc.field == "contact.email" {
			wrp.Contact.Email = tc.value
		} else {
			wrp.Contact.URI = tc.value
		}
		c := certifiedValuesCheck(t, wrp)
		if c.Result != "FAIL" || !c.Blocking || !strings.Contains(c.Detail, tc.field) {
			t.Errorf("%q: expected a blocking FAIL naming %s, got %s: %s", tc.value, tc.field, c.Result, c.Detail)
		}
	}
}
