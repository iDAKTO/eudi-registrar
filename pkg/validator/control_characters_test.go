// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator_test

import (
	"testing"

	"eudi-registrar/pkg/model"
)

// A control character in a declared text is refused, in every text field of an organisation: the
// database refuses a NUL character (an internal error for the user) and the file storage stores
// it, so the refusal is made before any storage. A value the registered record already holds,
// unchanged, is not refused again.
func TestControlCharactersAreRefusedInEveryDeclaredText(t *testing.T) {
	v := defaultValidator(t)
	withClaim := func() *model.WalletRelyingParty {
		w := fieldFormatWRP()
		w.Services[0].IntendedUses[0].Credentials[0].Claims[0].DisplayName = []model.LanguageString{{Lang: "en", Value: "Family name"}}
		w.Services[0].DNSNames = []string{"app.acme.example"}
		w.UsesIntermediaries = []string{"FR-SIREN-000000026"}
		return w
	}
	cases := []struct {
		name   string
		mutate func(*model.WalletRelyingParty)
	}{
		{"identifier value", func(w *model.WalletRelyingParty) { w.Identifiers[0].Value = "00000\x0018" }},
		{"identifier type", func(w *model.WalletRelyingParty) { w.Identifiers[0].Type = "SI\x00REN" }},
		{"legal name", func(w *model.WalletRelyingParty) { w.LegalName = "Acme\x00 Bank" }},
		{"service trade name", func(w *model.WalletRelyingParty) { w.Services[0].ServiceTradeName = "Acme\x00" }},
		{"purpose", func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses[0].Purpose[0].Value = "Account\x00" }},
		{"credential type", func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses[0].Credentials[1].Type = "urn:x\x00" }},
		{"organisation using an intermediary", func(w *model.WalletRelyingParty) { w.UsesIntermediaries = []string{"FR-SIREN-0\x0000026"} }},
		{"domain name", func(w *model.WalletRelyingParty) { w.Services[0].DNSNames = []string{"app.acme.example\x00"} }},
		{"claim display name", func(w *model.WalletRelyingParty) {
			w.Services[0].IntendedUses[0].Credentials[0].Claims[0].DisplayName[0].Value = "Family\x00 name"
		}},
		{"claim display language", func(w *model.WalletRelyingParty) {
			w.Services[0].IntendedUses[0].Credentials[0].Claims[0].DisplayName[0].Lang = "en\x00"
		}},
		{"privacy policy type", func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses[0].PrivacyPolicy.Type = "x\x00" }},
		{"control character other than NUL", func(w *model.WalletRelyingParty) { w.Services[0].DNSNames = []string{"app.acme.example\x07"} }},
	}
	refused := func(registered, wrp *model.WalletRelyingParty) bool {
		for _, c := range v.ValidateWRPAgainst(registered, wrp) {
			if c.Result == "FAIL" && c.Blocking && (c.ID == "field_format_valid" || c.ID == "certified_values_valid") {
				return true
			}
		}
		return false
	}
	if refused(nil, withClaim()) {
		t.Fatal("the control record must pass the format checks")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrp := withClaim()
			tc.mutate(wrp)
			if !refused(nil, wrp) {
				t.Errorf("a control character in the %s is not refused", tc.name)
			}
			// Held by the registered record, unchanged: edits stay possible.
			stored := withClaim()
			tc.mutate(stored)
			same := withClaim()
			tc.mutate(same)
			if refused(stored, same) {
				t.Errorf("the %s the register already holds, unchanged, must not block an edit", tc.name)
			}
		})
	}
}
