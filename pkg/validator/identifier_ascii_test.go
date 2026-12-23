// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator_test

import (
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// The register compares identifiers by their letters and digits in the database and in Go, and
// the two agree for ASCII only: an identifier with another letter or digit is refused.
func TestIdentifiersAreASCII(t *testing.T) {
	v := defaultValidator(t)
	for _, tc := range []struct {
		name string
		id   model.Identifier
		fail bool
	}{
		{"ASCII with punctuation and spaces", model.Identifier{Type: "VAT", Value: "FR 12-345.678/90"}, false},
		{"sharp s", model.Identifier{Type: "VAT", Value: "DE12ß"}, true},
		{"Hebrew letter", model.Identifier{Type: "EORI", Value: "FR1\u05d0"}, true},
		{"full-width digit", model.Identifier{Type: "EORI", Value: "FR１２３"}, true},
		{"accented letter in the type", model.Identifier{Type: "TVÀ", Value: "FR123456789"}, true},
		{"non-ASCII punctuation is not a letter", model.Identifier{Type: "EORI", Value: "FR123\u2013456"}, false},
		{"non-ASCII space", model.Identifier{Type: "EORI", Value: "FR123\u00a0456"}, false},
		{"Roman numeral (a number, not a digit)", model.Identifier{Type: "VAT", Value: "FR00975411000\u2167"}, true},
		{"combining mark", model.Identifier{Type: "VAT", Value: "FR1234\u0345"}, true},
		{"symbol", model.Identifier{Type: "VAT", Value: "FR1234\u00a9"}, true},
		{"unassigned code point", model.Identifier{Type: "VAT", Value: "FR1234\U000e0fff"}, true},
		{"mark in the type", model.Identifier{Type: "V\u0345AT", Value: "FR123456789"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrp := fieldFormatWRP()
			wrp.Identifiers = append(wrp.Identifiers, tc.id)
			var found *model.CheckResult
			for _, c := range v.ValidateWRP(wrp) {
				if c.ID == "identifier_ascii" {
					c := c
					found = &c
				}
			}
			if tc.fail && (found == nil || found.Result != "FAIL" || !found.Blocking) {
				t.Errorf("must block, got %+v", found)
			}
			if !tc.fail && found != nil {
				t.Errorf("must pass, got %+v", found)
			}
		})
	}
}

// A record registered before the rule, with a character the rule refuses, stays updatable: only a
// new or changed identifier is refused.
func TestIdentifiersAreASCII_RegisteredValueStaysEditable(t *testing.T) {
	v := defaultValidator(t)
	old := model.Identifier{Type: "VAT", Value: "FR00975411000\u2167"}
	registered := fieldFormatWRP()
	registered.Identifiers = append(registered.Identifiers, old)
	refused := func(reg, wrp *model.WalletRelyingParty) bool {
		for _, c := range v.ValidateWRPAgainst(reg, wrp) {
			if c.ID == "identifier_ascii" && c.Result == "FAIL" {
				return true
			}
		}
		return false
	}
	unchanged := fieldFormatWRP()
	unchanged.Identifiers = append(unchanged.Identifiers, old)
	if refused(registered, unchanged) {
		t.Error("an identifier the register already holds, unchanged, must not block an edit")
	}
	if !refused(nil, unchanged) {
		t.Error("the same identifier on a new registration must be refused")
	}
	changed := fieldFormatWRP()
	changed.Identifiers = append(changed.Identifiers, model.Identifier{Type: "VAT", Value: "FR00975411000\u2168"})
	if !refused(registered, changed) {
		t.Error("a changed identifier with a character outside the set must be refused")
	}
}

// The type of an identifier is compared as it is written (trimmed, ASCII letters in upper case):
// a type with punctuation around or inside its words ("SIREN.", "VAT-", "SIREN__") is a different
// type for the register, so that the same number under it would be neither found as a duplicate
// nor checked as a SIREN or a VAT number. Only letters, digits and a single underscore between
// them (TAX_NUMBER, NATIONAL_ID) are accepted in a new or changed type.
func TestIdentifierTypesHoldLettersDigitsAndUnderscoresOnly(t *testing.T) {
	v := defaultValidator(t)
	refused := func(registered, wrp *model.WalletRelyingParty) bool {
		for _, c := range v.ValidateWRPAgainst(registered, wrp) {
			if c.ID == "field_format_valid" && c.Result == "FAIL" {
				return true
			}
		}
		return false
	}
	withType := func(typ string) *model.WalletRelyingParty {
		w := fieldFormatWRP()
		w.Identifiers = []model.Identifier{{Type: typ, Value: "000000018"}}
		return w
	}
	for typ, fail := range map[string]bool{
		"SIREN": false, "siren": false, "TAX_NUMBER": false, "NATIONAL_ID": false, "X509": false, " SIREN ": true,
		"SIREN.": true, "SIREN-": true, "-SIREN": true, "SIREN_": true, "_SIREN": true, "SIREN__NUMBER": true,
		"SI-REN": true, "SI REN": true, "SIREN/": true, "VAT\u2010": true, "VAT\u00a0": true, "SIREN:": true,
	} {
		if got := refused(nil, withType(typ)); got != fail {
			t.Errorf("type %q: refused = %v, want %v", typ, got, fail)
		}
	}
	// The type is at most 32 characters; the pattern has no bound of its own.
	if refused(nil, withType(strings.Repeat("A", 32))) {
		t.Error("a type of 32 characters must be accepted")
	}
	if !refused(nil, withType(strings.Repeat("A", 33))) {
		t.Error("a type of 33 characters must be refused")
	}
	if !refused(nil, withType(strings.Repeat("AB_", 20)+"C")) {
		t.Error("a long type made of words with underscores must be refused")
	}
	// A record stored with such a type stays editable while the type is left as it is.
	stored := withType("SIREN-")
	if refused(stored, withType("SIREN-")) {
		t.Error("a type the register already holds, unchanged, must not block an edit")
	}
	if !refused(stored, withType("SIREN.")) {
		t.Error("a changed type with punctuation must be refused")
	}
}
