// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import "testing"

// The comparison form of an identifier is defined over ASCII letters and digits only: anything else
// is dropped from a value, whatever Unicode says of it. (The database computes the same form; a
// test in pkg/db runs every code point through both.)
func TestNormalIdentifierForms(t *testing.T) {
	for in, want := range map[string]string{
		"FR 12-345.678/90": "FR1234567890",
		"fr12ab":           "FR12AB",
		"FR1\u2167":        "FR1", // Roman numeral
		"x\u0345y":         "XY",  // combining mark
		"a\u00dfb":         "AB",  // sharp s
		"a\u0131b":         "AB",  // dotless i is not an I
		"a\u017fb":         "AB",  // long s is not an S
		"a\u212ab":         "AB",  // Kelvin sign is not a K
		"\uff11\uff12":     "",    // full-width digits
		"":                 "",
	} {
		if got := NormalIdentifierValue(in); got != want {
			t.Errorf("value %q: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		" vat\t":    "VAT",
		"\u00a0VAT": "VAT",
		"v\u00e0t":  "V\u00e0T", // other characters are kept as they are
		"\u0131":    "\u0131",
		"SIREN":     "SIREN",
	} {
		if got := NormalIdentifierType(in); got != want {
			t.Errorf("type %q: %q, want %q", in, got, want)
		}
	}
	if got := FoldIdentifier("NTRFR-ab\u00c9"); got != "ntrfr-ab\u00c9" {
		t.Errorf("fold: %q", got)
	}
}
