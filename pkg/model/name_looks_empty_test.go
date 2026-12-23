// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import "testing"

// A name is refused when it holds a character that shows as blank without being a space: the
// braille blank pattern and the hangul filler pass for letters in a form and show nothing on a
// page, in a certificate or in a notice.
func TestCheckName_RefusesCharactersThatLookEmpty(t *testing.T) {
	for name, s := range map[string]string{
		"braille blank alone":     "\u2800",
		"braille blanks":          "\u2800\u2800\u2800",
		"hangul filler alone":     "\u3164",
		"hangul filler in a name": "Acme\u3164Bank",
		"braille blank at an end": "Acme Bank\u2800",
		"hangul choseong filler":  "Acme\u115fBank",
		"hangul jungseong filler": "\u1160",
		"halfwidth hangul filler": "Acme Bank\uffa0",
	} {
		if err := CheckName(s); err == nil {
			t.Errorf("%s: %q was accepted as a name", name, s)
		}
		if err := CheckNameLine(s); err == nil {
			t.Errorf("%s: %q was accepted as a name on one line", name, s)
		}
	}
	for name, s := range map[string]string{"plain": "Acme Bank & Trust S.A.", "accented": "Société Générale", "greek": "Ελληνική Τράπεζα", "korean": "한국은행"} {
		if err := CheckName(s); err != nil {
			t.Errorf("%s: %q refused: %v", name, s, err)
		}
		if err := CheckNameLine(s); err != nil {
			t.Errorf("%s: %q refused on one line: %v", name, s, err)
		}
	}
	if err := CheckNameLine("Acme\nBank"); err == nil {
		t.Error("a line break in a name on one line was accepted")
	}
}
