// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import "testing"

// The registrar sends the notices of Article 9(5) to the contact addresses and does not
// negotiate SMTPUTF8: an address with a local part that is not ASCII could never be
// notified, so it is refused at registration. An internationalised domain is accepted when
// it converts to its ASCII form (the notifier sends to that form).
func TestCheckEmail_AddressesThatCanBeSentTo(t *testing.T) {
	for _, ok := range []string{"contact@acme.example", "first.last+tag@sub.acme.example", "user@bücher.example", "user@例え.jp"} {
		if err := CheckEmail(ok); err != nil {
			t.Errorf("CheckEmail(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"jörg@acme.example", "用户@acme.example", "jörg@bücher.example", // local part that is not ASCII
		"", "no-at-sign", "@acme.example", "user@", "a b@acme.example", "Name <a@b.example>", "a@b.example, c@d.example",
	} {
		if err := CheckEmail(bad); err == nil {
			t.Errorf("CheckEmail(%q) = nil, want an error", bad)
		}
	}
}
