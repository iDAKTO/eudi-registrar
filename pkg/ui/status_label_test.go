// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"testing"

	"eudi-registrar/pkg/ui"
)

// TestWRPStatusLabel checks that the registration status of a relying party
// and the status of a certificate or service keep their own wording where a
// language distinguishes them, although they share the same codes.
func TestWRPStatusLabel(t *testing.T) {
	cases := []struct {
		lang, status, wrp, other string
	}{
		{"fr", "SUSPENDED", "Suspendue", "Suspendu"},
		{"fr", "CANCELLED", "Annulée", "Annulé"},
		{"fr", "REGISTERED", "Enregistrée", "Enregistrée"},
		{"en", "SUSPENDED", "Suspended", "Suspended"},
		{"en", "CANCELLED", "Cancelled", "Cancelled"},
	}
	for _, c := range cases {
		if got := ui.WRPStatusLabel(c.lang, c.status); got != c.wrp {
			t.Errorf("WRPStatusLabel(%q, %q) = %q, want %q", c.lang, c.status, got, c.wrp)
		}
		if got := ui.StatusLabel(c.lang, c.status); got != c.other {
			t.Errorf("StatusLabel(%q, %q) = %q, want %q", c.lang, c.status, got, c.other)
		}
	}
	// A value that is not a registration status is labelled as unknown, never with its own text.
	for _, other := range []string{"UNDER_REVIEW", "Canceled"} {
		if got := ui.WRPStatusLabel("en", other); got != "Unknown status" {
			t.Errorf("WRPStatusLabel(en, %q) = %q, want %q", other, got, "Unknown status")
		}
	}
	// The stored spelling is read in its normalised form.
	if got := ui.WRPStatusLabel("en", " revoked "); got != "Cancelled" {
		t.Errorf("WRPStatusLabel(en, \" revoked \") = %q, want Cancelled", got)
	}
}
