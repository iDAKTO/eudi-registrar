// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// The validator's rule for the identifier of a service and of an intended use
// (pkg/validator: reLocalID).
var localIDRule = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

func TestAsciiSlug(t *testing.T) {
	tests := map[string]string{
		"Acme Onboarding":                     "acme_onboarding",
		"Acme-Pay":                            "acme_pay",
		"  spaced   out  ":                    "spaced_out",
		"Café de l'Étoile":                    "cafe_de_l_etoile",
		"Société Générale d'Énergie & Cie":    "societe_generale_d_energie_cie",
		"Œuvre – Ça va ? Niño Øresund Straße": "oeuvre_ca_va_nino_oresund_strasse",
		"A&B <script>alert(1)</script>":       "a_b_script_alert_1_script",
		"Ψηφιακή Υπηρεσία":                    "",
		"Ψηφιακή Υπηρεσία 2":                  "2",
		"Υπηρεσία Café":                       "cafe",
		"!!!":                                 "",
		"":                                    "",
		"日本語":                                 "",
	}
	for in, want := range tests {
		if got := asciiSlug(in); got != want {
			t.Errorf("asciiSlug(%q) = %q, want %q", in, got, want)
		}
	}
	long := asciiSlug(strings.Repeat("abcdefghij ", 20))
	if len(long) > maxSlugLength || strings.HasSuffix(long, "_") {
		t.Errorf("long slug %q (%d)", long, len(long))
	}
}

// Whatever the names, the default identifiers satisfy the validator's rule and
// are never empty; the same names give the same identifiers.
func TestDefaultIdentifiers_AlwaysSatisfyTheLocalIDRule(t *testing.T) {
	names := []string{
		"Acme Onboarding", "Café de l'Étoile", "Société Générale d'Énergie & Cie",
		"Ψηφιακή Υπηρεσία Πολιτών", "Υπηρεσία", "日本語", "!!!", "", "   ",
		strings.Repeat("Très long nom de service ", 12),
		"<img src=x onerror=alert(1)>", "../../etc/passwd", "a\x00b\nc",
	}
	for _, srvName := range names {
		for _, legalName := range []string{"Banque Française S.A.", "Ελληνική Τράπεζα Α.Ε.", ""} {
			slug := identifierSlug(srvName, legalName)
			srv := defaultServiceID(nil, slug, srvName)
			use := defaultIntendedUseID(nil, srv, slug)
			for _, id := range []string{srv, use} {
				if !localIDRule.MatchString(id) {
					t.Errorf("names %q / %q: identifier %q does not satisfy the rule", srvName, legalName, id)
				}
			}
			if srv == "srv-" || use == "iuse--01" {
				t.Errorf("names %q / %q: empty slug in %q / %q", srvName, legalName, srv, use)
			}
			if again := identifierSlug(srvName, legalName); again != slug {
				t.Errorf("slug of %q / %q is not stable: %q then %q", srvName, legalName, slug, again)
			}
		}
	}

	// Two different Greek names do not share an identifier.
	a := identifierSlug("Ψηφιακή Υπηρεσία", "")
	b := identifierSlug("Ψηφιακή Υπηρεσία Πολιτών", "")
	if a == b {
		t.Errorf("different names give the same slug %q", a)
	}
	// The legal name takes over when the service name holds no Latin letter.
	if got := identifierSlug("Υπηρεσία", "Banque Française S.A."); got != "banque_francaise_s_a" {
		t.Errorf("legal name fallback: %q", got)
	}
}

func TestDefaultIdentifiers_UniqueWithinTheOrganisation(t *testing.T) {
	wrp := &model.WalletRelyingParty{Services: []model.WalletRelyingPartyService{
		{
			ServiceIdentifier: "srv-cafe", ServiceTradeName: "Café",
			IntendedUses: []model.IntendedUse{{IntendedUseID: "iuse-cafe-01"}},
		},
		{ServiceIdentifier: "srv-cafe_2", ServiceTradeName: "Cafe!"},
	}}

	// The same service name is the same service: its identifier is reused, and
	// so is the identifier of its intended use (the filing replaces it).
	if got := defaultServiceID(wrp, "cafe", "café"); got != "srv-cafe" {
		t.Errorf("same service: %q", got)
	}
	if got := defaultIntendedUseID(wrp, "srv-cafe", "cafe"); got != "iuse-cafe-01" {
		t.Errorf("same service, intended use: %q", got)
	}

	// Another name that spells the same: a new identifier.
	if got := defaultServiceID(wrp, "cafe", "Cafe?"); got != "srv-cafe_3" {
		t.Errorf("another service with the same slug: %q", got)
	}
	// An identifier held by an intended use of another service is skipped.
	if got := defaultIntendedUseID(wrp, "srv-cafe_3", "cafe"); got != "iuse-cafe-02" {
		t.Errorf("intended use of another service: %q", got)
	}
	for _, id := range []string{defaultServiceID(wrp, "cafe", "Cafe?"), defaultIntendedUseID(wrp, "srv-cafe_3", "cafe")} {
		if !localIDRule.MatchString(id) {
			t.Errorf("%q does not satisfy the rule", id)
		}
	}
}
