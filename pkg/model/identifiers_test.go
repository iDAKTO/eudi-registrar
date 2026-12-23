// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model_test

import (
	"testing"

	"eudi-registrar/pkg/model"
)

// The fallback organisation identifier keeps the type of the identifier: an EORI number and a DUNS
// number that look alike do not name one legal person.
func TestComputeOrganizationIdentifier_FallbackKeepsTheType(t *testing.T) {
	eori := &model.WalletRelyingParty{Identifier: "FR-EORI-123456", Country: "FR"}
	duns := &model.WalletRelyingParty{Identifier: "FR-DUNS-123456", Country: "FR"}
	if a, b := eori.ComputeOrganizationIdentifier(), duns.ComputeOrganizationIdentifier(); a == b {
		t.Fatalf("two types must not give one organisation identifier: %s", a)
	}
	if _, shared := model.SharedIdentifier(eori, duns); shared {
		t.Error("an EORI and a DUNS identifier with the same digits are not the same legal person")
	}
	// The three known types keep their form.
	for id, want := range map[string]string{
		"FR-SIREN-000000018": "NTRFR-000000018",
		"FR-VAT-FR000000018": "VATFR-FR000000018",
		"FR-LEI-969500ACME":  "LEIXG-969500ACME",
	} {
		if got := (&model.WalletRelyingParty{Identifier: id, Country: "FR"}).ComputeOrganizationIdentifier(); got != want {
			t.Errorf("%s: got %s, want %s", id, got, want)
		}
	}
}

// Values that differ only by punctuation or case are the same identifier.
func TestSharedIdentifier_IgnoresPunctuation(t *testing.T) {
	a := &model.WalletRelyingParty{Identifier: "A", Identifiers: []model.Identifier{{Type: "VAT", Value: "FR 12.345.678-901"}}}
	b := &model.WalletRelyingParty{Identifier: "B", Identifiers: []model.Identifier{{Type: "vat", Value: "fr12345678901"}}}
	if _, ok := model.SharedIdentifier(a, b); !ok {
		t.Error("values that differ by punctuation and case must be seen as equal")
	}
	c := &model.WalletRelyingParty{Identifier: "C", Identifiers: []model.Identifier{{Type: "VAT", Value: "FR12345678902"}}}
	if _, ok := model.SharedIdentifier(a, c); ok {
		t.Error("different values must stay different")
	}
}
