// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator

import (
	"testing"

	"eudi-registrar/pkg/model"
)

// The catalogue version is the registrar's stamp: the validator writes it on the record it checks,
// but never into arrays that another record shares with it.
func TestValidate_DoesNotWriteTheCatalogVersionIntoArraysSharedWithAnotherRecord(t *testing.T) {
	v, err := NewDefaultValidator()
	if err != nil {
		t.Fatal(err)
	}
	registered := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018", LegalName: "Acme", Country: "FR",
		Services: []model.WalletRelyingPartyService{{
			ServiceIdentifier: "srv-01", Entitlements: []string{"Service_Provider"},
			IntendedUses: []model.IntendedUse{{IntendedUseID: "iuse-01", CatalogVersion: "cat-2026.1", Status: "ACTIVE"}},
		}},
	}
	patched := *registered // shares the arrays of services and intended uses
	v.ValidateWRPAgainst(registered, &patched)
	if got := registered.Services[0].IntendedUses[0].CatalogVersion; got != "cat-2026.1" {
		t.Fatalf("the validation wrote into the record that shares its arrays: version %q", got)
	}
}
