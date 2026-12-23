// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// What the repository hands out is a copy all the way down: writing into the arrays of a record that
// was read (a service status, an intended use, an attribute path) does not change the index before
// the record is saved. What it stores is a copy too: a later write into the record that was saved
// does not change the index.
func TestFileRepository_RecordsAreDeepCopies(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	saved := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018", LegalName: "Acme", Country: "FR", Status: model.WRPStatusRegistered,
		Services: []model.WalletRelyingPartyService{{
			ServiceIdentifier: "srv-01", Status: "ACTIVE", Entitlements: []string{"Service_Provider"},
			IntendedUses: []model.IntendedUse{{
				IntendedUseID: "iuse-01", Status: "ACTIVE",
				Credentials: []model.Credential{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}}},
			}},
		}},
		Certificates: []model.CertificateHistoryEntry{{ID: "c1", Type: "WRPRC", Status: "VALID"}},
	}
	if err := repo.SaveWRP(saved); err != nil {
		t.Fatal(err)
	}
	// A write into the record that was saved does not reach the index.
	saved.Services[0].Status = "SUSPENDED"
	saved.Certificates[0].Status = "REVOKED"

	scribble := func(w *model.WalletRelyingParty) {
		w.Services[0].Status = "SUSPENDED"
		w.Services[0].Entitlements[0] = "other"
		w.Services[0].IntendedUses[0].Status = "REVOKED"
		w.Services[0].IntendedUses[0].Credentials[0].Claims[0].Path[0] = "changed"
		w.Certificates[0].Status = "REVOKED"
	}
	check := func(t *testing.T, name string) {
		t.Helper()
		got, err := repo.GetWRP("FR-SIREN-000000018")
		if err != nil {
			t.Fatal(err)
		}
		if got.Services[0].Status != "ACTIVE" || got.Services[0].Entitlements[0] != "Service_Provider" ||
			got.Services[0].IntendedUses[0].Status != "ACTIVE" ||
			got.Services[0].IntendedUses[0].Credentials[0].Claims[0].Path[0] != "family_name" ||
			got.Certificates[0].Status != "VALID" {
			t.Fatalf("%s: the index was changed through a record that was handed out or saved: %+v", name, got.Services[0])
		}
	}
	check(t, "after a write into the saved record")

	read, _ := repo.GetWRP("FR-SIREN-000000018")
	scribble(read)
	check(t, "GetWRP")

	listed, _, err := repo.ListWRPs(repository.WRPFilter{})
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListWRPs: %v (%d)", err, len(listed))
	}
	scribble(listed[0])
	check(t, "ListWRPs")

	current, _ := repo.GetWRP("FR-SIREN-000000018")
	version, err := repo.GetWRPVersion("FR-SIREN-000000018", current.Version)
	if err != nil {
		t.Fatal(err)
	}
	scribble(version)
	check(t, "GetWRPVersion")
}
