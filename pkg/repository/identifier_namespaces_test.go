// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// An organisation is read by its identifier only; the organisation identifier of another one does
// not answer for it, and the two names never designate two records: both storages answer the same.
func TestWRPIdentifierAndOrganisationIdentifierNeverCross(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			n := time.Now().UnixNano() % 1_000_000_000
			siren := fmt.Sprintf("%09d", n)
			victim := &model.WalletRelyingParty{
				Identifier: "FR-SIREN-" + siren, Country: "FR", LegalName: "Victim",
				Identifiers: []model.Identifier{{Type: "SIREN", Value: siren}},
			}
			if err := repo.SaveWRP(victim); err != nil {
				t.Fatal(err)
			}
			sub := victim.ComputeOrganizationIdentifier()
			if sub == "" || sub == victim.Identifier {
				t.Fatalf("the test needs an organisation identifier different from the identifier, got %q", sub)
			}

			// The organisation identifier does not answer for the organisation.
			if _, err := repo.GetWRP(sub); !errors.Is(err, repository.ErrNotFound) {
				t.Fatalf("GetWRP(%q) = %v, want ErrNotFound", sub, err)
			}

			// A new organisation whose identifier is the organisation identifier of another is refused.
			attacker := &model.WalletRelyingParty{
				Identifier: sub, Country: "FR", LegalName: "Attacker",
				Identifiers: []model.Identifier{{Type: "LEI", Value: fmt.Sprintf("LEI%017d", n)}},
			}
			if err := repo.SaveWRP(attacker); !errors.Is(err, repository.ErrDuplicateOrganisation) {
				t.Fatalf("an identifier equal to another's organisation identifier: err = %v, want ErrDuplicateOrganisation", err)
			}
			got, err := repo.GetWRP(victim.Identifier)
			if err != nil || got.LegalName != "Victim" {
				t.Fatalf("GetWRP(victim) = %v, %v", got, err)
			}

			// The reverse: an organisation whose organisation identifier is the identifier of another.
			holder := &model.WalletRelyingParty{
				Identifier: fmt.Sprintf("NTRFR-%09d", (n+1)%1_000_000_000), Country: "FR", LegalName: "Holder",
				Identifiers: []model.Identifier{{Type: "LEI", Value: fmt.Sprintf("LEI%017d", n+1)}},
			}
			if err := repo.SaveWRP(holder); err != nil {
				t.Fatal(err)
			}
			clash := &model.WalletRelyingParty{
				Identifier: "FR-SIREN-" + fmt.Sprintf("%09d", (n+1)%1_000_000_000), Country: "FR", LegalName: "Clash",
				Identifiers: []model.Identifier{{Type: "SIREN", Value: fmt.Sprintf("%09d", (n+1)%1_000_000_000)}},
			}
			if err := repo.SaveWRP(clash); !errors.Is(err, repository.ErrDuplicateOrganisation) {
				t.Fatalf("an organisation identifier equal to another's identifier: err = %v, want ErrDuplicateOrganisation", err)
			}

			// A record already stored is saved again without trouble.
			victim.LegalName = "Victim renamed"
			if err := repo.SaveWRP(victim); err != nil {
				t.Fatalf("saving the victim again: %v", err)
			}
		})
	}
}
