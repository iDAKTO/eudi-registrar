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

// A write of something the registrar records (a key delivery, a notice date) is made on
// the newest record: a concurrent change makes UpdateWRP read again instead of failing or erasing it.
func TestUpdateWRP_RereadsAfterAConflict(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			id := "FR-SIREN-000000018"
			if err := repo.SaveWRP(&model.WalletRelyingParty{Identifier: id, LegalName: "Acme"}); err != nil {
				t.Fatal(err)
			}
			calls := 0
			err := repository.UpdateWRP(repo, id, func(w *model.WalletRelyingParty) bool {
				calls++
				if calls == 1 {
					// Someone else saves between our read and our write.
					other, _ := repo.GetWRP(id)
					other.TradeName = "Concurrent"
					if err := repo.SaveWRP(other); err != nil {
						t.Fatal(err)
					}
				}
				w.URL = "https://example.test"
				return true
			})
			if err != nil {
				t.Fatalf("UpdateWRP: %v", err)
			}
			got, _ := repo.GetWRP(id)
			if got.URL != "https://example.test" || got.TradeName != "Concurrent" {
				t.Errorf("a change was lost: url %q, trade name %q", got.URL, got.TradeName)
			}
			if calls != 2 {
				t.Errorf("mutate called %d time(s), want 2", calls)
			}
		})
	}
}

// Two records of the register never share an organisation identifier; the refusal is the
// same error on both stores, not a server error.
func TestSaveWRP_RefusesASecondRecordWithTheSameOrganisationIdentifier(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			suffix := fmt.Sprintf("%d", time.Now().UnixNano()%1_000_000_000)
			ids := []model.Identifier{{Type: "SIREN", Value: suffix}}
			first := &model.WalletRelyingParty{Identifier: "FR-SIREN-" + suffix, Country: "FR", LegalName: "First", Identifiers: ids}
			if err := repo.SaveWRP(first); err != nil {
				t.Fatal(err)
			}
			second := &model.WalletRelyingParty{Identifier: "FR-LEI-" + suffix, Country: "FR", LegalName: "Second", Identifiers: ids}
			if err := repo.SaveWRP(second); !errors.Is(err, repository.ErrDuplicateOrganisation) {
				t.Fatalf("want ErrDuplicateOrganisation, got %v", err)
			}
			// The record itself can still be saved again.
			if err := repo.SaveWRP(first); err != nil {
				t.Fatalf("saving the same record again: %v", err)
			}
		})
	}
}
