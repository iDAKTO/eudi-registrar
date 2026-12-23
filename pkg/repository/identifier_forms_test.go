// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// The look-up of the organisations that share an identifier answers the same on both storages,
// for values that differ by characters the two once compared differently: characters outside ASCII
// that are neither letters nor digits for Go (a Roman numeral, a combining mark), letters that
// change case in a locale, and case itself.
func TestFindOtherWRPsSharingIdentifier_BothStoragesAgree(t *testing.T) {
	extras := map[string]string{
		"Roman numeral":        "\u2167",
		"combining mark":       "\u0345",
		"Hebrew point":         "\u05b4",
		"circled digit":        "\u2460",
		"sharp s":              "\u00df",
		"dotless i":            "\u0131",
		"long s":               "\u017f",
		"Kelvin sign":          "\u212a",
		"full-width digit":     "\uff11",
		"lower case":           "x",
		"upper case ASCII":     "X",
		"dot and space":        " . ",
		"zero width":           "\u200b",
		"unassigned":           "\U000e0fff",
		"private use":          "\ue000",
		"supplementary letter": "\U0001d400",
	}
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			stem := fmt.Sprintf("FR%011d", time.Now().UnixNano()%100_000_000_000)
			holder := &model.WalletRelyingParty{
				Identifier: "FR-SIREN-" + stem, Country: "FR", LegalName: "Holder",
				Identifiers: []model.Identifier{{Type: "VAT", Value: stem}},
			}
			if err := repo.SaveWRP(holder); err != nil {
				t.Fatal(err)
			}
			results := map[string]bool{}
			for name, extra := range extras {
				for _, value := range []string{stem + extra, extra + stem, stem[:4] + extra + stem[4:]} {
					other := &model.WalletRelyingParty{
						Identifier: "FR-SIREN-other", Country: "FR", LegalName: "Other",
						Identifiers: []model.Identifier{{Type: "vat", Value: value}},
					}
					found, shared, err := repository.FindOtherWRPsSharingIdentifier(repo, other)
					if err != nil {
						t.Fatal(err)
					}
					results[fmt.Sprintf("%s %q", name, value)] = len(found) == 1 && len(shared) == 1
				}
			}
			// What either storage says is the same as what the comparison form says: a value is the
			// holder's exactly when it reduces to its letters and digits.
			for name, extra := range extras {
				for _, value := range []string{stem + extra, extra + stem, stem[:4] + extra + stem[4:]} {
					want := model.NormalIdentifierValue(value) == stem
					if got := results[fmt.Sprintf("%s %q", name, value)]; got != want {
						t.Errorf("%s: value %q found=%v, want %v", name, value, got, want)
					}
				}
			}
		})
	}
}

// Two saves at the same moment, each with an identifier equal to the organisation identifier of
// the other, are not both stored.
func TestSaveWRP_ConcurrentCrossIdentifiersAreNotBothStored(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			base := time.Now().UnixNano() % 100_000_000
			both := 0
			for try := 0; try < 25; try++ {
				s1 := fmt.Sprintf("%09d", base*10+int64(try)*2)
				s2 := fmt.Sprintf("%09d", base*10+int64(try)*2+1)
				a := &model.WalletRelyingParty{
					Identifier: "NTRFR-" + s2, Country: "FR", LegalName: "A",
					Identifiers: []model.Identifier{{Type: "SIREN", Value: s1}},
				}
				b := &model.WalletRelyingParty{
					Identifier: "NTRFR-" + s1, Country: "FR", LegalName: "B",
					Identifiers: []model.Identifier{{Type: "SIREN", Value: s2}},
				}
				errs := make([]error, 2)
				start := make(chan struct{})
				var wg sync.WaitGroup
				for i, w := range []*model.WalletRelyingParty{a, b} {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						errs[i] = repo.SaveWRP(w)
					}()
				}
				close(start)
				wg.Wait()
				if errs[0] == nil && errs[1] == nil {
					both++
				}
				for _, err := range errs {
					if err != nil && !errors.Is(err, repository.ErrDuplicateOrganisation) {
						t.Fatalf("a refusal other than ErrDuplicateOrganisation: %v", err)
					}
				}
			}
			if both > 0 {
				t.Fatalf("both organisations were stored in %d of 25 tries: their identifier and organisation identifier cross", both)
			}
		})
	}
}

// The identifier and the organisation identifier of two organisations are compared the same way on
// both storages, case included.
func TestSaveWRP_IdentifierNamespacesIgnoreCaseOnBothStorages(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			siren := fmt.Sprintf("%09d", time.Now().UnixNano()%1_000_000_000)
			holder := &model.WalletRelyingParty{
				Identifier: "FR-SIREN-" + siren, Country: "FR", LegalName: "Holder",
				Identifiers: []model.Identifier{{Type: "SIREN", Value: siren}},
			}
			if err := repo.SaveWRP(holder); err != nil {
				t.Fatal(err)
			}
			sub := holder.ComputeOrganizationIdentifier() // NTRFR-<siren>
			lower := &model.WalletRelyingParty{
				Identifier: "ntrfr-" + siren, Country: "FR", LegalName: "Lower",
				Identifiers: []model.Identifier{{Type: "LEI", Value: fmt.Sprintf("LEI%017d", time.Now().UnixNano()%1_000_000)}},
			}
			if lower.Identifier == sub {
				t.Fatal("the test needs an identifier that differs from the organisation identifier by case")
			}
			if err := repo.SaveWRP(lower); !errors.Is(err, repository.ErrDuplicateOrganisation) {
				t.Fatalf("an identifier that equals another's organisation identifier but for case: err = %v, want ErrDuplicateOrganisation", err)
			}
		})
	}
}

// An organisation stored with an identifier type that the registration rules no longer accept
// (punctuation in the type) stays readable and editable on both storages, and the organisations
// that declare the same number under the plain type are still found as sharing it.
func TestSaveWRP_OddStoredIdentifierTypeStaysReadableAndEditable(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			stem := fmt.Sprintf("%09d", time.Now().UnixNano()%1_000_000_000)
			odd := &model.WalletRelyingParty{
				Identifier: "FR-SIREN-odd-" + stem, Country: "FR", LegalName: "Odd type",
				Identifiers: []model.Identifier{{Type: "SIREN.", Value: stem}},
			}
			if err := repo.SaveWRP(odd); err != nil {
				t.Fatalf("storing the organisation: %v", err)
			}
			got, err := repo.GetWRP(odd.Identifier)
			if err != nil || got.Identifiers[0].Type != "SIREN." {
				t.Fatalf("reading it back: %+v, %v", got, err)
			}
			got.LegalName = "Edited"
			if err := repo.SaveWRP(got); err != nil {
				t.Fatalf("editing it: %v", err)
			}
			other := &model.WalletRelyingParty{
				Identifier: "FR-SIREN-plain-" + stem, Country: "FR", LegalName: "Plain",
				Identifiers: []model.Identifier{{Type: "SIREN", Value: stem}},
			}
			found, _, err := repository.FindOtherWRPsSharingIdentifier(repo, other)
			if err != nil {
				t.Fatal(err)
			}
			if len(found) != 0 {
				t.Errorf("the same number under another type was found as shared: the types are compared as written")
			}
		})
	}
}
