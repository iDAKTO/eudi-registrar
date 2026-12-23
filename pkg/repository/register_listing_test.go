// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"errors"
	"fmt"
	"sort"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func testOrganisation(id string, identifiers ...model.Identifier) *model.WalletRelyingParty {
	return &model.WalletRelyingParty{
		Identifier:  id,
		LegalName:   "Organisation " + id,
		Country:     "FR",
		Status:      model.WRPStatusRegistered,
		Identifiers: identifiers,
	}
}

// Reading with no limit returns every organisation, not a first page of 20.
func TestListWRPs_NoLimitReturnsEveryOrganisation(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			const n = 45
			for i := 0; i < n; i++ {
				if err := repo.SaveWRP(testOrganisation(fmt.Sprintf("FR-SIREN-%09d", i))); err != nil {
					t.Fatal(err)
				}
			}
			all, next, err := repo.ListWRPs(repository.WRPFilter{})
			if err != nil {
				t.Fatal(err)
			}
			if len(all) != n || next != "" {
				t.Fatalf("no limit: got %d organisations and cursor %q, want %d and none", len(all), next, n)
			}
			// The same holds with a criterion evaluated on the decoded record.
			filtered, _, err := repo.ListWRPs(repository.WRPFilter{LegalName: "organisation"})
			if err != nil || len(filtered) != n {
				t.Fatalf("filtered, no limit: got %d (err %v), want %d", len(filtered), err, n)
			}
		})
	}
}

// Following the cursors returns each organisation exactly once, in byte order, whatever the
// case of the identifiers and the collation of the database.
func TestListWRPs_PagesInByteOrder(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			var want []string
			for i := 0; i < 23; i++ {
				for _, id := range []string{
					fmt.Sprintf("FR-SIREN-A%02d", i), fmt.Sprintf("fr-siren-b%02d", i), fmt.Sprintf("Fr-Siren-%02d_c", i),
				} {
					if err := repo.SaveWRP(testOrganisation(id)); err != nil {
						t.Fatal(err)
					}
					want = append(want, id)
				}
			}
			sort.Strings(want)

			for _, limit := range []int{1, 2, 7, 20, 200} {
				var got []string
				cursor := ""
				for pages := 0; ; pages++ {
					if pages > len(want)+1 {
						t.Fatalf("limit %d: the cursors do not end", limit)
					}
					page, next, err := repo.ListWRPs(repository.WRPFilter{Limit: limit, Cursor: cursor})
					if err != nil {
						t.Fatal(err)
					}
					for _, w := range page {
						got = append(got, w.Identifier)
					}
					if next == "" {
						break
					}
					if len(page) != limit {
						t.Fatalf("limit %d: a page of %d comes with a cursor", limit, len(page))
					}
					cursor = next
				}
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Fatalf("limit %d: pages returned\n%v\nwant\n%v", limit, got, want)
				}
			}
		})
	}
}

func TestListWRPs_RefusesAnInvalidCursor(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			if _, _, err := repo.ListWRPs(repository.WRPFilter{Limit: 5, Cursor: "!!not base64!!"}); err == nil {
				t.Fatal("an unreadable cursor must be refused, not restart the listing")
			}
		})
	}
}

// With more organisations than one page, the check that an identifier is free finds the holder
// wherever it is, with the case and spacing differences the comparison ignores, and finds
// nothing when no organisation has it.
func TestFindOtherWRPsSharingIdentifier_LargeRegister(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			for i := 0; i < 260; i++ {
				w := testOrganisation(fmt.Sprintf("FR-SIREN-%09d", i), model.Identifier{Type: "LEI", Value: fmt.Sprintf("lei%04d x", i)})
				if err := repo.SaveWRP(w); err != nil {
					t.Fatal(err)
				}
			}

			probe := testOrganisation("FR-SIREN-NEW", model.Identifier{Type: "lei", Value: "LEI0231X"})
			found, shared, err := repository.FindOtherWRPsSharingIdentifier(repo, probe)
			if err != nil {
				t.Fatal(err)
			}
			if len(found) != 1 || found[0].Identifier != "FR-SIREN-000000231" || len(shared) != 1 {
				t.Fatalf("holder not found: %v %v", found, shared)
			}

			// The record itself is never its own duplicate.
			self := testOrganisation("FR-SIREN-000000231", model.Identifier{Type: "LEI", Value: "LEI0231X"})
			if found, _, _ := repository.FindOtherWRPsSharingIdentifier(repo, self); len(found) != 0 {
				t.Fatalf("a record must not match itself: %v", found)
			}

			free := testOrganisation("FR-SIREN-NEW2", model.Identifier{Type: "LEI", Value: "LEI9999X"})
			if found, _, err := repository.FindOtherWRPsSharingIdentifier(repo, free); err != nil || len(found) != 0 {
				t.Fatalf("free identifier: found %v, err %v", found, err)
			}
		})
	}
}

// The organisation identifier computed from a SIREN is a shared identifier too.
func TestFindOtherWRPsSharingIdentifier_OrganisationIdentifier(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			holder := testOrganisation("FR-SIREN-000000018", model.Identifier{Type: "SIREN", Value: "000000018"})
			if err := repo.SaveWRP(holder); err != nil {
				t.Fatal(err)
			}
			probe := testOrganisation("FR-SIREN-OTHER")
			probe.OrganizationIdentifier = "ntrfr-000000018"
			found, _, err := repository.FindOtherWRPsSharingIdentifier(repo, probe)
			if err != nil || len(found) != 1 {
				t.Fatalf("found %v, err %v", found, err)
			}
		})
	}
}

// The comparison keeps letters and digits only, in upper case, in every storage: "000.000.018"
// and "000000018" are the same identifier, and so are the same organisation identifiers written
// with other punctuation. With PostgreSQL the database refuses a second organisation that
// holds the identifier, so that two declarations saved at the same instant cannot both pass.
func TestFindOtherWRPsSharingIdentifier_IgnoresPunctuation(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			holder := testOrganisation("FR-SIREN-000000018", model.Identifier{Type: "SIREN", Value: "000.000.018"})
			if err := repo.SaveWRP(holder); err != nil {
				t.Fatal(err)
			}
			for _, value := range []string{"000000018", "000 000 018", "000-000-018", "0000/00018"} {
				probe := testOrganisation("FR-SIREN-OTHER", model.Identifier{Type: "siren", Value: value})
				found, _, err := repository.FindOtherWRPsSharingIdentifier(repo, probe)
				if err != nil || len(found) != 1 {
					t.Errorf("%q: found %v, err %v", value, found, err)
				}
			}
			probe := testOrganisation("FR-SIREN-OTHER")
			probe.OrganizationIdentifier = "NTRFR-000.000.018"
			holderOrg := testOrganisation("FR-SIREN-HOLDER")
			holderOrg.OrganizationIdentifier = "ntrfr-000000018"
			if err := repo.SaveWRP(holderOrg); err != nil {
				t.Fatal(err)
			}
			if found, _, err := repository.FindOtherWRPsSharingIdentifier(repo, probe); err != nil || len(found) == 0 {
				t.Errorf("organisation identifier with other punctuation: found %v, err %v", found, err)
			}

			if fix.Name == "PostgresRepository" {
				dup := testOrganisation("FR-SIREN-DUP", model.Identifier{Type: "SIREN", Value: "000 000 018"})
				if err := repo.SaveWRP(dup); !errors.Is(err, repository.ErrDuplicateOrganisation) {
					t.Fatalf("a second holder of the identifier must be refused by the database, got %v", err)
				}
			}
		})
	}
}

// The letter "v" at the ends of a value or of a type is part of the identifier: "vx12v" is not
// "x12", and the type "vat" is not "at". Both storages answer alike.
func TestFindOtherWRPsSharingIdentifier_TheLetterVIsNotTrimmed(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			held := testOrganisation("FR-SIREN-000000901", model.Identifier{Type: "vat", Value: "vx12v"})
			if err := repo.SaveWRP(held); err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name string
				id   model.Identifier
				want bool
			}{
				{"same identifier, other case", model.Identifier{Type: "VAT", Value: "VX12V"}, true},
				{"without the ends", model.Identifier{Type: "VAT", Value: "x12"}, false},
				{"type without its first letter", model.Identifier{Type: "at", Value: "vx12v"}, false},
				{"only the value ends differ", model.Identifier{Type: "vat", Value: "x12v"}, false},
			} {
				probe := testOrganisation("FR-SIREN-000000902", tc.id)
				found, _, err := repository.FindOtherWRPsSharingIdentifier(repo, probe)
				if err != nil {
					t.Fatal(err)
				}
				if got := len(found) == 1; got != tc.want {
					t.Errorf("%s: found %d organisation(s), want a match = %t", tc.name, len(found), tc.want)
				}
			}
		})
	}
}
