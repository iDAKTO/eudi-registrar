// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// A look-up by an identifier that holds a NUL character finds nothing, in both stores: the
// database cannot compare with it and answers with an error, which a caller would take for a
// failure of the register.
func TestRepositoryLookupsWithANULCharacterFindNothing(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()
			ctx := context.Background()
			bad := "a\x00b"
			for name, call := range map[string]func() error{
				"GetWRP":                   func() error { _, err := repo.GetWRP(bad); return err },
				"GetWRPVersion":            func() error { _, err := repo.GetWRPVersion(bad, 1); return err },
				"GetRequest":               func() error { _, err := repo.GetRequest(bad); return err },
				"LockRequestForReview":     func() error { _, err := repo.LockRequestForReview(ctx, bad); return err },
				"GetUser":                  func() error { _, err := repo.GetUser(bad); return err },
				"GetUserByEmail":           func() error { _, err := repo.GetUserByEmail(bad + "@example.org"); return err },
				"GetUserByIdentity issuer": func() error { _, err := repo.GetUserByIdentity("p", bad, "s"); return err },
				"GetUserByIdentity subject": func() error {
					_, err := repo.GetUserByIdentity("p", "https://idp.example", bad)
					return err
				},
			} {
				if err := call(); !errors.Is(err, repository.ErrNotFound) {
					t.Errorf("%s with a NUL character: err = %v, want ErrNotFound", name, err)
				}
			}
			// The look-ups of the same values without the character still behave as before.
			if _, err := repo.GetWRP("a-b"); !errors.Is(err, repository.ErrNotFound) {
				t.Errorf("GetWRP of an unknown identifier: %v", err)
			}
		})
	}
}

// A write whose record holds a NUL character answers a typed error (a handler turns it into a
// refusal of the input) and stores nothing, in both stores. A text that merely contains the
// characters "\u0000" is not a NUL character and is stored.
func TestRepositoryWritesWithANULCharacterAreRefused(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()

			wrp := func(name string) *model.WalletRelyingParty {
				return &model.WalletRelyingParty{Identifier: "FR-SIREN-NUL0001", LegalName: name, Country: "FR", Status: model.WRPStatusRegistered, Version: 1}
			}
			if err := repo.SaveWRP(wrp("Acme\x00Bank")); !errors.Is(err, repository.ErrNULCharacter) {
				t.Errorf("SaveWRP with a NUL character in the name: err = %v, want ErrNULCharacter", err)
			}
			if _, err := repo.GetWRP("FR-SIREN-NUL0001"); !errors.Is(err, repository.ErrNotFound) {
				t.Errorf("the refused organisation was stored: %v", err)
			}
			// A backslash followed by the text u0000 is ordinary text.
			if err := repo.SaveWRP(wrp(`Acme \u0000 Bank`)); err != nil {
				t.Errorf("SaveWRP with the text \\u0000: %v", err)
			}

			req := openIdentityRequest("req-nul", "FR-SIREN-NUL0002", "filer@example.org", "")
			req.Proposed.LegalName = "Acme\x00Bank"
			if err := repo.SaveRequest(req); !errors.Is(err, repository.ErrNULCharacter) {
				t.Errorf("SaveRequest with a NUL character in the proposal: err = %v, want ErrNULCharacter", err)
			}
			if _, err := repo.GetRequest("req-nul"); !errors.Is(err, repository.ErrNotFound) {
				t.Errorf("the refused request was stored: %v", err)
			}
			// The filing of a request goes through the same check.
			req2 := openIdentityRequest("req-nul-2", "FR-SIREN-NUL0003", "filer@example.org", "")
			req2.Proposed.Contact = &model.ElectronicAddress{Email: "a\x00b@example.org"}
			if err := repository.SaveRequestWithinLimits(context.Background(), repo, req2, nil); !errors.Is(err, repository.ErrNULCharacter) {
				t.Errorf("SaveRequestWithinLimits with a NUL character: err = %v, want ErrNULCharacter", err)
			}

			user := &model.User{ID: "usr-nul", Username: "nul@example.org", Email: "nul@example.org", DisplayName: "A\x00B", Role: model.RoleDeclarant, Status: model.UserStatusActive, CreatedAt: now, UpdatedAt: now}
			if err := repo.SaveUser(user); !errors.Is(err, repository.ErrNULCharacter) {
				t.Errorf("SaveUser with a NUL character in the name: err = %v, want ErrNULCharacter", err)
			}
			if _, err := repo.GetUser("usr-nul"); !errors.Is(err, repository.ErrNotFound) {
				t.Errorf("the refused account was stored: %v", err)
			}
		})
	}
}
