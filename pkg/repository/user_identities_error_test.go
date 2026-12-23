// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// A failed read of the identities linked to an account is an error. An account returned with no
// identity and no error would be taken for one that never signed in through a provider (the rule
// of the accounts that were never activated) and would let a second account link the same
// identity.
func TestPostgresRepository_FailedReadOfLinkedIdentitiesIsAnError(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	email := "identities-failure@registry.example"
	now := time.Now().UTC().Truncate(time.Second)
	user := &model.User{ID: "usr-identities-failure", Username: email, Email: email, Role: model.RoleDeclarant, Status: model.UserStatusActive, CreatedAt: now, UpdatedAt: now}
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("saving the account: %v", err)
	}
	ident := &model.UserIdentity{ID: "idn-identities-failure", UserID: user.ID, Provider: "test-provider", Iss: "https://idp.example", Sub: "subject-failure", EmailAtLink: email, LinkedAt: now, LastAuthenticatedAt: now}
	if err := repo.LinkIdentity(ident); err != nil {
		t.Fatalf("linking the identity: %v", err)
	}
	t.Cleanup(func() {
		_ = repo.UnlinkIdentity(user.ID, ident.Provider)
		_, _ = repo.Pool().Exec(context.Background(), "DELETE FROM users WHERE id = $1", user.ID)
	})

	// Inside a transaction that is rolled back, the table of the identities loses a column: the
	// query that reads them fails, the query that reads the account does not.
	sentinel := context.Canceled
	err := repo.WithTx(context.Background(), func(tx Repository) error {
		pg := tx.(*PostgresRepository)
		if _, err := pg.qe().Exec(context.Background(), "ALTER TABLE user_identities RENAME COLUMN claims_snapshot TO claims_snapshot_gone"); err != nil {
			t.Fatalf("breaking the identities table: %v", err)
		}
		got, err := tx.GetUser(user.ID)
		if err == nil {
			t.Errorf("GetUser returned %d identities and no error although the identities could not be read", len(got.Identities))
		}
		return sentinel
	})
	if err != sentinel {
		t.Fatalf("transaction: %v", err)
	}
	// Rolled back: the account reads normally again, with its identity.
	again, err := repo.GetUser(user.ID)
	if err != nil || len(again.Identities) != 1 {
		t.Fatalf("after the rollback: %v, %v", again, err)
	}
}

// breakInRolledBackTx runs the statements in a transaction that is rolled back, and calls check
// inside it. The statements make a read fail in the way the test needs; nothing stays.
func breakInRolledBackTx(t *testing.T, repo *PostgresRepository, statements []string, check func(tx Repository)) {
	t.Helper()
	sentinel := context.Canceled
	err := repo.WithTx(context.Background(), func(tx Repository) error {
		pg := tx.(*PostgresRepository)
		for _, s := range statements {
			if _, err := pg.qe().Exec(context.Background(), s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
		check(tx)
		return sentinel
	})
	if err != sentinel {
		t.Fatalf("transaction: %v", err)
	}
}

// Every way the read of the identities of an account can fail is an error: the row that cannot be
// scanned, the failure that comes while the rows are read (after the query was accepted), and the
// scan of the account list. An account returned without an identity would be taken for one that
// never signed in through a provider.
func TestPostgresRepository_EveryFailedReadOfIdentitiesAndAccountsIsAnError(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	email := "identities-scan@registry.example"
	now := time.Now().UTC().Truncate(time.Second)
	user := &model.User{ID: "usr-identities-scan", Username: email, Email: email, Role: model.RoleDeclarant, Status: model.UserStatusActive, CreatedAt: now, UpdatedAt: now}
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("saving the account: %v", err)
	}
	ident := &model.UserIdentity{ID: "idn-identities-scan", UserID: user.ID, Provider: "test-provider", Iss: "https://idp.example", Sub: "subject-scan", EmailAtLink: email, LinkedAt: now, LastAuthenticatedAt: now}
	if err := repo.LinkIdentity(ident); err != nil {
		t.Fatalf("linking the identity: %v", err)
	}
	t.Cleanup(func() {
		_ = repo.UnlinkIdentity(user.ID, ident.Provider)
		_, _ = repo.Pool().Exec(context.Background(), "DELETE FROM users WHERE id = $1", user.ID)
	})

	t.Run("a row of identities that cannot be scanned", func(t *testing.T) {
		breakInRolledBackTx(t, repo, []string{
			"ALTER TABLE user_identities ALTER COLUMN email_at_link DROP NOT NULL",
			"UPDATE user_identities SET email_at_link = NULL WHERE id = 'idn-identities-scan'",
		}, func(tx Repository) {
			if got, err := tx.GetUser(user.ID); err == nil {
				t.Errorf("GetUser returned %d identities and no error although a row could not be scanned", len(got.Identities))
			}
		})
	})

	t.Run("a failure while the identities are read", func(t *testing.T) {
		// The query is accepted; the second column of the first row cannot be computed.
		breakInRolledBackTx(t, repo, []string{
			"ALTER TABLE user_identities RENAME TO user_identities_real",
			`CREATE VIEW user_identities AS SELECT id, user_id, provider, iss, sub, email_at_link, linked_at, last_authenticated_at,
				(100 / (length(id) - length(id)))::text::jsonb AS claims_snapshot, format_version FROM user_identities_real`,
		}, func(tx Repository) {
			if got, err := tx.GetUser(user.ID); err == nil {
				t.Errorf("GetUser returned %d identities and no error although the read failed after the query was accepted", len(got.Identities))
			}
		})
	})

	t.Run("a row of the account list that cannot be scanned", func(t *testing.T) {
		breakInRolledBackTx(t, repo, []string{
			"ALTER TABLE users ALTER COLUMN name DROP NOT NULL",
			"UPDATE users SET name = NULL WHERE id = 'usr-identities-scan'",
		}, func(tx Repository) {
			if got, _, err := tx.ListUsersFiltered(UserFilter{}); err == nil {
				t.Errorf("ListUsersFiltered returned %d accounts and no error although a row could not be scanned", len(got))
			}
		})
	})

	// Rolled back: everything reads normally again.
	again, err := repo.GetUser(user.ID)
	if err != nil || len(again.Identities) != 1 {
		t.Fatalf("after the rollbacks: %v, %v", again, err)
	}
}
