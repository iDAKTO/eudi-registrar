// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// The identities linked to an account are read from their own table. The copy of the account kept
// with its row may carry the identities it had when it was last saved: they must be neither added
// to the ones of the table (an identity twice) nor kept once the identity is unlinked.
func TestPostgresRepository_LinkedIdentitiesComeFromTheirTableOnly(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}

	email := "identities-source@registry.example"
	now := time.Now().UTC().Truncate(time.Second)
	user := &model.User{ID: "usr-identities-source", Username: email, Email: email, Role: model.RoleDeclarant, Status: model.UserStatusActive, CreatedAt: now, UpdatedAt: now}
	if err := repo.SaveUser(user); err != nil {
		t.Fatalf("saving the account: %v", err)
	}
	ident := &model.UserIdentity{ID: "idn-identities-source", UserID: user.ID, Provider: "test-provider", Iss: "https://idp.example", Sub: "subject-1", EmailAtLink: email, LinkedAt: now, LastAuthenticatedAt: now}
	if err := repo.LinkIdentity(ident); err != nil {
		t.Fatalf("linking the identity: %v", err)
	}

	loaded, err := repo.GetUser(user.ID)
	if err != nil {
		t.Fatalf("reading the account: %v", err)
	}
	if len(loaded.Identities) != 1 {
		t.Fatalf("%d identities after the link, want 1", len(loaded.Identities))
	}
	// Saving the account as it was read stores a copy that carries the identity.
	if err := repo.SaveUser(loaded); err != nil {
		t.Fatalf("saving the account again: %v", err)
	}
	again, err := repo.GetUser(user.ID)
	if err != nil {
		t.Fatalf("reading the account again: %v", err)
	}
	if len(again.Identities) != 1 {
		t.Errorf("%d identities after the account was saved as read, want 1: the stored copy was added to the table", len(again.Identities))
	}

	if err := repo.UnlinkIdentity(user.ID, ident.Provider); err != nil {
		t.Fatalf("unlinking the identity: %v", err)
	}
	after, err := repo.GetUser(user.ID)
	if err != nil {
		t.Fatalf("reading the account after the unlink: %v", err)
	}
	if len(after.Identities) != 0 {
		t.Errorf("%d identities after the unlink, want 0: the stored copy of the account still carries one", len(after.Identities))
	}
}
