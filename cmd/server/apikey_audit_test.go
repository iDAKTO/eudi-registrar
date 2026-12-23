// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestCLIActor_IsMarkedAsAClaim(t *testing.T) {
	if got := cliActor(""); got != "cli" {
		t.Errorf("no --by: %q", got)
	}
	if got := cliActor(" alice "); got != "cli-claim:alice" {
		t.Errorf("--by alice: %q", got)
	}
	if got := cliActor("admin"); got == "admin" {
		t.Error("a claimed name must not look like an account")
	}
}

// failingAudit is a repository whose audit log cannot be written.
type failingAudit struct{ repository.Repository }

func (failingAudit) LogAudit(*model.AuditEntry) error { return errors.New("audit store down") }

func TestRevokeAPIKeyAudited(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveUser(&model.User{ID: "usr-1", Username: "op", Email: "op@example.org", Role: model.RoleOperator, Status: model.UserStatusActive}); err != nil {
		t.Fatal(err)
	}
	_, key, err := auth.CreateAPIKey(repo, "op", "k", "cli", 30)
	if err != nil {
		t.Fatal(err)
	}
	if err := revokeAPIKeyAudited(repo, key.ID, cliActor("alice"), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	entries, _ := repo.ListAudit(repository.AuditFilter{})
	found := false
	for _, e := range entries {
		if e.Action == "API_KEY_REVOKED" && e.TargetID == key.ID && e.Actor == "cli-claim:alice" {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit row of the revocation with the claimed actor")
	}

	_, key2, err := auth.CreateAPIKey(repo, "op", "k2", "cli", 30)
	if err != nil {
		t.Fatal(err)
	}
	err = revokeAPIKeyAudited(failingAudit{repo}, key2.ID, "cli", time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), "audit row") {
		t.Fatalf("a revocation whose audit row fails must report it, got %v", err)
	}
}
