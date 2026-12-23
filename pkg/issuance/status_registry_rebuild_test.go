// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"os"
	"path/filepath"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// After a restart without the registry file (the normal case with PostgreSQL, where the
// file is never written), a change of an intended use must still revoke the WRPRC it
// replaces, and removing an intended use must still revoke its WRPRC.
func TestStatusRegistry_RebuiltAfterRestart(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	wrp := regressionWRP("000000109", "First Organisation", false, "auth.first.example")
	create := regressionRequest(t, repo, "req-create", wrp)
	validateAllDomains(create)
	saveValidated(t, repo, create)
	if err := svc.ApplyAcceptedRequest(create, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest: %v", err)
	}
	first, firstIdx := wrprcOf(t, repo, tempDir, wrp.Identifier)

	// Restart: a new service on the same storage, without the registry file.
	if err := os.Remove(filepath.Join(tempDir, "status", "status_list_registry.json")); err != nil && !os.IsNotExist(err) {
		t.Fatalf("removing the registry file: %v", err)
	}
	// The repository is a new instance too: nothing may survive in memory.
	freshRepo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository after restart: %v", err)
	}
	restarted, err := issuance.NewService(freshRepo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("NewService after restart: %v", err)
	}
	if revokedIndices(t, restarted)[firstIdx] {
		t.Fatalf("the WRPRC is revoked right after the restart")
	}

	// The intended use now asks for one more claim: its WRPRC is replaced.
	updated := wrp
	srv := wrp.Services[0]
	use := srv.IntendedUses[0]
	use.Credentials = []model.Credential{{
		Format: "dc+sd-jwt",
		Type:   "urn:eudi:pid:1",
		Claims: []model.Claim{{Path: []any{"family_name"}}, {Path: []any{"birth_date"}}},
	}}
	srv.IntendedUses = []model.IntendedUse{use}
	updated.Services = []model.WalletRelyingPartyService{srv}
	update := regressionRequest(t, freshRepo, "req-update", updated)
	update.Type = model.ReqTypeUpdateTransparency
	validateAllDomains(update)
	saveValidated(t, repo, update)
	if err := restarted.ApplyAcceptedRequest(update, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest (update): %v", err)
	}

	if !revokedIndices(t, restarted)[firstIdx] {
		t.Errorf("the replaced WRPRC (index %d) is still valid in the status list", firstIdx)
	}
	got, err := freshRepo.GetWRP(wrp.Identifier)
	if err != nil || got == nil {
		t.Fatalf("GetWRP: %v", err)
	}
	valid, replacedRevoked := 0, false
	for _, c := range got.Certificates {
		if c.Type != "WRPRC" {
			continue
		}
		if c.Status == "VALID" {
			valid++
		}
		if c.ID == first.ID && c.Status == "REVOKED" {
			replacedRevoked = true
		}
	}
	if valid != 1 || !replacedRevoked {
		t.Errorf("certificate history: %d valid WRPRC(s), replaced one revoked: %v; want 1 and true", valid, replacedRevoked)
	}
}

// Rebuilding twice changes nothing: entries are matched by WRPRC identifier.
func TestStatusRegistry_RebuildIsIdempotent(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	wrp := regressionWRP("000000109", "First Organisation", false, "auth.first.example")
	create := regressionRequest(t, repo, "req-create", wrp)
	validateAllDomains(create)
	saveValidated(t, repo, create)
	if err := svc.ApplyAcceptedRequest(create, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest: %v", err)
	}
	_, idx := wrprcOf(t, repo, tempDir, wrp.Identifier)

	// Restart with the registry file present, then a change that touches nothing certified.
	restarted, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("NewService after restart: %v", err)
	}
	same := regressionRequest(t, repo, "req-same", wrp)
	same.Type = model.ReqTypeUpdateTransparency
	validateAllDomains(same)
	saveValidated(t, repo, same)
	if err := restarted.ApplyAcceptedRequest(same, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest (unchanged): %v", err)
	}
	if revokedIndices(t, restarted)[idx] {
		t.Errorf("an unchanged WRPRC was revoked after the restart")
	}
	if _, again := wrprcOf(t, repo, tempDir, wrp.Identifier); again != idx {
		t.Errorf("an unchanged WRPRC was issued again (index %d, was %d)", again, idx)
	}
}
