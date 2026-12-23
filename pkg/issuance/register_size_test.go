// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// registerMany registers n organisations (more than the 20 of a default page) and returns their
// identifiers in order.
func registerMany(t *testing.T, svc *issuance.Service, repo repository.Repository, n int) []string {
	t.Helper()
	var ids []string
	for i := 0; i < n; i++ {
		siren := fmt.Sprintf("%09d", 100+i)
		wrp := regressionWRP(siren, "Organisation "+siren, false, "auth-"+siren+".example")
		req := regressionRequest(t, repo, "req-many-"+siren, wrp)
		validateAllDomains(req)
		if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
			t.Fatalf("ApplyAcceptedRequest %s: %v", siren, err)
		}
		ids = append(ids, wrp.Identifier)
	}
	return ids
}

// The purge of stored private keys covers every organisation of the register, not the first page.
func TestPurgeStoredKeys_CoversMoreThanOnePageOfOrganisations(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.Security.KeyRetentionDays = 7
	const n = 24
	ids := registerMany(t, svc, repo, n)

	purged, err := svc.PurgeStoredKeys(time.Now().Add(8 * 24 * time.Hour))
	if err != nil || purged != n {
		t.Fatalf("purged %d keys (err %v), want %d", purged, err, n)
	}
	for _, id := range ids {
		wrp, err := repo.GetWRP(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range wrp.Certificates {
			if c.Type == "WRPAC" && keyStored(repo, id, c.SerialHex) {
				t.Errorf("the key of %s is still stored after the retention period", id)
			}
		}
	}
}

// After a restart, the status registry is rebuilt from every organisation: a change of the
// last organisation of the register (beyond the first page) still revokes the WRPRC it replaces.
func TestStatusRegistry_RebuiltFromMoreThanOnePageOfOrganisations(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	const n = 24
	ids := registerMany(t, svc, repo, n)
	last := ids[n-1]
	first, firstIdx := wrprcOf(t, repo, tempDir, last)

	if err := os.Remove(filepath.Join(tempDir, "status", "status_list_registry.json")); err != nil && !os.IsNotExist(err) {
		t.Fatalf("removing the registry file: %v", err)
	}
	freshRepo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := issuance.NewService(freshRepo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("NewService after restart: %v", err)
	}

	wrp, err := freshRepo.GetWRP(last)
	if err != nil {
		t.Fatal(err)
	}
	updated := *wrp
	srv := updated.Services[0]
	use := srv.IntendedUses[0]
	use.Credentials = []model.Credential{{
		Format: "dc+sd-jwt",
		Type:   "urn:eudi:pid:1",
		Claims: []model.Claim{{Path: []any{"family_name"}}, {Path: []any{"birth_date"}}},
	}}
	srv.IntendedUses = []model.IntendedUse{use}
	updated.Services = []model.WalletRelyingPartyService{srv}
	update := regressionRequest(t, freshRepo, "req-update-last", updated)
	update.Type = model.ReqTypeUpdateTransparency
	validateAllDomains(update)
	if err := restarted.ApplyAcceptedRequest(update, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest (update): %v", err)
	}
	if !revokedIndices(t, restarted)[firstIdx] {
		t.Errorf("the replaced WRPRC %s (index %d) of the last organisation is still valid", first.ID, firstIdx)
	}
}
