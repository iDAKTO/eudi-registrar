// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// failingListRepo answers the listings that do not ask to skip unreadable rows with the error of
// a storage that holds one, and the others with the organisations it can read.
type failingListRepo struct {
	repository.Repository
	strictCalls int
}

func (r *failingListRepo) ListWRPs(f repository.WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	if !f.SkipUnreadable {
		r.strictCalls++
		return nil, "", errors.New("the register holds an organisation row that cannot be read")
	}
	return r.Repository.ListWRPs(f)
}

// One organisation row that cannot be read does not stop the start-up: the service starts without
// it, and the status registry of the other organisations is rebuilt. The certificates of an
// organisation that is read later keep their place: its entries are restored when it is next
// touched, so a replaced WRPRC is still revoked.
func TestNewService_StartsWithAnUnreadableOrganisationRow(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	wrp := regressionWRP("000000109", "First Organisation", false, "auth.first.example")
	create := regressionRequest(t, repo, "req-create", wrp)
	validateAllDomains(create)
	saveValidated(t, repo, create)
	if err := svc.ApplyAcceptedRequest(create, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest: %v", err)
	}
	_, firstIdx := wrprcOf(t, repo, tempDir, wrp.Identifier)
	if err := os.Remove(filepath.Join(tempDir, "status", "status_list_registry.json")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}

	fresh, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatal(err)
	}
	damaged := &failingListRepo{Repository: fresh}
	restarted, err := issuance.NewService(damaged, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("the start-up must go on without the unreadable row: %v", err)
	}
	if damaged.strictCalls != 0 {
		t.Errorf("the start-up listed the register strictly %d times", damaged.strictCalls)
	}
	if revokedIndices(t, restarted)[firstIdx] {
		t.Fatalf("the WRPRC is revoked right after the restart")
	}

	// A change of the intended use replaces the WRPRC: it must still be revoked.
	updated := wrp
	srv := wrp.Services[0]
	use := srv.IntendedUses[0]
	use.Credentials = []model.Credential{{
		Format: "dc+sd-jwt", Type: "urn:eudi:pid:1",
		Claims: []model.Claim{{Path: []any{"family_name"}}, {Path: []any{"birth_date"}}},
	}}
	srv.IntendedUses = []model.IntendedUse{use}
	updated.Services = []model.WalletRelyingPartyService{srv}
	update := regressionRequest(t, fresh, "req-update", updated)
	update.Type = model.ReqTypeUpdateTransparency
	validateAllDomains(update)
	saveValidated(t, repo, update)
	if err := restarted.ApplyAcceptedRequest(update, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest (update): %v", err)
	}
	if !revokedIndices(t, restarted)[firstIdx] {
		t.Errorf("the replaced WRPRC (index %d) is still valid in the status list", firstIdx)
	}
}
