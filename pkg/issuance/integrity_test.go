// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// failingTokenRepo fails reading stored registration certificates.
type failingTokenRepo struct {
	repository.Repository
	err error
}

func (f *failingTokenRepo) GetWRPRCJWS(wrpID, wrprcID string) ([]byte, error) {
	return nil, f.err
}

// When the status registry has to be rebuilt, a storage error that is not "not found" stops the
// start-up: a registry rebuilt from partial data would let certificates escape revocation.
func TestStatusRegistry_RebuildStopsOnAReadError(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	register(t, svc, repo, "req-create", regressionWRP("000000109", "Org", false, "auth.org.example"))
	if err := os.Remove(filepath.Join(tempDir, "status", "status_list_registry.json")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}

	if _, err := issuance.NewService(&failingTokenRepo{Repository: repo, err: errors.New("simulated storage outage")}, loader, cfg, tempDir); err == nil {
		t.Fatal("the service started although a stored registration certificate could not be read")
	}
	if _, err := issuance.NewService(&failingTokenRepo{Repository: repo, err: repository.ErrNotFound}, loader, cfg, tempDir); err != nil {
		t.Fatalf("a registration certificate that is simply missing must not stop the start-up: %v", err)
	}
}

// bumpOnRead saves the record once more, as a concurrent writer would, right after the
// issuance service has read it.
type bumpOnRead struct {
	repository.Repository
	target string
	armed  bool
}

func (b *bumpOnRead) GetWRP(id string) (*model.WalletRelyingParty, error) {
	w, err := b.Repository.GetWRP(id)
	if err == nil && b.armed && id == b.target {
		b.armed = false
		cp := *w
		cp.TradeName = "Changed by someone else"
		if serr := b.Repository.SaveWRP(&cp); serr != nil {
			return nil, serr
		}
	}
	return w, err
}

// A concurrent change between the read and the write is detected, even when it is a single version ahead.
func TestApply_DetectsAConcurrentChange(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)

	wrapped := &bumpOnRead{Repository: repo, target: wrp.Identifier}
	racing, err := issuance.NewService(wrapped, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrapped.armed = true
	err = update(t, racing, repo, "req-race", wrp.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.LegalName = "Racing Name"
	})
	if !errors.Is(err, repository.ErrConflict) {
		t.Fatalf("expected ErrConflict, got %v", err)
	}
	got, _ := repo.GetWRP(wrp.Identifier)
	if got.LegalName == "Racing Name" {
		t.Errorf("the racing change overwrote the concurrent one")
	}
}

// A request that was prepared on a version other than the registered one is refused.
func TestApply_RefusesAStaleBaseVersion(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	reg, _ := repo.GetWRP(wrp.Identifier)

	prop := *reg
	prop.LegalName = "Other Name"
	req := regressionRequest(t, repo, "req-stale", prop)
	req.Type = model.ReqTypeUpdateIdentity
	req.BaseVersion = reg.Version + 1
	if err := svc.ApplyAcceptedRequest(req, "operator1"); !errors.Is(err, repository.ErrConflict) {
		t.Fatalf("expected ErrConflict for a stale base version, got %v", err)
	}

	req.BaseVersion = reg.Version
	if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
		t.Fatalf("a request on the registered version must be applied: %v", err)
	}
}

// failingTxRepo cannot write the revocation.
type failingTxRepo struct {
	repository.Repository
}

func (f *failingTxRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	return errors.New("simulated database outage")
}

// A revocation that cannot be stored is reported, never answered with success, and the key of the
// certificate is not deleted for a revocation that did not happen.
func TestRevocation_ReportsWriteErrors(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrpID, serial := registerForPurge(t, svc, repo, "000000109")

	broken, err := issuance.NewService(&failingTxRepo{Repository: repo}, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := broken.RevokeAllForWRP(wrpID, "test", "operator1"); err == nil {
		t.Error("RevokeAllForWRP reported success although nothing was stored")
	}
	reg, _ := repo.GetWRP(wrpID)
	for _, c := range reg.Certificates {
		if c.Status == "REVOKED" {
			t.Errorf("certificate %s is marked revoked although the write failed", c.ID)
		}
		if err := broken.RevokeSingleCertificate(wrpID, c.ID, "test", "operator1"); err == nil {
			t.Errorf("RevokeSingleCertificate(%s) reported success although nothing was stored", c.ID)
		}
	}
	if !keyStored(repo, wrpID, serial) {
		t.Error("the key was deleted for a revocation that was not stored")
	}
}
