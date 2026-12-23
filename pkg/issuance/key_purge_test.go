// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// registerForPurge registers a relying party and returns the serial number of its WRPAC,
// whose private key is then waiting for delivery.
func registerForPurge(t *testing.T, svc *issuance.Service, repo repository.Repository, siren string) (string, string) {
	t.Helper()
	wrp := regressionWRP(siren, "Organisation "+siren, false, "auth-"+siren+".example")
	req := regressionRequest(t, repo, "req-purge-"+siren, wrp)
	validateAllDomains(req)
	saveValidated(t, repo, req)
	if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest: %v", err)
	}
	got, err := repo.GetWRP(wrp.Identifier)
	if err != nil || got == nil {
		t.Fatalf("GetWRP: %v", err)
	}
	for _, c := range got.Certificates {
		if c.Type == "WRPAC" {
			if k, err := repo.GetWRPACKeyEnc(wrp.Identifier, c.SerialHex); err != nil || len(k) == 0 {
				t.Fatalf("no private key stored after issuance: %v", err)
			}
			return wrp.Identifier, c.SerialHex
		}
	}
	t.Fatalf("no WRPAC issued for %s", wrp.Identifier)
	return "", ""
}

func keyStored(repo repository.Repository, wrpID, serial string) bool {
	k, err := repo.GetWRPACKeyEnc(wrpID, serial)
	return err == nil && len(k) > 0
}

func purgeAudit(t *testing.T, repo repository.Repository, serial string) []*model.AuditEntry {
	t.Helper()
	entries, err := repo.ListAudit(repository.AuditFilter{Action: "WRPAC_KEY_PURGED", TargetID: serial})
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	return entries
}

// A private key that was not downloaded is deleted at the end of the retention period.
func TestPurgeStoredKeys_RetentionPeriod(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.Security.KeyRetentionDays = 7
	wrpID, serial := registerForPurge(t, svc, repo, "000000109")

	if n, err := svc.PurgeStoredKeys(time.Now().Add(6 * 24 * time.Hour)); err != nil || n != 0 {
		t.Fatalf("within the retention period: purged %d (err %v), want 0", n, err)
	}
	if !keyStored(repo, wrpID, serial) {
		t.Fatalf("the key was deleted before the end of the retention period")
	}

	if n, err := svc.PurgeStoredKeys(time.Now().Add(8 * 24 * time.Hour)); err != nil || n != 1 {
		t.Fatalf("after the retention period: purged %d (err %v), want 1", n, err)
	}
	if keyStored(repo, wrpID, serial) {
		t.Errorf("the key is still stored after the retention period")
	}
	entries := purgeAudit(t, repo, serial)
	if len(entries) != 1 || entries[0].Details["reason"] != issuance.KeyPurgeReasonRetention || entries[0].Details["wrp"] != wrpID {
		t.Errorf("unexpected audit entries for the purge: %+v", entries)
	}

	// Nothing left to purge: the job is idempotent.
	if n, err := svc.PurgeStoredKeys(time.Now().Add(9 * 24 * time.Hour)); err != nil || n != 0 {
		t.Errorf("second run: purged %d (err %v), want 0", n, err)
	}
}

// The key of a revoked certificate is deleted at once, not at the next purge; other keys are kept.
func TestRevocation_DeletesTheStoredKeyImmediately(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.Security.KeyRetentionDays = 7
	revokedID, revokedSerial := registerForPurge(t, svc, repo, "000000109")
	keptID, keptSerial := registerForPurge(t, svc, repo, "000000117")

	if err := svc.RevokeAllForWRP(revokedID, "test", "operator1"); err != nil {
		t.Fatalf("RevokeAllForWRP: %v", err)
	}
	if keyStored(repo, revokedID, revokedSerial) {
		t.Errorf("the key of the revoked certificate can still be downloaded")
	}
	if !keyStored(repo, keptID, keptSerial) {
		t.Errorf("the key of a valid certificate was deleted")
	}
	if entries := purgeAudit(t, repo, revokedSerial); len(entries) != 1 || entries[0].Details["reason"] != issuance.KeyPurgeReasonNotValid {
		t.Errorf("unexpected audit entries for the deletion: %+v", entries)
	}
}

// The periodic job still deletes the key of a revoked certificate whatever its age, for a key
// that survived a failed deletion at revocation.
func TestPurgeStoredKeys_RevokedCertificate(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.Security.KeyRetentionDays = 7
	revokedID, revokedSerial := registerForPurge(t, svc, repo, "000000109")
	if err := svc.RevokeAllForWRP(revokedID, "test", "operator1"); err != nil {
		t.Fatalf("RevokeAllForWRP: %v", err)
	}
	if err := repo.SaveWRPACKeyEnc(revokedID, revokedSerial, []byte("leftover")); err != nil {
		t.Fatalf("SaveWRPACKeyEnc: %v", err)
	}
	if n, err := svc.PurgeStoredKeys(time.Now()); err != nil || n != 1 {
		t.Fatalf("purged %d (err %v), want 1", n, err)
	}
	if keyStored(repo, revokedID, revokedSerial) {
		t.Errorf("the key of the revoked certificate is still stored")
	}
}

// Without a retention period only revoked and expired certificates lose their key.
func TestPurgeStoredKeys_NoRetentionConfigured(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.Security.KeyRetentionDays = 0
	wrpID, serial := registerForPurge(t, svc, repo, "000000109")

	if n, err := svc.PurgeStoredKeys(time.Now().Add(30 * 24 * time.Hour)); err != nil || n != 0 {
		t.Fatalf("purged %d (err %v), want 0", n, err)
	}
	if !keyStored(repo, wrpID, serial) {
		t.Errorf("the key was deleted although no retention period is configured")
	}
}

// Of several concurrent callers exactly one obtains the stored key.
func TestTakeWRPACKeyEnc_SingleWinner(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrpID, serial := registerForPurge(t, svc, repo, "000000109")

	const callers = 24
	var wg sync.WaitGroup
	var mu sync.Mutex
	won, notFound := 0, 0
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, err := repo.TakeWRPACKeyEnc(wrpID, serial)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && len(k) > 0:
				won++
			case errors.Is(err, repository.ErrNotFound):
				notFound++
			default:
				t.Errorf("unexpected result: %d bytes, err %v", len(k), err)
			}
		}()
	}
	wg.Wait()
	if won != 1 || notFound != callers-1 {
		t.Errorf("%d caller(s) obtained the key and %d found none, want 1 and %d", won, notFound, callers-1)
	}
	if keyStored(repo, wrpID, serial) {
		t.Errorf("the key is still stored after it was taken")
	}
}
