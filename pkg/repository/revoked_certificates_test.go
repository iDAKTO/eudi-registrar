// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// revokedEntry returns what GetRevokedCertificates says about a serial number.
func revokedEntry(t *testing.T, repo repository.Repository, serial string) (model.RevokedCertificateEntry, bool) {
	t.Helper()
	entries, err := repo.GetRevokedCertificates(context.Background(), "WRPAC")
	if err != nil {
		t.Fatalf("GetRevokedCertificates: %v", err)
	}
	for _, e := range entries {
		if strings.EqualFold(e.SerialHex, serial) {
			return e, true
		}
	}
	return model.RevokedCertificateEntry{}, false
}

// accessCertificate registers an organisation with one access certificate, in a form both stores read.
func accessCertificate(t *testing.T, repo repository.Repository, id, serial string, expires time.Time) {
	t.Helper()
	if err := repo.SaveWRP(&model.WalletRelyingParty{
		Identifier: id, LegalName: "Acme", Status: model.WRPStatusRegistered,
		Certificates: []model.CertificateHistoryEntry{{
			ID: "wrpac-" + serial, Type: "WRPAC", SerialHex: serial, Status: "VALID", ExpiresAt: expires,
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveWRPACCert(id, serial, []byte("not a certificate"), nil); err != nil {
		t.Fatal(err)
	}
}

// The reason of a withdrawal is stored and read back, in both stores, with the end of validity of the
// certificate, so that the revocation list is built from one read.
func TestRevokedCertificates_ReasonAndExpiryAreReadBack(t *testing.T) {
	cases := []struct {
		reason string
		code   int
	}{
		{"keyCompromise", 1},
		{"affiliationChanged", 3},
		{"superseded", 4},
		{"cessationOfOperation", 5},
		{"privilegeWithdrawn", 9},
	}
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			expires := time.Now().UTC().Add(90 * 24 * time.Hour).Truncate(time.Second)
			for i, c := range cases {
				id := fmt.Sprintf("test-reason-%d", i)
				serial := fmt.Sprintf("%032x", 0xa000+i)
				accessCertificate(t, repo, id, serial, expires)
				if err := repo.RevokeSingleCertificate(context.Background(), serial, c.reason); err != nil {
					t.Fatalf("RevokeSingleCertificate(%s): %v", c.reason, err)
				}
				got, ok := revokedEntry(t, repo, serial)
				if !ok {
					t.Fatalf("%s: the revoked certificate is not listed", c.reason)
				}
				if got.ReasonCode != c.code {
					t.Errorf("reason %s: read back as code %d, want %d", c.reason, got.ReasonCode, c.code)
				}
				if got.ExpiresAt.IsZero() {
					t.Errorf("reason %s: the read carries no end of validity", c.reason)
				}
				if got.EntityID != id {
					t.Errorf("reason %s: entity %q, want %q", c.reason, got.EntityID, id)
				}
			}
		})
	}
}

// The revocation of every certificate of an organisation carries its reason in both stores too.
func TestRevokedCertificates_ReasonOfAnOrganisationWideRevocation(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			serial := fmt.Sprintf("%032x", 0xb001)
			accessCertificate(t, repo, "test-reason-all", serial, time.Now().UTC().Add(48*time.Hour))
			if err := repo.RevokeCertificatesForEntity(context.Background(), "test-reason-all", "cessationOfOperation"); err != nil {
				t.Fatal(err)
			}
			got, ok := revokedEntry(t, repo, serial)
			if !ok {
				t.Fatal("the revoked certificate is not listed")
			}
			if got.ReasonCode != 5 {
				t.Errorf("read back as code %d, want 5 (cessationOfOperation)", got.ReasonCode)
			}
		})
	}
}

// The file store keeps the revoked access certificates on disk: another process over the same
// directory, or the same one after a restart, still lists them with their reason and end of validity.
func TestRevokedCertificates_FileStoreKeepsThemAcrossARestart(t *testing.T) {
	dir := t.TempDir()
	repo, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(72 * time.Hour).Truncate(time.Second)
	one, all := fmt.Sprintf("%032x", 0xc001), fmt.Sprintf("%032x", 0xc002)
	accessCertificate(t, repo, "test-restart-one", one, expires)
	accessCertificate(t, repo, "test-restart-all", all, expires)
	if err := repo.RevokeSingleCertificate(context.Background(), one, "keyCompromise"); err != nil {
		t.Fatal(err)
	}
	if err := repo.RevokeCertificatesForEntity(context.Background(), "test-restart-all", "cessationOfOperation"); err != nil {
		t.Fatal(err)
	}

	again, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	for serial, code := range map[string]int{one: 1, all: 5} {
		got, ok := revokedEntry(t, again, serial)
		if !ok {
			t.Fatalf("after a restart the revoked certificate %s is not listed", serial)
		}
		if got.ReasonCode != code || !got.ExpiresAt.Equal(expires) {
			t.Errorf("after a restart %s reads as code %d, expires %s; want %d, %s", serial, got.ReasonCode, got.ExpiresAt, code, expires)
		}
	}

	// Deleting the organisation drops its entries, on disk too.
	if err := again.PurgeEntityCascade(context.Background(), "test-restart-one"); err != nil {
		t.Fatal(err)
	}
	third, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := revokedEntry(t, third, one); ok {
		t.Error("the entries of a deleted organisation come back after a restart")
	}
	if _, ok := revokedEntry(t, third, all); !ok {
		t.Error("the entry of another organisation was lost")
	}
}
