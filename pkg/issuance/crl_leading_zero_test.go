// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"crypto/x509"
	"fmt"
	"math/big"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// A serial number that starts with a zero digit is stored with its 32 digits; the entry read from
// the previous list has no leading zero. The entry of an expired certificate is still removed, and
// the one of a certificate that has not expired is kept.
func TestMonotonic_CRLPrunesAnExpiredSerialThatStartsWithZero(t *testing.T) {
	runWithRepos(t, func(t *testing.T, repo repository.Repository, ca *crypto.CAEntity, loader *crypto.CALoader, cfg *config.Config, dataDir string) {
		svc, err := issuance.NewService(repo, loader, cfg, dataDir)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		expired, live := big.NewInt(0x0a11), big.NewInt(0x0b22)
		for id, c := range map[string]struct {
			serial *big.Int
			end    time.Time
		}{"zero-expired": {expired, now.Add(-time.Hour)}, "zero-live": {live, now.Add(30 * 24 * time.Hour)}} {
			if err := repo.SaveWRP(&model.WalletRelyingParty{
				Identifier: "wrp-" + id, LegalName: id, Status: "REGISTERED", Version: 1,
				Certificates: []model.CertificateHistoryEntry{{
					ID: "cert-" + id, SerialHex: sprintf32(c.serial), Type: "WRPAC", Status: "REVOKED",
					IssuedAt: now.Add(-365 * 24 * time.Hour), ExpiresAt: c.end,
				}},
			}); err != nil {
				t.Fatal(err)
			}
		}
		res, err := crypto.GenerateWRPACCRLAt(ca, []crypto.RevokedCertRecord{
			{SerialNumber: expired, RevocationTime: now.Add(-10 * time.Hour), ReasonCode: 5},
			{SerialNumber: live, RevocationTime: now.Add(-5 * time.Hour), ReasonCode: 5},
		}, 10, now.Add(-2*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if err := repo.SaveCRL(&model.CRLRecord{ID: "crl-wrpac", CAID: "WRPAC", CRLNumber: 10, CRLBytes: res.DER, CRLPEM: string(res.PEM),
			ThisUpdate: now.Add(-2 * time.Hour), NextUpdate: now.Add(22 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := svc.RegenerateAllPublished(); err != nil {
			t.Fatal(err)
		}
		rec, err := repo.GetCRL("WRPAC")
		if err != nil {
			t.Fatal(err)
		}
		rl, err := x509.ParseRevocationList(rec.CRLBytes)
		if err != nil {
			t.Fatal(err)
		}
		var gotExpired, gotLive bool
		for _, e := range rl.RevokedCertificateEntries {
			gotExpired = gotExpired || e.SerialNumber.Cmp(expired) == 0
			gotLive = gotLive || e.SerialNumber.Cmp(live) == 0
		}
		if gotExpired {
			t.Error("the entry of an expired certificate whose serial starts with a zero digit stays on the list")
		}
		if !gotLive {
			t.Error("the entry of a certificate that has not expired was removed")
		}
	})
}

func sprintf32(n *big.Int) string { return fmt.Sprintf("%032x", n) }
