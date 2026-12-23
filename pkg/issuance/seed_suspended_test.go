// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"crypto/x509"
	"math/big"
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
)

// The start-up seeding of the sample data gives a suspended or cancelled sample organisation its
// certificates and then revokes them like a real suspension: its access certificate is on the CRL and
// its registration certificates are revoked in the status list.
func TestSeed_ASuspendedSampleOrganisationHasItsCertificatesRevoked(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	for i, status := range []string{model.WRPStatusSuspended, model.WRPStatusCancelled, model.WRPStatusRegistered} {
		w := regressionWRP([]string{"000000109", "000000117", "000000125"}[i], "Sample "+status, false, "auth.sample"+string(rune('a'+i))+".example")
		w.Status = status
		w.Certificates = nil
		if err := repo.SaveWRP(&w); err != nil {
			t.Fatal(err)
		}
	}
	if err := issuance.SeedRealCertificates(svc, repo, loader, cfg); err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(svc.GetCRL())
	if err != nil {
		t.Fatal(err)
	}
	onCRL := map[string]bool{}
	for _, e := range crl.RevokedCertificateEntries {
		onCRL[new(big.Int).Set(e.SerialNumber).Text(16)] = true
	}
	revokedPositions := revokedIndices(t, svc)

	for i, status := range []string{model.WRPStatusSuspended, model.WRPStatusCancelled, model.WRPStatusRegistered} {
		id := []string{"FR-SIREN-000000109", "FR-SIREN-000000117", "FR-SIREN-000000125"}[i]
		stored, err := repo.GetWRP(id)
		if err != nil {
			t.Fatal(err)
		}
		validWRPAC, validWRPRC := 0, 0
		for _, c := range stored.Certificates {
			if c.Status != "VALID" {
				if c.Type == "WRPAC" && !onCRL[strings.TrimLeft(c.SerialHex, "0")] && c.SerialHex != "" {
					t.Errorf("%s: the revoked access certificate %s is not on the CRL", status, c.SerialHex)
				}
				continue
			}
			if c.Type == "WRPAC" {
				validWRPAC++
				if status != model.WRPStatusRegistered {
					t.Errorf("%s: a valid access certificate %s", status, c.SerialHex)
				}
			} else {
				validWRPRC++
			}
		}
		if status == model.WRPStatusRegistered {
			if validWRPAC != 1 || validWRPRC == 0 {
				t.Errorf("a registered sample organisation keeps its certificates (WRPAC %d, WRPRC %d)", validWRPAC, validWRPRC)
			}
		} else if validWRPRC != 0 || len(revokedPositions) == 0 {
			t.Errorf("%s: %d valid registration certificate(s)", status, validWRPRC)
		}
	}
}
