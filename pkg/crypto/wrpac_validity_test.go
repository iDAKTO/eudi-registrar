// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

func testValidityCA(t *testing.T, notBefore, notAfter time.Time) *CAEntity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test WRPAC CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &CAEntity{Role: "wrpac", Name: "test", Certificate: cert, PrivateKey: key}
}

func validityTestWRP() *model.WalletRelyingParty {
	return &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank SAS",
		Country:    "FR",
		Services:   []model.WalletRelyingPartyService{{ServiceIdentifier: "srv", DNSNames: []string{"auth.acme-bank.example"}}},
	}
}

func TestIssueWRPAC_NotAfterCappedToCA(t *testing.T) {
	now := time.Now().UTC()
	ca := testValidityCA(t, now.Add(-24*time.Hour), now.Add(30*24*time.Hour))
	res, err := IssueWRPAC(ca, validityTestWRP(), "https://registrar.example.org", 365)
	if err != nil {
		t.Fatalf("IssueWRPAC: %v", err)
	}
	if res.Certificate.NotAfter.After(ca.Certificate.NotAfter) {
		t.Fatalf("WRPAC NotAfter %s is after the CA NotAfter %s", res.Certificate.NotAfter, ca.Certificate.NotAfter)
	}
}

func TestIssueWRPAC_RefusesExpiredOrNotYetValidCA(t *testing.T) {
	now := time.Now().UTC()
	expired := testValidityCA(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	if _, err := IssueWRPAC(expired, validityTestWRP(), "https://registrar.example.org", 365); err == nil {
		t.Error("expected an error for an expired CA")
	}
	future := testValidityCA(t, now.Add(24*time.Hour), now.Add(48*time.Hour))
	if _, err := IssueWRPAC(future, validityTestWRP(), "https://registrar.example.org", 365); err == nil {
		t.Error("expected an error for a CA that is not yet valid")
	}
}
