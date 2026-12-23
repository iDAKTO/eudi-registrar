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

func testAccessCertificate(t *testing.T, orgID string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{CommonName: "test access certificate", Country: []string{"FR"}}
	if orgID != "" {
		subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: OIDOrganizationIdentifier, Value: orgID}}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// An access certificate whose subject has no organisation identifier cannot be tied to the
// organisation: it does not satisfy the precondition of a registration certificate.
func TestVerifyWRPACPrecondition_RefusesACertificateWithoutOrganisationIdentifier(t *testing.T) {
	wrp := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", Identifiers: []model.Identifier{{Type: "SIREN", Value: "000000018"}}}
	if err := VerifyWRPACPrecondition(testAccessCertificate(t, ""), wrp); err == nil {
		t.Fatal("a certificate without organisation identifier must be refused")
	}
	if err := VerifyWRPACPrecondition(testAccessCertificate(t, "NTRFR-000000018"), wrp); err != nil {
		t.Errorf("a certificate with the organisation identifier is accepted: %v", err)
	}
	if err := VerifyWRPACPrecondition(testAccessCertificate(t, "NTRFR-999999999"), wrp); err == nil {
		t.Error("a certificate of another organisation must be refused")
	}
}
