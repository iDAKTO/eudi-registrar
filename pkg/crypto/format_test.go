// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
)

func TestFormatCertOpenSSLText(t *testing.T) {
	// Generate self-signed cert for testing
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(123456789),
		Subject: pkix.Name{
			CommonName:   "Test WRPAC",
			Organization: []string{"Acme Corp"},
			Country:      []string{"FR"},
		},
		NotBefore: time.Now().Add(-1 * time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		DNSNames:  []string{"wrp.example"},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	out := crypto.FormatCertOpenSSLText(certPEM)
	if out == "" {
		t.Fatal("FormatCertOpenSSLText returned empty string")
	}

	if !strings.Contains(out, "Certificate:") {
		t.Errorf("Expected 'Certificate:' in output, got: %s", out)
	}
	if !strings.Contains(out, "Test WRPAC") {
		t.Errorf("Expected 'Test WRPAC' in output, got: %s", out)
	}
}
