// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Package devpki generates a throwaway PKI for local development and tests:
// the three hierarchies the registrar expects (registrar, WRPAC, WRPRC), with
// fresh ECDSA P-256 keys. It must never be used for a real deployment.
package devpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

var oidOrgID = asn1.ObjectIdentifier{2, 5, 4, 97}

type certDef struct {
	name       string
	cn         string
	org        string
	country    string
	orgID      string
	isCA       bool
	keyUsage   x509.KeyUsage
	parentName string // empty if self-signed root
}

var defs = []certDef{
	// WRPAC hierarchy
	{name: "ca-root-wrpac-v1", cn: "DEMO Root AC WRPAC", org: "DEMO Trust Services", country: "FR", orgID: "NTRFR-DEMO000000001", isCA: true, keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign},
	{name: "ca-wrpac-v1", cn: "DEMO AC WRPAC", org: "DEMO Trust Services", country: "FR", orgID: "NTRFR-DEMO000000001", isCA: true, keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, parentName: "ca-root-wrpac-v1"},
	// WRPRC hierarchy
	{name: "ca-root-wrprc-v1", cn: "DEMO Root AC WRPRC", org: "DEMO Trust Services", country: "FR", orgID: "NTRFR-DEMO000000001", isCA: true, keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign},
	{name: "ca-wrprc-signer-v1", cn: "DEMO AC WRPRC", org: "DEMO Trust Services", country: "FR", orgID: "NTRFR-DEMO000000001", isCA: true, keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, parentName: "ca-root-wrprc-v1"},
	{name: "wrprc-signer-v2", cn: "DEMO WRPRC Provider Signer 01", org: "DEMO Trust Services", country: "FR", orgID: "NTRFR-DEMO000000002", keyUsage: x509.KeyUsageDigitalSignature, parentName: "ca-wrprc-signer-v1"},
	{name: "wrprc-statuslist-signer-v1", cn: "DEMO WRPRC Status List Signer 01", org: "DEMO Trust Services", country: "FR", orgID: "NTRFR-DEMO000000002", keyUsage: x509.KeyUsageDigitalSignature, parentName: "ca-wrprc-signer-v1"},
	{name: "pid-attestation-signer-v1", cn: "DEMO PID Attestation Signer 01", org: "DEMO Trust Services", country: "FR", orgID: "NTRFR-DEMO000000002", keyUsage: x509.KeyUsageDigitalSignature, parentName: "ca-wrprc-signer-v1"},
	// Registrar hierarchy
	{name: "ca-root-registrar-v1", cn: "DEMO Root AC Registrar", org: "DEMO Registrar", country: "FR", orgID: "NTRFR-DEMO000000001", isCA: true, keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign},
	{name: "ca-registrar-v1", cn: "DEMO AC Registrar", org: "DEMO Registrar", country: "FR", orgID: "NTRFR-DEMO000000001", isCA: true, keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, parentName: "ca-root-registrar-v1"},
	{name: "registrar-signer-v1", cn: "DEMO Registrar (Registrar Signer) 01", org: "DEMO Registrar", country: "FR", orgID: "NTRFR-DEMO000000101", keyUsage: x509.KeyUsageDigitalSignature, parentName: "ca-registrar-v1"},
}

// Generate writes a throwaway PKI (certs/, keys/, crl/) under baseDir, with the
// names expected by config.DefaultConfig(). Existing files are overwritten.
func Generate(baseDir string) error {

	certsDir := filepath.Join(baseDir, "certs")
	keysDir := filepath.Join(baseDir, "keys")
	crlDir := filepath.Join(baseDir, "crl")
	for _, d := range []string{certsDir, keysDir, crlDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("creating %s: %w", d, err)
		}
	}

	keys := make(map[string]*ecdsa.PrivateKey)
	certs := make(map[string]*x509.Certificate)

	now := time.Now().UTC()
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)

	for _, d := range defs {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return fmt.Errorf("generating key for %s: %w", d.name, err)
		}
		keys[d.name] = priv

		serial, err := rand.Int(rand.Reader, serialLimit)
		if err != nil {
			return fmt.Errorf("generating serial for %s: %w", d.name, err)
		}
		subject := pkix.Name{
			CommonName:   d.cn,
			Organization: []string{d.org},
			Country:      []string{d.country},
			ExtraNames:   []pkix.AttributeTypeAndValue{{Type: oidOrgID, Value: d.orgID}},
		}

		pubBytes := elliptic.Marshal(priv.Curve, priv.X, priv.Y) //nolint:staticcheck // SKI only
		ski := sha256.Sum256(pubBytes)

		template := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               subject,
			NotBefore:             now.Add(-1 * time.Hour),
			NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
			KeyUsage:              d.keyUsage,
			BasicConstraintsValid: true,
			IsCA:                  d.isCA,
			SubjectKeyId:          ski[:20],
		}

		parentCert, parentKey := template, priv
		if d.parentName == "" {
			template.AuthorityKeyId = template.SubjectKeyId
		} else {
			parentCert, parentKey = certs[d.parentName], keys[d.parentName]
			template.AuthorityKeyId = parentCert.SubjectKeyId
		}

		der, err := x509.CreateCertificate(rand.Reader, template, parentCert, &priv.PublicKey, parentKey)
		if err != nil {
			return fmt.Errorf("creating certificate for %s: %w", d.name, err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("parsing created certificate for %s: %w", d.name, err)
		}
		certs[d.name] = parsed

		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := os.WriteFile(filepath.Join(certsDir, d.name+".pem"), certPEM, 0o644); err != nil {
			return fmt.Errorf("writing cert file %s: %w", d.name, err)
		}

		keyDER, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			return fmt.Errorf("marshaling key %s: %w", d.name, err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := os.WriteFile(filepath.Join(keysDir, d.name+".key"), keyPEM, 0o600); err != nil {
			return fmt.Errorf("writing key file %s: %w", d.name, err)
		}
	}

	// Initial empty CRL of the WRPAC CA; the registrar regenerates it with its
	// own profile as soon as it issues or revokes a certificate.
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now,
		NextUpdate: now.Add(24 * time.Hour),
	}, certs["ca-wrpac-v1"], keys["ca-wrpac-v1"])
	if err != nil {
		return fmt.Errorf("generating test CRL: %w", err)
	}
	if err := os.WriteFile(filepath.Join(crlDir, "ca-wrpac.crl"), crlDER, 0o644); err != nil {
		return fmt.Errorf("writing test CRL: %w", err)
	}
	return nil
}
