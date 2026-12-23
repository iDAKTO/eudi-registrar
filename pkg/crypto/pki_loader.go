// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"eudi-registrar/pkg/config"
)

// CAEntity holds a parsed certificate, its private key, intermediate chain, and root CA.
type CAEntity struct {
	Role        string
	Name        string
	Certificate *x509.Certificate
	PrivateKey  *ecdsa.PrivateKey
	Chain       []*x509.Certificate // Certificate + intermediates (for x5c)
	RootCert    *x509.Certificate   // Trust anchor for validation
	PolicyID    string              // Optional WRPRC policy identifier
}

// CALoader loads, validates, and manages CA certificates and signers required by the registrar.
type CALoader struct {
	cfg *config.Config

	WRPACCA           *CAEntity
	WRPRCSigner       *CAEntity
	WRPRCStatusSigner *CAEntity
	RegisterSigner    *CAEntity
}

// NewCALoader initializes, loads, and strictly validates all required CA entities based on configuration.
// If any file is missing or validation fails, it returns an explicit error preventing server startup.
func NewCALoader(cfg *config.Config) (*CALoader, error) {
	loader := &CALoader{cfg: cfg}

	caDir := cfg.Paths.CADir
	if !dirExists(caDir) {
		return nil, fmt.Errorf("configured CA directory does not exist: %s", caDir)
	}

	isRemote := strings.EqualFold(cfg.PKISigner.Mode, "remote")

	// 1. Load Register API Signer: registrar-signer-v1 -> ca-registrar-v1 -> ca-root-registrar-v1
	// Always requires private key! (registrar-signer-v1 stays local)
	regName := cfg.PKI.RegisterSignerName
	regEntity, err := loadRoleEntity(caDir, "Register API Signer", regName, "ca-registrar-v1", "ca-root-registrar-v1", true)
	if err != nil {
		return nil, fmt.Errorf("loading register signer (%s): %w", regName, err)
	}
	loader.RegisterSigner = regEntity

	// 2. Load WRPAC CA: ca-wrpac-v1 -> ca-root-wrpac-v1
	// In remote mode, private key is optional (delegated to the remote signer)
	wrpacName := cfg.PKI.WRPACCAName
	wrpacEntity, err := loadRoleEntity(caDir, "WRPAC CA", wrpacName, "", "ca-root-wrpac-v1", !isRemote)
	if err != nil {
		return nil, fmt.Errorf("loading WRPAC CA (%s): %w", wrpacName, err)
	}
	loader.WRPACCA = wrpacEntity

	// 3. Load WRPRC Signer: wrprc-signer-v2 -> ca-wrprc-signer-v1 -> ca-root-wrprc-v1
	// In remote mode, private key is optional (delegated to the remote signer)
	wrprcName := cfg.PKI.WRPRCSignerName
	wrprcEntity, err := loadRoleEntity(caDir, "WRPRC Signer", wrprcName, "ca-wrprc-signer-v1", "ca-root-wrprc-v1", !isRemote)
	if err != nil {
		return nil, fmt.Errorf("loading WRPRC signer (%s): %w", wrprcName, err)
	}
	loader.WRPRCSigner = wrprcEntity
	loader.WRPRCSigner.PolicyID = cfg.PKI.WRPRCPolicyID

	// 4. Load WRPRC Status List Signer: wrprc-statuslist-signer-v1 -> ca-wrprc-signer-v1 -> ca-root-wrprc-v1
	// In remote mode, private key is optional (delegated to the remote signer)
	slName := cfg.PKI.StatusListSignerName
	slEntity, err := loadRoleEntity(caDir, "WRPRC Status List Signer", slName, "ca-wrprc-signer-v1", "ca-root-wrprc-v1", !isRemote)
	if err != nil {
		return nil, fmt.Errorf("loading WRPRC status list signer (%s): %w", slName, err)
	}
	loader.WRPRCStatusSigner = slEntity

	// 5. Run strict startup validations
	if err := loader.validateAll(); err != nil {
		return nil, fmt.Errorf("startup PKI validation failed: %w", err)
	}

	// 6. Log inventory of loaded certificates
	loader.logInventory()

	return loader, nil
}

func loadRoleEntity(caDir, role, baseName, intermediateName, rootName string, requireKey bool) (*CAEntity, error) {
	certPath := filepath.Join(caDir, "certs", baseName+".pem")
	keyPath := filepath.Join(caDir, "keys", baseName+".key")

	if !fileExists(certPath) {
		return nil, fmt.Errorf("certificate file missing: %s", certPath)
	}

	var key *ecdsa.PrivateKey
	if requireKey {
		if !fileExists(keyPath) {
			return nil, fmt.Errorf("private key file missing: %s", keyPath)
		}
		var err error
		key, err = loadECKeyFromFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("reading private key %s: %w", keyPath, err)
		}
	} else if fileExists(keyPath) {
		if k, err := loadECKeyFromFile(keyPath); err == nil {
			key = k
		}
	}

	cert, err := loadCertFromFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("reading certificate %s: %w", certPath, err)
	}

	chain := []*x509.Certificate{cert}
	var intermediateCert *x509.Certificate
	if intermediateName != "" {
		interPath := filepath.Join(caDir, "certs", intermediateName+".pem")
		if !fileExists(interPath) {
			return nil, fmt.Errorf("intermediate certificate missing: %s", interPath)
		}
		interCert, err := loadCertFromFile(interPath)
		if err != nil {
			return nil, fmt.Errorf("reading intermediate certificate %s: %w", interPath, err)
		}
		chain = append(chain, interCert)
		intermediateCert = interCert
	}

	var rootCert *x509.Certificate
	if rootName != "" {
		rPath := filepath.Join(caDir, "certs", rootName+".pem")
		if !fileExists(rPath) {
			return nil, fmt.Errorf("root certificate missing: %s", rPath)
		}
		rCert, err := loadCertFromFile(rPath)
		if err != nil {
			return nil, fmt.Errorf("reading root certificate %s: %w", rPath, err)
		}
		rootCert = rCert
	} else if intermediateCert != nil {
		rootCert = intermediateCert
	} else {
		rootCert = cert
	}

	return &CAEntity{
		Role:        role,
		Name:        baseName,
		Certificate: cert,
		PrivateKey:  key,
		Chain:       chain,
		RootCert:    rootCert,
	}, nil
}

func (l *CALoader) validateAll() error {
	entities := []*CAEntity{
		l.RegisterSigner,
		l.WRPACCA,
		l.WRPRCSigner,
		l.WRPRCStatusSigner,
	}

	for _, entity := range entities {
		if entity == nil {
			continue
		}

		// A. Mathematical match: private key vs certificate public key (if private key is loaded)
		pubKey, ok := entity.Certificate.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("[%s] certificate public key is not ECDSA", entity.Role)
		}
		if entity.PrivateKey != nil {
			if !entity.PrivateKey.PublicKey.Equal(pubKey) {
				return fmt.Errorf("[%s] private key does not mathematically match public key in certificate", entity.Role)
			}
		} else if entity.Role == "Register API Signer" {
			return fmt.Errorf("[%s] private key is required", entity.Role)
		}

		// B. RFC 5280 Chain validation to root
		roots := x509.NewCertPool()
		roots.AddCert(entity.RootCert)

		intermediates := x509.NewCertPool()
		for _, c := range entity.Chain[1:] {
			intermediates.AddCert(c)
		}

		verifyOpts := x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}

		if _, err := entity.Certificate.Verify(verifyOpts); err != nil {
			return fmt.Errorf("[%s] X.509 chain verification to root failed: %w", entity.Role, err)
		}

		// C. KeyUsage checks
		if entity.Role == "WRPAC CA" {
			if !entity.Certificate.IsCA {
				return fmt.Errorf("[%s] certificate must have isCA=true", entity.Role)
			}
			if entity.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
				return fmt.Errorf("[%s] CA certificate missing KeyCertSign key usage", entity.Role)
			}
			if entity.Certificate.KeyUsage&x509.KeyUsageCRLSign == 0 {
				return fmt.Errorf("[%s] CA certificate missing cRLSign key usage", entity.Role)
			}
		} else {
			if entity.Certificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
				return fmt.Errorf("[%s] signer certificate missing digitalSignature key usage", entity.Role)
			}
		}
	}

	// D. WRPRC Provider Organization check for WRPRCSigner and WRPRCStatusSigner
	expectedOrg := l.cfg.PKI.WRPRCProviderOrg
	isProd := l.cfg.IsProduction()

	// The generated development PKI must never serve a production registrar.
	if isProd {
		for _, entity := range entities {
			if entity == nil {
				continue
			}
			for _, c := range append(append([]*x509.Certificate{}, entity.Chain...), entity.RootCert) {
				if c != nil && hasDevPKIMarker(c) {
					return fmt.Errorf("[%s] certificate %q belongs to the development PKI (%q marker); a production registrar needs real trust-service certificates", entity.Role, c.Subject.String(), config.DevPKIMarker)
				}
			}
		}
	}

	for _, entity := range []*CAEntity{l.WRPRCSigner, l.WRPRCStatusSigner} {
		matched := false
		for _, org := range entity.Certificate.Subject.Organization {
			if org == expectedOrg {
				matched = true
				break
			}
		}

		if !matched {
			msg := fmt.Sprintf("[%s] certificate Subject Organization %v does not match expected provider organization %q",
				entity.Role, entity.Certificate.Subject.Organization, expectedOrg)
			if isProd {
				return errors.New(msg)
			}
			log.Printf("WARNING: %s (non-blocking in dev mode)", msg)
		}
	}

	return nil
}

// hasDevPKIMarker reports whether the organisation, organisational unit or
// common name of c contains the marker token of the generated development PKI.
func hasDevPKIMarker(c *x509.Certificate) bool {
	fields := append([]string{c.Subject.CommonName}, c.Subject.Organization...)
	fields = append(fields, c.Subject.OrganizationalUnit...)
	for _, f := range fields {
		for _, tok := range strings.FieldsFunc(f, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		}) {
			if tok == config.DevPKIMarker {
				return true
			}
		}
	}
	return false
}

func (l *CALoader) logInventory() {
	log.Printf("════════════════════════════════════════════════════════════════════════════════")
	log.Printf("  EUDI Registrar PKI Assets Inventory (Source: %s)", l.cfg.Paths.CADir)
	log.Printf("════════════════════════════════════════════════════════════════════════════════")

	entities := []*CAEntity{
		l.RegisterSigner,
		l.WRPACCA,
		l.WRPRCSigner,
		l.WRPRCStatusSigner,
	}

	for _, entity := range entities {
		if entity == nil {
			continue
		}
		c := entity.Certificate
		fp := formatSHA256(c.Raw)
		keyStatus := "loaded (local)"
		if entity.PrivateKey == nil {
			keyStatus = "delegated (remote signer)"
		}
		log.Printf("  • Role         : %s (%s) [Key: %s]", entity.Role, entity.Name, keyStatus)
		log.Printf("    Subject      : %s", c.Subject.String())
		log.Printf("    Issuer       : %s", c.Issuer.String())
		log.Printf("    SHA-256      : %s", fp)
		log.Printf("    Expires      : %s", c.NotAfter.Format(time.RFC3339))
		log.Printf("    x5c chain    : %d certificate(s) up to %s", len(entity.Chain), entity.RootCert.Subject.CommonName)
		log.Printf("  ──────────────────────────────────────────────────────────────────────────────")
	}
	log.Printf("════════════════════════════════════════════════════════════════════════════════")
}

func formatSHA256(der []byte) string {
	h := sha256.Sum256(der)
	var hexParts []string
	for _, b := range h {
		hexParts = append(hexParts, fmt.Sprintf("%02X", b))
	}
	return strings.Join(hexParts, ":")
}

func loadCertFromFile(path string) (*x509.Certificate, error) {
	bytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(bytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func loadECKeyFromFile(path string) (*ecdsa.PrivateKey, error) {
	bytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseECPrivateKeyFromPEM(bytes)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !info.IsDir()
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.IsDir()
}
