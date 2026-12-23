// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto_test

import (
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
)

func testCADir(t *testing.T) string {
	t.Helper()
	return testpki.Dir(t)
}

func TestNewCALoader_RealCertsData(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Paths.CADir = testCADir(t)

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("Failed to initialize CALoader with real certs_data: %v", err)
	}

	// 1. Verify Register Signer
	if loader.RegisterSigner == nil {
		t.Fatalf("RegisterSigner is nil")
	}
	if loader.RegisterSigner.Certificate.Subject.CommonName != "DEMO Registrar (Registrar Signer) 01" {
		t.Errorf("Unexpected RegisterSigner CN: %s", loader.RegisterSigner.Certificate.Subject.CommonName)
	}
	if len(loader.RegisterSigner.Chain) != 2 {
		t.Errorf("Expected RegisterSigner chain length 2, got %d", len(loader.RegisterSigner.Chain))
	}
	if loader.RegisterSigner.RootCert.Subject.CommonName != "DEMO Root AC Registrar" {
		t.Errorf("Unexpected RegisterSigner root: %s", loader.RegisterSigner.RootCert.Subject.CommonName)
	}

	// 2. Verify WRPAC CA
	if loader.WRPACCA == nil {
		t.Fatalf("WRPACCA is nil")
	}
	if !loader.WRPACCA.Certificate.IsCA {
		t.Errorf("WRPACCA certificate must be a CA")
	}
	if loader.WRPACCA.Certificate.Subject.CommonName != "DEMO AC WRPAC" {
		t.Errorf("Unexpected WRPAC CA CN: %s", loader.WRPACCA.Certificate.Subject.CommonName)
	}
	if loader.WRPACCA.RootCert.Subject.CommonName != "DEMO Root AC WRPAC" {
		t.Errorf("Unexpected WRPAC CA root: %s", loader.WRPACCA.RootCert.Subject.CommonName)
	}

	// 3. Verify WRPRC Signer (v2)
	if loader.WRPRCSigner == nil {
		t.Fatalf("WRPRCSigner is nil")
	}
	if loader.WRPRCSigner.Certificate.Subject.CommonName != "DEMO WRPRC Provider Signer 01" {
		t.Errorf("Unexpected WRPRCSigner CN: %s", loader.WRPRCSigner.Certificate.Subject.CommonName)
	}
	if len(loader.WRPRCSigner.Chain) != 2 {
		t.Errorf("Expected WRPRCSigner chain length 2, got %d", len(loader.WRPRCSigner.Chain))
	}
	if loader.WRPRCSigner.RootCert.Subject.CommonName != "DEMO Root AC WRPRC" {
		t.Errorf("Unexpected WRPRCSigner root: %s", loader.WRPRCSigner.RootCert.Subject.CommonName)
	}

	// 4. Verify WRPRC Status List Signer
	if loader.WRPRCStatusSigner == nil {
		t.Fatalf("WRPRCStatusSigner is nil")
	}
	if loader.WRPRCStatusSigner.Certificate.Subject.CommonName != "DEMO WRPRC Status List Signer 01" {
		t.Errorf("Unexpected WRPRCStatusSigner CN: %s", loader.WRPRCStatusSigner.Certificate.Subject.CommonName)
	}
	if loader.WRPRCStatusSigner.RootCert.Subject.CommonName != "DEMO Root AC WRPRC" {
		t.Errorf("Unexpected WRPRCStatusSigner root: %s", loader.WRPRCStatusSigner.RootCert.Subject.CommonName)
	}
}

func TestNewCALoader_MissingFile_MustFail(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Paths.CADir = "/tmp/non-existent-ca-dir-xyz"

	_, err := crypto.NewCALoader(cfg)
	if err == nil {
		t.Fatalf("Expected error when CADir does not exist, got nil")
	}

	// Test missing specific cert file
	cfg.Paths.CADir = testCADir(t)
	cfg.PKI.RegisterSignerName = "non-existent-cert"
	_, err = crypto.NewCALoader(cfg)
	if err == nil {
		t.Fatalf("Expected error when cert file is missing, got nil")
	}
}

func TestNewCALoader_WrongOrganization_Behavior(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Paths.CADir = testCADir(t)

	// 1. In dev mode: wrong provider organization produces warning, but does not block
	cfg.Env = "development"
	cfg.PKI.WRPRCProviderOrg = "Wrong Expected Organization SAS"
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("In dev mode, mismatched organization should not be blocking: %v", err)
	}
	if loader == nil {
		t.Fatalf("Expected non-nil loader in dev mode")
	}

	// 2. In production mode: wrong provider organization MUST return error
	t.Setenv("REGISTRAR_ENV", "")
	cfg.Env = "production"
	_, err = crypto.NewCALoader(cfg)
	if err == nil {
		t.Fatalf("In production mode, mismatched organization MUST produce an error, got nil")
	}
}

// The generated development PKI ("DEMO" subjects) is refused in production,
// including when the provider organisation is the default one, and for an unset
// or unknown environment; it is accepted in an explicit local, dev or test one.
func TestNewCALoader_DevelopmentPKI_RefusedInProduction(t *testing.T) {
	for _, tc := range []struct {
		env     string
		refused bool
	}{
		{"production", true},
		{"", true},
		{"staging", true},
		{"prd", true},
		{"local", false},
		{"dev", false},
		{"development", false},
		{"test", false},
	} {
		t.Run("env="+tc.env, func(t *testing.T) {
			t.Setenv("ENV", "")
			t.Setenv("REGISTRAR_ENV", "")
			cfg := config.DefaultConfig() // provider organisation = the development one, so it matches
			cfg.Paths.CADir = testCADir(t)
			cfg.Env = tc.env
			_, err := crypto.NewCALoader(cfg)
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "development PKI") {
					t.Fatalf("expected the development PKI to be refused, got: %v", err)
				}
			} else if err != nil {
				t.Fatalf("expected the development PKI to be accepted, got: %v", err)
			}
		})
	}
}

func TestNewCALoader_RemoteMode_NoKeysNeeded(t *testing.T) {
	// Create a temporary CADir with only certs and registrar-signer-v1.key (NO ca-wrpac-v1.key, NO wrprc keys)
	tempCADir := t.TempDir()
	certsDir := tempCADir + "/certs"
	keysDir := tempCADir + "/keys"
	_ = os.MkdirAll(certsDir, 0755)
	_ = os.MkdirAll(keysDir, 0755)

	realCADir := testCADir(t)

	// Copy all certificates
	entries, err := os.ReadDir(realCADir + "/certs")
	if err != nil {
		t.Fatalf("reading real certs: %v", err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(realCADir + "/certs/" + e.Name())
		if err == nil {
			_ = os.WriteFile(certsDir+"/"+e.Name(), data, 0644)
		}
	}

	// Copy ONLY registrar-signer-v1.key
	regKeyData, err := os.ReadFile(realCADir + "/keys/registrar-signer-v1.key")
	if err != nil {
		t.Fatalf("reading registrar-signer-v1.key: %v", err)
	}
	_ = os.WriteFile(keysDir+"/registrar-signer-v1.key", regKeyData, 0600)

	cfg := config.DefaultConfig()
	cfg.Paths.CADir = tempCADir

	// 1. In Local mode: MUST FAIL because ca-wrpac-v1.key, etc. are missing
	cfg.PKISigner.Mode = "local"
	_, err = crypto.NewCALoader(cfg)
	if err == nil {
		t.Fatalf("expected NewCALoader to fail in local mode without keys, but succeeded")
	}

	// 2. In Remote mode: MUST SUCCEED without ca-wrpac-v1.key, wrprc-signer-v2.key, wrprc-statuslist-signer-v1.key
	cfg.PKISigner.Mode = "remote"
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("expected NewCALoader to succeed in remote mode without keys, got error: %v", err)
	}

	if loader.RegisterSigner == nil || loader.RegisterSigner.PrivateKey == nil {
		t.Errorf("expected RegisterSigner to have private key loaded")
	}
	if loader.WRPACCA.PrivateKey != nil {
		t.Errorf("expected WRPACCA.PrivateKey to be nil in remote mode")
	}
	if loader.WRPRCSigner.PrivateKey != nil {
		t.Errorf("expected WRPRCSigner.PrivateKey to be nil in remote mode")
	}
	if loader.WRPRCStatusSigner.PrivateKey != nil {
		t.Errorf("expected WRPRCStatusSigner.PrivateKey to be nil in remote mode")
	}

	// Verify public certificates are kept and valid
	if loader.WRPACCA.Certificate == nil || loader.WRPRCSigner.Certificate == nil || loader.WRPRCStatusSigner.Certificate == nil {
		t.Errorf("expected public certificates to be retained in remote mode")
	}
}
