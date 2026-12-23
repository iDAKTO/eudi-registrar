// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

var repoDataSnapshotBefore string

func init() {
	if abs, err := filepath.Abs("../../data"); err == nil {
		repoDataSnapshotBefore = snapshotDir(abs)
	}
}

func snapshotDir(root string) string {
	var entries []string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		if info.IsDir() {
			entries = append(entries, fmt.Sprintf("D:%s", rel))
			return nil
		}
		data, _ := os.ReadFile(path)
		sum := sha256.Sum256(data)
		entries = append(entries, fmt.Sprintf("F:%s:%d:%d:%x", rel, info.Size(), info.ModTime().UnixNano(), sum[:8]))
		return nil
	})
	sort.Strings(entries)
	return strings.Join(entries, "\n")
}

func TestSeedCertificates_DatesValidityAgainstCA(t *testing.T) {
	// 1. Copy registrar/data/seed into t.TempDir() and seed real certificates with the test PKI
	tempDir := t.TempDir()
	repoDataAbs, err := filepath.Abs("../../data")
	if err != nil {
		t.Fatalf("resolving repo data dir: %v", err)
	}
	targetAbs, err := filepath.Abs(tempDir)
	if err != nil {
		t.Fatalf("resolving temp data dir: %v", err)
	}
	if targetAbs == repoDataAbs || strings.HasPrefix(targetAbs, repoDataAbs+string(filepath.Separator)) {
		t.Fatalf("guard: DataDir (%s) points inside registrar/data (%s)", targetAbs, repoDataAbs)
	}

	seedDir, err := filepath.Abs("../../data/seed")
	if err != nil {
		t.Fatalf("resolving seed dir: %v", err)
	}
	if usersData, err := os.ReadFile(filepath.Join(seedDir, "users.json")); err == nil {
		_ = os.WriteFile(filepath.Join(tempDir, "users.json"), usersData, 0644)
	}
	wrpOutDir := filepath.Join(tempDir, "wrp")
	if err := os.MkdirAll(wrpOutDir, 0755); err != nil {
		t.Fatalf("creating wrp dir: %v", err)
	}
	seedWRPEntries, err := os.ReadDir(filepath.Join(seedDir, "wrp"))
	if err != nil {
		t.Fatalf("reading seed wrp dir: %v", err)
	}
	for _, e := range seedWRPEntries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(seedDir, "wrp", e.Name()))
		if err != nil {
			t.Fatalf("reading seed wrp %s: %v", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(wrpOutDir, e.Name()), raw, 0644); err != nil {
			t.Fatalf("writing temp wrp %s: %v", e.Name(), err)
		}
	}

	caDir := testpki.Dir(t)

	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = tempDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "test-kek-passphrase-32bytes-secret!"

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("NewCALoader: %v", err)
	}
	issSvc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := issuance.SeedRealCertificates(issSvc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates: %v", err)
	}

	// Load CA certificate ca-wrpac-v1.pem from the test PKI
	caCertPath := filepath.Join(caDir, "certs", "ca-wrpac-v1.pem")
	caCertBytes, err := os.ReadFile(caCertPath)
	if err != nil {
		t.Fatalf("reading CA cert %s: %v", caCertPath, err)
	}
	caBlock, _ := pem.Decode(caCertBytes)
	if caBlock == nil {
		t.Fatalf("failed to parse PEM block for CA cert")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatalf("parsing CA certificate: %v", err)
	}
	caNotBefore := caCert.NotBefore

	t.Logf("CA %s NotBefore: %v", caCert.Subject.CommonName, caNotBefore)

	// 2. Inspect all X.509 certificate files in tempDir/certs/*/*/*.crt
	certsDir := filepath.Join(tempDir, "certs")
	certFiles, err := filepath.Glob(filepath.Join(certsDir, "*", "wrpac", "*.crt"))
	if err != nil {
		t.Fatalf("globbing cert files: %v", err)
	}
	if len(certFiles) == 0 {
		t.Fatalf("no cert files found in %s", certsDir)
	}

	for _, certPath := range certFiles {
		raw, err := os.ReadFile(certPath)
		if err != nil {
			t.Errorf("reading cert %s: %v", certPath, err)
			continue
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Errorf("parsing cert %s: %v", certPath, err)
			continue
		}

		if cert.NotBefore.Before(caNotBefore) {
			t.Errorf("Certificate %s notBefore (%v) < CA notBefore (%v)", certPath, cert.NotBefore, caNotBefore)
		}
	}

	// 3. Inspect all WRP JSON in tempDir/wrp/*.json
	wrpDir := filepath.Join(tempDir, "wrp")
	wrpEntries, err := os.ReadDir(wrpDir)
	if err != nil {
		t.Fatalf("reading wrp dir: %v", err)
	}

	for _, entry := range wrpEntries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		wrpPath := filepath.Join(wrpDir, entry.Name())
		data, err := os.ReadFile(wrpPath)
		if err != nil {
			t.Errorf("reading WRP file %s: %v", wrpPath, err)
			continue
		}
		var wrp model.WalletRelyingParty
		if err := json.Unmarshal(data, &wrp); err != nil {
			t.Errorf("unmarshaling WRP %s: %v", wrpPath, err)
			continue
		}

		for _, cert := range wrp.Certificates {
			// issuedAt must be >= CA notBefore
			if cert.IssuedAt.Before(caNotBefore) {
				t.Errorf("WRP %s cert %s issuedAt (%v) < CA notBefore (%v)", wrp.Identifier, cert.ID, cert.IssuedAt, caNotBefore)
			}
			// if revoked, revokedAt >= issuedAt and revokedAt >= CA notBefore
			if cert.RevokedAt != nil {
				if cert.RevokedAt.Before(cert.IssuedAt) {
					t.Errorf("WRP %s cert %s revokedAt (%v) < issuedAt (%v)", wrp.Identifier, cert.ID, *cert.RevokedAt, cert.IssuedAt)
				}
				if cert.RevokedAt.Before(caNotBefore) {
					t.Errorf("WRP %s cert %s revokedAt (%v) < CA notBefore (%v)", wrp.Identifier, cert.ID, *cert.RevokedAt, caNotBefore)
				}
			}
		}
	}

	// 4. Inspect CRL registry and binary CRL in tempDir/crl
	crlRegPath := filepath.Join(tempDir, "crl", "crl_registry.json")
	if regBytes, err := os.ReadFile(crlRegPath); err == nil {
		var reg struct {
			Revoked []struct {
				WRPID     string    `json:"wrpId"`
				SerialHex string    `json:"serialHex"`
				RevokedAt time.Time `json:"revokedAt"`
			} `json:"revoked"`
		}
		if err := json.Unmarshal(regBytes, &reg); err == nil {
			for _, r := range reg.Revoked {
				if r.RevokedAt.Before(caNotBefore) {
					t.Errorf("CRL registry entry %s/%s revokedAt (%v) < CA notBefore (%v)", r.WRPID, r.SerialHex, r.RevokedAt, caNotBefore)
				}
			}
		}
	}

	crlBinPath := filepath.Join(tempDir, "crl", "ca-wrpac.crl")
	if crlBytes, err := os.ReadFile(crlBinPath); err == nil {
		crl, err := x509.ParseRevocationList(crlBytes)
		if err != nil {
			t.Errorf("parsing binary CRL: %v", err)
		} else {
			for _, entry := range crl.RevokedCertificateEntries {
				if entry.RevocationTime.Before(caNotBefore) {
					t.Errorf("Binary CRL serial %x revocationTime (%v) < CA notBefore (%v)", entry.SerialNumber, entry.RevocationTime, caNotBefore)
				}
			}
		}
	}
}

func TestNoWriteToRepoData(t *testing.T) {
	repoDataAbs, err := filepath.Abs("../../data")
	if err != nil {
		t.Fatalf("resolving repo data dir: %v", err)
	}
	after := snapshotDir(repoDataAbs)
	if repoDataSnapshotBefore != after {
		t.Fatalf("registrar/data was modified while the repository package tests ran")
	}
}
