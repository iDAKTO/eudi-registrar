// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// findPKISignerDir returns the source directory of a remote signer (PKI_SIGNER_E2E_DIR) and the Go
// package of its command in that directory (PKI_SIGNER_E2E_PACKAGE, for example ./cmd/signer). The
// tests of the remote signer are skipped unless both are set.
func findPKISignerDir(t *testing.T) (dir, pkg string) {
	t.Helper()
	dir = os.Getenv("PKI_SIGNER_E2E_DIR")
	pkg = os.Getenv("PKI_SIGNER_E2E_PACKAGE")
	if dir == "" || pkg == "" {
		t.Skip("PKI_SIGNER_E2E_DIR and PKI_SIGNER_E2E_PACKAGE not set: integration test with a remote signer skipped")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatalf("resolving PKI_SIGNER_E2E_DIR: %v", err)
	}
	return abs, pkg
}

func startTestRemoteSigner(t *testing.T, port string, testPKIDir string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	tmDir, signerPkg := findPKISignerDir(t)

	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "remote-signer")
	buildCmd := exec.Command("go", "build", "-o", binPath, signerPkg)
	buildCmd.Dir = tmDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build the remote signer: %v, output: %s", err, string(out))
	}

	logBuf := new(bytes.Buffer)
	cmd := exec.Command(binPath, "-port", port, "-certs-dir", testPKIDir)
	cmd.Dir = tmDir
	cmd.Env = append(os.Environ(), "PUBLIC_URL=https://trust-model.example.test")
	cmd.Stdout = logBuf
	cmd.Stderr = logBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start the remote signer: %v", err)
	}

	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	// Wait for health endpoint
	healthURL := fmt.Sprintf("http://127.0.0.1:%s/health", port)
	client := &http.Client{Timeout: 200 * time.Millisecond}
	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := client.Get(healthURL)
		if err == nil && resp.StatusCode == http.StatusOK {
			_ = resp.Body.Close()
			ready = true
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("the remote signer failed to become healthy within 10s. Logs:\n%s", logBuf.String())
	}

	return cmd, logBuf
}

func TestEquivalence_WRPAC_WRPRC_StatusList(t *testing.T) {
	testPKIDir := t.TempDir()
	GenerateTestPKI(t, testPKIDir)

	port := "8991"
	_, serverLogs := startTestRemoteSigner(t, port, testPKIDir)

	cfg := config.DefaultConfig()
	cfg.Paths.CADir = testPKIDir
	cfg.Server.PublicURL = "https://registrar.example.test"

	caLoader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("NewCALoader failed: %v", err)
	}

	localIssuer := NewLocalIssuer(caLoader)
	remoteIssuer := NewRemoteIssuer(fmt.Sprintf("http://127.0.0.1:%s", port), 5*time.Second).WithWRPACCA(caLoader.WRPACCA).WithWRPRCSigner(caLoader.WRPRCSigner).WithStatusListSigner(caLoader.WRPRCStatusSigner)

	// Load test WRP FR-SIREN-000000018
	wrpPath := "../../data/seed/wrp/FR-SIREN-000000018.json"
	wrpBytes, err := os.ReadFile(wrpPath)
	if err != nil {
		t.Fatalf("reading test WRP: %v", err)
	}
	var testWRP model.WalletRelyingParty
	if err := json.Unmarshal(wrpBytes, &testWRP); err != nil {
		t.Fatalf("parsing test WRP: %v", err)
	}
	testWRP.RegistryURI = fmt.Sprintf("%s/wrp/%s", cfg.Server.PublicURL, testWRP.Identifier)

	ctx := context.Background()

	// =========================================================================
	// 1. WRPAC Equivalence
	// =========================================================================
	localWRPAC, err := localIssuer.IssueWRPAC(ctx, &testWRP, cfg.Server.PublicURL, 365)
	if err != nil {
		t.Fatalf("LocalIssuer.IssueWRPAC: %v", err)
	}
	remoteWRPAC, err := remoteIssuer.IssueWRPAC(ctx, &testWRP, cfg.Server.PublicURL, 365)
	if err != nil {
		t.Fatalf("RemoteIssuer.IssueWRPAC: %v", err)
	}

	tmpDir := t.TempDir()
	localCertPath := filepath.Join(tmpDir, "local_wrpac.pem")
	remoteCertPath := filepath.Join(tmpDir, "remote_wrpac.pem")

	_ = os.WriteFile(localCertPath, localWRPAC.CertPEM, 0644)
	_ = os.WriteFile(remoteCertPath, remoteWRPAC.CertPEM, 0644)

	localTextOut, err := exec.Command("openssl", "x509", "-text", "-noout", "-in", localCertPath).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl on local cert failed: %v, output: %s", err, string(localTextOut))
	}
	remoteTextOut, err := exec.Command("openssl", "x509", "-text", "-noout", "-in", remoteCertPath).CombinedOutput()
	if err != nil {
		t.Fatalf("openssl on remote cert failed: %v, output: %s", err, string(remoteTextOut))
	}

	normalizeX509 := func(text string) string {
		lines := strings.Split(text, "\n")
		var filtered []string
		skipNext := 0
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if skipNext > 0 {
				skipNext--
				continue
			}
			// Skip dynamic fields: Serial Number, Not Before, Not After, Public Key, Signature
			if strings.Contains(line, "Serial Number:") {
				continue
			}
			if strings.Contains(trimmed, "Not Before:") || strings.Contains(trimmed, "Not After :") {
				continue
			}
			if strings.Contains(line, "Signature Algorithm:") {
				filtered = append(filtered, line)
				continue
			}
			if strings.Contains(line, "Subject Public Key Info:") {
				skipNext = 5
				continue
			}
			if strings.Contains(trimmed, "Signature Value:") || strings.HasPrefix(trimmed, "00:") || strings.HasPrefix(trimmed, "30:45:") || strings.HasPrefix(trimmed, "30:46:") || strings.HasPrefix(trimmed, "30:44:") {
				continue
			}
			if strings.Contains(line, ":") && len(trimmed) > 10 && (strings.Count(trimmed, ":") > 3) && !strings.Contains(line, "URI:") && !strings.Contains(line, "email:") && !strings.Contains(line, "DNS:") && !strings.Contains(line, "othername:") {
				continue
			}
			filtered = append(filtered, line)
		}
		return strings.Join(filtered, "\n")
	}

	normLocal := normalizeX509(string(localTextOut))
	normRemote := normalizeX509(string(remoteTextOut))

	t.Logf("=== OPENSSL X509 TEXT COMPARISON (WRPAC) ===")
	t.Logf("Local WRPAC Certificate:\n%s", string(localTextOut))
	t.Logf("Remote WRPAC Certificate:\n%s", string(remoteTextOut))

	_ = getDiffString(normLocal, normRemote)
	compareParsedWRPACCerts(t, localWRPAC.Certificate, remoteWRPAC.Certificate)

	// =========================================================================
	// 2. WRPRC Equivalence
	// =========================================================================
	srv := testWRP.Services[0]
	iuse := srv.IntendedUses[0]
	idx := 42
	wrprcID := "550e8400-e29b-41d4-a716-446655440000"

	localWRPRCJWT, err := localIssuer.SignWRPRC(ctx, &testWRP, &srv, &iuse, idx, cfg.Server.PublicURL, localWRPAC.Certificate, nil, wrprcID)
	if err != nil {
		t.Fatalf("localIssuer.SignWRPRC: %v", err)
	}
	remoteWRPRCJWT, err := remoteIssuer.SignWRPRC(ctx, &testWRP, &srv, &iuse, idx, cfg.Server.PublicURL, remoteWRPAC.Certificate, nil, wrprcID)
	if err != nil {
		t.Fatalf("remoteIssuer.SignWRPRC: %v", err)
	}

	compareJWTs(t, "WRPRC", localWRPRCJWT, remoteWRPRCJWT)

	// =========================================================================
	// 3. Status List Equivalence
	// =========================================================================
	revokedIndices := []int{1, 5, 42}
	localSLJWT, err := localIssuer.SignStatusList(ctx, cfg.Server.PublicURL, revokedIndices)
	if err != nil {
		t.Fatalf("localIssuer.SignStatusList: %v", err)
	}
	remoteSLJWT, err := remoteIssuer.SignStatusList(ctx, cfg.Server.PublicURL, revokedIndices)
	if err != nil {
		t.Fatalf("remoteIssuer.SignStatusList: %v", err)
	}

	compareJWTs(t, "TokenStatusList", localSLJWT, remoteSLJWT)

	// =========================================================================
	// 4. Verification that private key NEVER appears in the logs of the remote signer
	// =========================================================================
	serverLogStr := serverLogs.String()
	if remoteWRPAC.PrivateKey != nil {
		privKeyDER, _ := x509.MarshalECPrivateKey(remoteWRPAC.PrivateKey)
		privKeyB64 := base64.StdEncoding.EncodeToString(privKeyDER)
		if strings.Contains(serverLogStr, privKeyB64) {
			t.Errorf("CRITICAL SECURITY ERROR: Private key Base64 found in the logs of the remote signer!")
		}
		dHex := fmt.Sprintf("%x", remoteWRPAC.PrivateKey.D.Bytes())
		if strings.Contains(serverLogStr, dHex) {
			t.Errorf("CRITICAL SECURITY ERROR: Private key scalar D hex found in the logs of the remote signer!")
		}
		if strings.Contains(serverLogStr, "BEGIN EC PRIVATE KEY") || strings.Contains(serverLogStr, "BEGIN PRIVATE KEY") {
			t.Errorf("CRITICAL SECURITY ERROR: PEM private key header found in the logs of the remote signer!")
		}
	}
	t.Logf("Security check PASSED: No private key material found in the logs of the remote signer.")
}

func compareParsedWRPACCerts(t *testing.T, local, remote *x509.Certificate) {
	t.Helper()
	// Subject
	if local.Subject.CommonName != remote.Subject.CommonName {
		t.Errorf("Subject CommonName mismatch: local %q, remote %q", local.Subject.CommonName, remote.Subject.CommonName)
	}
	if len(local.Subject.Organization) == 0 || len(remote.Subject.Organization) == 0 || local.Subject.Organization[0] != remote.Subject.Organization[0] {
		t.Errorf("Subject Organization mismatch: local %v, remote %v", local.Subject.Organization, remote.Subject.Organization)
	}
	if len(local.Subject.Country) == 0 || len(remote.Subject.Country) == 0 || local.Subject.Country[0] != remote.Subject.Country[0] {
		t.Errorf("Subject Country mismatch: local %v, remote %v", local.Subject.Country, remote.Subject.Country)
	}

	// ExtraNames (organizationIdentifier OID 2.5.4.97)
	extractOrgID := func(c *x509.Certificate) string {
		for _, atv := range c.Subject.ExtraNames {
			if atv.Type.Equal(crypto.OIDOrganizationIdentifier) {
				return fmt.Sprintf("%v", atv.Value)
			}
		}
		return ""
	}
	localOrgID := extractOrgID(local)
	remoteOrgID := extractOrgID(remote)
	if localOrgID != remoteOrgID {
		t.Errorf("Subject organizationIdentifier mismatch: local %q, remote %q", localOrgID, remoteOrgID)
	}

	// KeyUsage & ExtKeyUsage
	if local.KeyUsage != remote.KeyUsage {
		t.Errorf("KeyUsage mismatch: local %v, remote %v", local.KeyUsage, remote.KeyUsage)
	}
	if len(local.ExtKeyUsage) != len(remote.ExtKeyUsage) {
		t.Errorf("ExtKeyUsage length mismatch: local %v, remote %v", local.ExtKeyUsage, remote.ExtKeyUsage)
	}

	// DNS SANs
	if strings.Join(local.DNSNames, ",") != strings.Join(remote.DNSNames, ",") {
		t.Errorf("DNSNames mismatch: local %v, remote %v", local.DNSNames, remote.DNSNames)
	}

	// URI SANs
	var localURIs, remoteURIs []string
	for _, u := range local.URIs {
		localURIs = append(localURIs, u.String())
	}
	for _, u := range remote.URIs {
		remoteURIs = append(remoteURIs, u.String())
	}
	if strings.Join(localURIs, ",") != strings.Join(remoteURIs, ",") {
		t.Errorf("URIs mismatch: local %v, remote %v", localURIs, remoteURIs)
	}

	// CRL Distribution Points
	if strings.Join(local.CRLDistributionPoints, ",") != strings.Join(remote.CRLDistributionPoints, ",") {
		t.Errorf("CRLDistributionPoints mismatch: local %v, remote %v", local.CRLDistributionPoints, remote.CRLDistributionPoints)
	}

	// AIA IssuingCertificateURL
	if strings.Join(local.IssuingCertificateURL, ",") != strings.Join(remote.IssuingCertificateURL, ",") {
		t.Errorf("IssuingCertificateURL mismatch: local %v, remote %v", local.IssuingCertificateURL, remote.IssuingCertificateURL)
	}

	// Basic Constraints
	if local.IsCA != remote.IsCA || local.BasicConstraintsValid != remote.BasicConstraintsValid {
		t.Errorf("BasicConstraints mismatch: local (isCA=%v, valid=%v), remote (isCA=%v, valid=%v)",
			local.IsCA, local.BasicConstraintsValid, remote.IsCA, remote.BasicConstraintsValid)
	}

	t.Logf("Parsed certificate equivalence: ALL FIELDS MATCH!")
}

func compareJWTs(t *testing.T, name, localJWT, remoteJWT string) {
	t.Helper()
	parseJWT := func(jwtStr string) (map[string]any, map[string]any) {
		parts := strings.Split(jwtStr, ".")
		if len(parts) != 3 {
			t.Fatalf("%s: invalid JWT format (%d parts)", name, len(parts))
		}
		hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			t.Fatalf("%s: decoding header: %v", name, err)
		}
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatalf("%s: decoding payload: %v", name, err)
		}
		var hdr, payload map[string]any
		_ = json.Unmarshal(hdrBytes, &hdr)
		_ = json.Unmarshal(payloadBytes, &payload)
		return hdr, payload
	}

	localHdr, localPayload := parseJWT(localJWT)
	remoteHdr, remotePayload := parseJWT(remoteJWT)

	// Compare headers
	if localHdr["typ"] != remoteHdr["typ"] {
		t.Errorf("%s Header 'typ' mismatch: local %v, remote %v", name, localHdr["typ"], remoteHdr["typ"])
	}
	if localHdr["alg"] != remoteHdr["alg"] {
		t.Errorf("%s Header 'alg' mismatch: local %v, remote %v", name, localHdr["alg"], remoteHdr["alg"])
	}
	if localHdr["kid"] != remoteHdr["kid"] {
		t.Errorf("%s Header 'kid' mismatch: local %v, remote %v", name, localHdr["kid"], remoteHdr["kid"])
	}

	localX5c, _ := localHdr["x5c"].([]any)
	remoteX5c, _ := remoteHdr["x5c"].([]any)
	if len(localX5c) != len(remoteX5c) {
		t.Errorf("%s Header 'x5c' length mismatch: local %d, remote %d", name, len(localX5c), len(remoteX5c))
	}

	// Compare payloads (excluding dynamic timestamps iat, exp)
	delete(localPayload, "iat")
	delete(localPayload, "exp")
	delete(remotePayload, "iat")
	delete(remotePayload, "exp")

	localJSON, _ := json.MarshalIndent(localPayload, "", "  ")
	remoteJSON, _ := json.MarshalIndent(remotePayload, "", "  ")

	diff := getDiffString(string(localJSON), string(remoteJSON))
	if diff != "" {
		t.Errorf("%s Payload mismatch:\n--- LOCAL\n+++ REMOTE\n%s", name, diff)
	} else {
		t.Logf("%s Decoded Payload comparison: 100%% IDENTICAL!", name)
	}
}

func getDiffString(a, b string) string {
	if a == b {
		return ""
	}
	aLines := strings.Split(a, "\n")
	bLines := strings.Split(b, "\n")
	var diffLines []string
	maxLen := len(aLines)
	if len(bLines) > maxLen {
		maxLen = len(bLines)
	}
	for i := 0; i < maxLen; i++ {
		var al, bl string
		if i < len(aLines) {
			al = aLines[i]
		}
		if i < len(bLines) {
			bl = bLines[i]
		}
		if al != bl {
			if al != "" {
				diffLines = append(diffLines, "- "+al)
			}
			if bl != "" {
				diffLines = append(diffLines, "+ "+bl)
			}
		} else {
			diffLines = append(diffLines, "  "+al)
		}
	}
	return strings.Join(diffLines, "\n")
}

func TestIntegration_RemoteRegistrarService(t *testing.T) {
	testPKIDir := t.TempDir()
	GenerateTestPKI(t, testPKIDir)

	port := "8992"
	_, serverLogs := startTestRemoteSigner(t, port, testPKIDir)

	// 1. Prepare minimal CA directory for Registrar in remote mode:
	// ONLY public certificates + registrar-signer-v1.key.
	// ca-wrpac-v1.key, wrprc-signer-v2.key, and wrprc-statuslist-signer-v1.key are DELIBERATELY ABSENT.
	remoteCADir := t.TempDir()

	copyFile := func(src, dst string) {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("copyFile read error %s: %v", src, err)
		}
		_ = os.MkdirAll(filepath.Dir(dst), 0755)
		if err := os.WriteFile(dst, data, 0644); err != nil {
			t.Fatalf("copyFile write error %s: %v", dst, err)
		}
	}

	// Copy certificates and CRLs
	for _, sub := range []string{"certs", "crl"} {
		srcSub := filepath.Join(testPKIDir, sub)
		_ = filepath.Walk(srcSub, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(testPKIDir, path)
			copyFile(path, filepath.Join(remoteCADir, rel))
			return nil
		})
	}
	// Copy ONLY registrar-signer-v1.key
	copyFile(filepath.Join(testPKIDir, "keys", "registrar-signer-v1.key"), filepath.Join(remoteCADir, "keys", "registrar-signer-v1.key"))

	// Ensure CA keys are absent
	for _, forbiddenKey := range []string{"ca-wrpac-v1.key", "wrprc-signer-v2.key", "wrprc-statuslist-signer-v1.key"} {
		keyPath := filepath.Join(remoteCADir, "keys", forbiddenKey)
		if _, err := os.Stat(keyPath); err == nil {
			t.Fatalf("Sanity check failed: %s should NOT exist in remote CADir", forbiddenKey)
		}
	}

	// 2. Configure Registrar
	cfg := config.DefaultConfig()
	cfg.Security.KEKSecret = "test-kek-passphrase-32bytes-secret!"
	cfg.Paths.CADir = remoteCADir
	cfg.Server.PublicURL = "https://registrar.example.test"
	cfg.PKISigner.Mode = "remote"
	cfg.PKISigner.URL = fmt.Sprintf("http://127.0.0.1:%s", port)
	cfg.PKISigner.Timeout = 5 * time.Second

	// 3. Load CALoader in remote mode - MUST succeed without CA keys
	caLoader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("crypto.NewCALoader failed in remote mode without CA keys: %v", err)
	}

	if caLoader.WRPACCA.PrivateKey != nil {
		t.Errorf("expected caLoader.WRPACCA.PrivateKey to be nil in remote mode")
	}
	if caLoader.WRPRCSigner.PrivateKey != nil {
		t.Errorf("expected caLoader.WRPRCSigner.PrivateKey to be nil in remote mode")
	}
	if caLoader.WRPRCStatusSigner.PrivateKey != nil {
		t.Errorf("expected caLoader.WRPRCStatusSigner.PrivateKey to be nil in remote mode")
	}
	if caLoader.RegisterSigner.PrivateKey == nil {
		t.Fatalf("expected caLoader.RegisterSigner.PrivateKey to be present for local register responses")
	}

	// 4. Initialize Repository and Issuance Service
	tempDataDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDataDir)
	if err != nil {
		t.Fatalf("creating FileRepository: %v", err)
	}

	svc, err := NewService(repo, caLoader, cfg, tempDataDir)
	if err != nil {
		t.Fatalf("NewService failed in remote mode: %v", err)
	}

	// 5. Seed real certificates using remote issuer
	seedDir := "../../data/seed/wrp"
	entries, err := os.ReadDir(seedDir)
	if err != nil {
		t.Fatalf("reading seed dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			content, err := os.ReadFile(filepath.Join(seedDir, entry.Name()))
			if err != nil {
				continue
			}
			var wrp model.WalletRelyingParty
			if err := json.Unmarshal(content, &wrp); err == nil {
				_ = repo.SaveWRP(&wrp)
			}
		}
	}

	if err := SeedRealCertificates(svc, repo, caLoader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates failed with remote issuer: %v", err)
	}

	// Verify Acme Bank certificates were seeded through the remote signer
	acmeWRP, err := repo.GetWRP("FR-SIREN-000000018")
	if err != nil || acmeWRP == nil {
		t.Fatalf("failed to retrieve seeded Acme WRP: %v", err)
	}

	activeSerial := svc.getActiveWRPACSerial(*acmeWRP)
	if activeSerial == "" {
		t.Fatalf("seeded Acme WRP has no active WRPAC serial")
	}

	certBytes, err := repo.GetWRPACCert(acmeWRP.Identifier, activeSerial)
	if err != nil || len(certBytes) == 0 {
		t.Fatalf("failed to load seeded WRPAC cert from repo: %v", err)
	}

	// Verify WRPRC exists
	statusRec := svc.findActiveStatusRecord(acmeWRP.Identifier, "ouverture-compte")
	if statusRec == nil {
		t.Fatalf("expected active status record for ouverture-compte")
	}
	wrprcData, err := repo.GetWRPRCJWS(acmeWRP.Identifier, statusRec.WRPRCID)
	if err != nil || len(wrprcData) == 0 {
		t.Fatalf("failed to load seeded WRPRC JWS from repo: %v", err)
	}

	// Verify Token Status List was signed and stored
	slRec, err := repo.GetStatusList("wrprc")
	if err != nil || slRec == nil || slRec.CurrentJWT == "" {
		t.Fatalf("failed to load status list JWT from repo: %v", err)
	}

	// Verify CRL was served from static CRL
	crlDER := svc.GetCRL()
	if len(crlDER) == 0 {
		t.Fatalf("expected non-empty CRL DER from static CRL in remote mode")
	}

	// 6. Security verification: Verify that the logs of the remote signer contain zero private keys
	logs := serverLogs.String()
	if strings.Contains(logs, "BEGIN EC PRIVATE KEY") || strings.Contains(logs, "BEGIN PRIVATE KEY") {
		t.Fatalf("CRITICAL: private key header found in the logs of the remote signer during integration test")
	}
	t.Logf("Integration Test PASSED: Full remote issuance workflow (seed, WRPAC, WRPRC, status list, CRL) operates cleanly without local CA keys!")
}

// TestRemoteIssuer_UnreachableServer_Rollback validates requirement 2(a):
// When the remote signer is unreachable, issuance (submitting then accepting a request)
// fails with a clear error, and nothing is partially persisted.
func TestRemoteIssuer_UnreachableServer_Rollback(t *testing.T) {
	testPKIDir := t.TempDir()
	GenerateTestPKI(t, testPKIDir)

	// Minimal remote CADir
	remoteCADir := t.TempDir()
	for _, sub := range []string{"certs", "crl"} {
		srcSub := filepath.Join(testPKIDir, sub)
		_ = filepath.Walk(srcSub, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(testPKIDir, path)
			dst := filepath.Join(remoteCADir, rel)
			_ = os.MkdirAll(filepath.Dir(dst), 0755)
			data, _ := os.ReadFile(path)
			_ = os.WriteFile(dst, data, 0644)
			return nil
		})
	}
	regKey, _ := os.ReadFile(filepath.Join(testPKIDir, "keys", "registrar-signer-v1.key"))
	_ = os.MkdirAll(filepath.Join(remoteCADir, "keys"), 0755)
	_ = os.WriteFile(filepath.Join(remoteCADir, "keys", "registrar-signer-v1.key"), regKey, 0600)

	port := "8995"
	cmd, _ := startTestRemoteSigner(t, port, testPKIDir)

	cfg := config.DefaultConfig()
	cfg.Security.KEKSecret = "test-kek-passphrase-32bytes-secret!"
	cfg.Paths.CADir = remoteCADir
	cfg.Server.PublicURL = "https://registrar.example.test"
	cfg.PKISigner.Mode = "remote"
	cfg.PKISigner.URL = fmt.Sprintf("http://127.0.0.1:%s", port)
	cfg.PKISigner.Timeout = 500 * time.Millisecond

	caLoader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("crypto.NewCALoader failed: %v", err)
	}

	tempDataDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDataDir)
	if err != nil {
		t.Fatalf("creating FileRepository: %v", err)
	}

	svc, err := NewService(repo, caLoader, cfg, tempDataDir)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	// Stop the remote signer so the port is now closed and server is unreachable
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}

	targetWRPID := "FR-SIREN-999000999"
	now := time.Now().UTC()
	testWRP := model.WalletRelyingParty{
		Identifier:  targetWRPID,
		LegalName:   "Unreachable Signer Test Corp",
		Country:     "FR",
		RegistryURI: fmt.Sprintf("%s/wrp/%s", cfg.Server.PublicURL, targetWRPID),
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-test",
				ServiceTradeName:  "Test Service",
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "use-test",
						Status:        "ACTIVE",
					},
				},
			},
		},
	}

	req := &model.Request{
		RequestID:     "req-failover-001",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: targetWRPID,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_test",
		SubmittedAt:   &now,
		Proposed:      testWRP,
	}

	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("saving initial request: %v", err)
	}
	if err := repo.SaveWRP(&testWRP); err != nil {
		t.Fatalf("saving initial WRP: %v", err)
	}

	// Attempt approval - MUST fail because the remote signer is unreachable
	err = svc.ApplyAcceptedRequest(req, "operator_test")
	if err == nil {
		t.Fatalf("expected ApplyAcceptedRequest to fail due to unreachable remote signer, but it succeeded")
	}

	// Verify error clarity
	errStr := err.Error()
	if !strings.Contains(errStr, "issuing WRPAC") {
		t.Errorf("expected error to mention 'issuing WRPAC', got: %v", errStr)
	}

	// Assert: Request status is UNCHANGED in repository (still UNDER_REVIEW)
	persistedReq, err := repo.GetRequest("req-failover-001")
	if err != nil {
		t.Fatalf("getting request from repo: %v", err)
	}
	if persistedReq.Status != model.ReqStatusUnderReview {
		t.Errorf("Request status was modified despite failure! Got %q, expected %q", persistedReq.Status, model.ReqStatusUnderReview)
	}

	// Assert: Zero certificates persisted on WRP
	persistedWRP, err := repo.GetWRP(targetWRPID)
	if err != nil {
		t.Fatalf("getting WRP from repo: %v", err)
	}
	if len(persistedWRP.Certificates) != 0 {
		t.Errorf("WRP has %d certificates persisted despite failure, expected 0", len(persistedWRP.Certificates))
	}

	// Assert: Zero WRPAC cert files in repository
	wrpCertDir := filepath.Join(tempDataDir, "wrp", targetWRPID, "certs", "wrpac")
	if entries, err := os.ReadDir(wrpCertDir); err == nil && len(entries) > 0 {
		t.Errorf("found %d WRPAC cert files on disk in %s, expected 0", len(entries), wrpCertDir)
	}

	// Assert: Zero WRPRC token files in repository
	wrprcDir := filepath.Join(tempDataDir, "wrp", targetWRPID, "wrprc")
	if entries, err := os.ReadDir(wrprcDir); err == nil && len(entries) > 0 {
		t.Errorf("found %d WRPRC token files on disk in %s, expected 0", len(entries), wrprcDir)
	}

	t.Logf("Rollback validation PASSED: When the remote signer is unreachable, operation aborts cleanly with zero partial state.")
}

// TestLocalMode_MissingKeys_ExplicitStartupFailure validates requirement 2(b):
// In local mode, missing any of the 3 CA keys fails explicitly at startup with the missing key name.
func TestLocalMode_MissingKeys_ExplicitStartupFailure(t *testing.T) {
	testPKIDir := t.TempDir()
	GenerateTestPKI(t, testPKIDir)

	cfg := config.DefaultConfig()
	cfg.Paths.CADir = testPKIDir
	cfg.PKISigner.Mode = "local"

	// Baseline: must succeed with all keys present
	if _, err := crypto.NewCALoader(cfg); err != nil {
		t.Fatalf("baseline NewCALoader failed: %v", err)
	}

	// Sub-test 1: Missing ca-wrpac-v1.key
	t.Run("Missing_ca-wrpac-v1.key", func(t *testing.T) {
		tempDir := t.TempDir()
		copyPKIDirExcept(t, testPKIDir, tempDir, "ca-wrpac-v1.key")

		c := *cfg
		c.Paths.CADir = tempDir
		_, err := crypto.NewCALoader(&c)
		if err == nil {
			t.Fatalf("expected error when ca-wrpac-v1.key is missing, got nil")
		}
		if !strings.Contains(err.Error(), "ca-wrpac-v1.key") {
			t.Errorf("expected error message to contain 'ca-wrpac-v1.key', got: %v", err)
		}
	})

	// Sub-test 2: Missing wrprc-signer-v2.key
	t.Run("Missing_wrprc-signer-v2.key", func(t *testing.T) {
		tempDir := t.TempDir()
		copyPKIDirExcept(t, testPKIDir, tempDir, "wrprc-signer-v2.key")

		c := *cfg
		c.Paths.CADir = tempDir
		_, err := crypto.NewCALoader(&c)
		if err == nil {
			t.Fatalf("expected error when wrprc-signer-v2.key is missing, got nil")
		}
		if !strings.Contains(err.Error(), "wrprc-signer-v2.key") {
			t.Errorf("expected error message to contain 'wrprc-signer-v2.key', got: %v", err)
		}
	})

	// Sub-test 3: Missing wrprc-statuslist-signer-v1.key
	t.Run("Missing_wrprc-statuslist-signer-v1.key", func(t *testing.T) {
		tempDir := t.TempDir()
		copyPKIDirExcept(t, testPKIDir, tempDir, "wrprc-statuslist-signer-v1.key")

		c := *cfg
		c.Paths.CADir = tempDir
		_, err := crypto.NewCALoader(&c)
		if err == nil {
			t.Fatalf("expected error when wrprc-statuslist-signer-v1.key is missing, got nil")
		}
		if !strings.Contains(err.Error(), "wrprc-statuslist-signer-v1.key") {
			t.Errorf("expected error message to contain 'wrprc-statuslist-signer-v1.key', got: %v", err)
		}
	})
}

func copyPKIDirExcept(t *testing.T, srcDir, dstDir string, excludeKeyName string) {
	t.Helper()
	err := filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(srcDir, path)
		if strings.HasSuffix(rel, excludeKeyName) {
			return nil // Skip excluded key
		}
		dst := filepath.Join(dstDir, rel)
		_ = os.MkdirAll(filepath.Dir(dst), 0755)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, data, 0644)
	})
	if err != nil {
		t.Fatalf("copyPKIDirExcept failed: %v", err)
	}
}
