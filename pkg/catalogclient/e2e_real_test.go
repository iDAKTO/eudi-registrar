// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

//go:build catalog_e2e

package catalogclient_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
	"eudi-registrar/pkg/workflow"
)

var testCatalogURL string

func TestMain(m *testing.M) {
	// If CATALOG_E2E_URL is set in environment, use it directly (e.g. deployed instance)
	if envURL := os.Getenv("CATALOG_E2E_URL"); envURL != "" {
		testCatalogURL = strings.TrimRight(envURL, "/")
		os.Exit(m.Run())
	}

	// Otherwise, start a temporary server process from the catalogue sources (CATALOG_E2E_DIR)
	catDir := findCatalogueDir()
	if catDir == "" {
		fmt.Fprintf(os.Stderr, "FATAL: set CATALOG_E2E_URL (running catalogue) or CATALOG_E2E_DIR (catalogue sources)\n")
		os.Exit(1)
	}

	freePort, err := getFreePort()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: finding free TCP port: %v\n", err)
		os.Exit(1)
	}

	// Build temporary binary for fast startup
	tmpBin := filepath.Join(os.TempDir(), fmt.Sprintf("e2e-catalogue-%d", time.Now().UnixNano()))
	buildCmd := exec.Command("go", "build", "-o", tmpBin, "./cmd/server")
	buildCmd.Dir = catDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: building catalogue binary: %v\nOutput: %s\n", err, string(out))
		os.Exit(1)
	}
	defer os.Remove(tmpBin)

	cmd := exec.Command(
		tmpBin,
		"-port", fmt.Sprintf("%d", freePort),
		"-data", filepath.Join(catDir, "data"),
		"-openapi", filepath.Join(catDir, "openapi.yaml"),
		"-templates", filepath.Join(catDir, "web", "templates"),
		"-static", filepath.Join(catDir, "web", "static"),
	)
	cmd.Dir = catDir

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: starting catalogue binary: %v\n", err)
		os.Exit(1)
	}

	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	testCatalogURL = fmt.Sprintf("http://127.0.0.1:%d", freePort)

	// Wait for /api/v1/catalog/version
	ready := false
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(testCatalogURL + "/api/v1/catalog/version")
		if err == nil && resp.StatusCode == http.StatusOK {
			_ = resp.Body.Close()
			ready = true
			break
		}
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		time.Sleep(100 * time.Millisecond)
	}

	if !ready {
		fmt.Fprintf(os.Stderr, "FATAL: catalogue did not become ready on %s within 15 seconds\n", testCatalogURL)
		_ = cmd.Process.Kill()
		os.Exit(1)
	}

	code := m.Run()
	os.Exit(code)
}

// findCatalogueDir returns the source directory of the attestation catalogue
// (CATALOG_E2E_DIR), or "" when it is not set.
func findCatalogueDir() string {
	dir := os.Getenv("CATALOG_E2E_DIR")
	if dir == "" {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	return abs
}

func getFreePort() (int, error) {
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func getE2ECatalogClient(t *testing.T) *catalogclient.Client {
	t.Helper()
	c, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: testCatalogURL,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("failed to create catalog client for %s: %v", testCatalogURL, err)
	}
	return c
}

func baseRegisteredWRP(publicURL string) *model.WalletRelyingParty {
	return &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Demo EUDI Bank SA",
		TradeName:  "Demo Bank",
		Country:    "FR",
		URL:        "https://www.banquedemo.example",
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000018"},
			{Type: "VAT", Value: "FR000000018"},
		},
		Contact: &model.ElectronicAddress{
			Email: "contact@banquedemo.example",
			URI:   "https://www.banquedemo.example/contact",
		},
		RegistryURI: publicURL + "/wrp/FR-SIREN-000000018",
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-01",
				ServiceTradeName:  "Ouverture de compte",
				Entitlements:      []string{"Service_Provider"},
				SupportURI:        "https://www.banquedemo.example/support",
			},
		},
		Status:       model.WRPStatusRegistered,
		RegisteredAt: time.Now().Add(-10 * 24 * time.Hour),
		UpdatedAt:    time.Now().Add(-10 * 24 * time.Hour),
		Version:      1,
	}
}

func getCALoader(t *testing.T) *crypto.CALoader {
	t.Helper()
	caDir := testpki.Dir(t)

	cfg := &config.Config{
		Paths: config.PathsConfig{
			CADir: caDir,
		},
		PKI: config.PKIConfig{
			RegisterSignerName:   "registrar-signer-v1",
			WRPACCAName:          "ca-wrpac-v1",
			WRPRCSignerName:      "wrprc-signer-v2",
			StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
	}

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("failed to initialize CALoader: %v", err)
	}
	return loader
}

func decodeWRPRCPayload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 parts in JWS token, got %d", len(parts))
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decoding JWS payload: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("unmarshalling JWS payload: %v", err)
	}
	return payload
}

// Scenario 1: PID mdoc eu.europa.ec.eudi.pid.1, valid claims -> accepted, WRPRC issued with the path as an array
func TestCatalogE2E_Scenario1_PID_Mdoc_Valid(t *testing.T) {
	client := getE2ECatalogClient(t)
	loader := getCALoader(t)
	publicURL := "https://registrar.example.org"

	regWRP := baseRegisteredWRP(publicURL)
	propWRP := baseRegisteredWRP(publicURL)

	cred := model.Credential{
		Format: "mso_mdoc",
		Type:   "eu.europa.ec.eudi.pid.1",
		Claims: []model.Claim{
			{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name"}},
			{Path: []any{"eu.europa.ec.eudi.pid.1", "given_name"}},
		},
	}

	propWRP.Services[0].IntendedUses = []model.IntendedUse{
		{
			IntendedUseID: "iuse-pid-mdoc-01",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "mdoc identity verification"}},
			PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
			Credentials:   []model.Credential{cred},
			Status:        "ACTIVE",
		},
	}

	idGen := func() string { return fmt.Sprintf("req-s1-%d", time.Now().UnixNano()) }

	appliedReq, pendingReq, resultingWRP, err := workflow.ProcessSubmission(
		regWRP,
		propWRP,
		"operator-alice",
		nil,
		idGen,
		workflow.WithCatalogValidator(client),
	)
	if err != nil {
		t.Fatalf("unexpected workflow error: %v", err)
	}
	if pendingReq != nil {
		t.Fatalf("expected request to be accepted immediately, got pending status: %s (reason: %s)", pendingReq.Status, pendingReq.Decision.Reason)
	}
	if appliedReq == nil || resultingWRP == nil {
		t.Fatal("expected appliedReq and resultingWRP to be non-nil")
	}

	resultingIuse := resultingWRP.Services[0].IntendedUses[0]
	if resultingIuse.CatalogVersion == "" {
		t.Error("expected non-empty CatalogVersion on resulting IntendedUse")
	}

	// Issue WRPAC and WRPRC
	wrpacRes, err := crypto.IssueWRPAC(loader.WRPACCA, resultingWRP, publicURL, 365)
	if err != nil {
		t.Fatalf("failed to issue WRPAC: %v", err)
	}

	wrprcJWT, err := crypto.IssueWRPRC(
		loader.WRPRCSigner,
		resultingWRP,
		&resultingWRP.Services[0],
		&resultingIuse,
		0,
		publicURL,
		wrpacRes.Certificate,
		nil,
		"wrprc-s1-cert",
	)
	if err != nil {
		t.Fatalf("failed to issue WRPRC: %v", err)
	}

	payload := decodeWRPRCPayload(t, wrprcJWT)
	credsRaw, ok := payload["credentials"].([]any)
	if !ok || len(credsRaw) != 1 {
		t.Fatalf("expected 1 credential in WRPRC payload, got: %+v", payload["credentials"])
	}
	cred0 := credsRaw[0].(map[string]any)

	// Check format and meta
	if cred0["format"] != "mso_mdoc" {
		t.Errorf("expected format mso_mdoc, got %v", cred0["format"])
	}
	meta, ok := cred0["meta"].(map[string]any)
	if !ok || meta["doctype_value"] != "eu.europa.ec.eudi.pid.1" {
		t.Errorf("expected meta.doctype_value 'eu.europa.ec.eudi.pid.1', got: %+v", cred0["meta"])
	}

	// Check claims paths are preserved as JSON arrays
	claimsRaw, ok := cred0["claims"].([]any)
	if !ok || len(claimsRaw) != 2 {
		t.Fatalf("expected 2 claims in WRPRC, got: %+v", cred0["claims"])
	}
	c0 := claimsRaw[0].(map[string]any)
	expectedP0 := []any{"eu.europa.ec.eudi.pid.1", "family_name"}
	if !reflect.DeepEqual(c0["path"], expectedP0) {
		t.Errorf("expected claim 0 path %v, got %v", expectedP0, c0["path"])
	}
	c1 := claimsRaw[1].(map[string]any)
	expectedP1 := []any{"eu.europa.ec.eudi.pid.1", "given_name"}
	if !reflect.DeepEqual(c1["path"], expectedP1) {
		t.Errorf("expected claim 1 path %v, got %v", expectedP1, c1["path"])
	}
	t.Logf("✓ Scenario 1: PID mdoc accepted, catalog version %s, WRPRC issued with array paths", resultingIuse.CatalogVersion)
}

// Scenario 2: unknown claim (e.g. ["eu.europa.ec.eudi.pid.1", "nope"]) -> rejected (blocking FAIL, path quoted)
func TestCatalogE2E_Scenario2_Unknown_Claim_Rejected(t *testing.T) {
	client := getE2ECatalogClient(t)
	publicURL := "https://registrar.example.org"

	regWRP := baseRegisteredWRP(publicURL)
	propWRP := baseRegisteredWRP(publicURL)

	cred := model.Credential{
		Format: "mso_mdoc",
		Type:   "eu.europa.ec.eudi.pid.1",
		Claims: []model.Claim{
			{Path: []any{"eu.europa.ec.eudi.pid.1", "nope"}},
		},
	}

	propWRP.Services[0].IntendedUses = []model.IntendedUse{
		{
			IntendedUseID: "iuse-bad-claim",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "Invalid claim attempt"}},
			PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
			Credentials:   []model.Credential{cred},
			Status:        "ACTIVE",
		},
	}

	idGen := func() string { return fmt.Sprintf("req-s2-%d", time.Now().UnixNano()) }

	appliedReq, pendingReq, _, err := workflow.ProcessSubmission(
		regWRP,
		propWRP,
		"operator-alice",
		nil,
		idGen,
		workflow.WithCatalogValidator(client),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if appliedReq != nil {
		t.Fatal("expected request with unknown claim to be rejected, but it was applied")
	}
	if pendingReq == nil {
		t.Fatal("expected pendingReq containing auto-rejection to be returned")
	}
	if pendingReq.Status != model.ReqStatusAutoRejected {
		t.Errorf("expected status %s, got %s", model.ReqStatusAutoRejected, pendingReq.Status)
	}
	reason := ""
	if pendingReq.Decision != nil {
		reason = pendingReq.Decision.Reason
	}
	if !strings.Contains(reason, "nope") {
		t.Errorf("expected rejection reason to cite the invalid path segment 'nope', got: %s", reason)
	}
	t.Logf("✓ Scenario 2: Unknown claim rejected with cited path: %s", reason)
}

// Scenario 3: catalogue unavailable (closed port) -> rejected
func TestCatalogE2E_Scenario3_Catalog_Unavailable_Rejected(t *testing.T) {
	offlineClient, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: "http://127.0.0.1:59997",
		Timeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create offline client: %v", err)
	}

	publicURL := "https://registrar.example.org"
	regWRP := baseRegisteredWRP(publicURL)
	propWRP := baseRegisteredWRP(publicURL)

	cred := model.Credential{
		Format: "mso_mdoc",
		Type:   "eu.europa.ec.eudi.pid.1",
		Claims: []model.Claim{
			{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name"}},
		},
	}

	propWRP.Services[0].IntendedUses = []model.IntendedUse{
		{
			IntendedUseID: "iuse-offline",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "Offline use"}},
			PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
			Credentials:   []model.Credential{cred},
			Status:        "ACTIVE",
		},
	}

	idGen := func() string { return fmt.Sprintf("req-s3-%d", time.Now().UnixNano()) }

	appliedReq, pendingReq, _, err := workflow.ProcessSubmission(
		regWRP,
		propWRP,
		"operator-alice",
		nil,
		idGen,
		workflow.WithCatalogValidator(offlineClient),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if appliedReq != nil {
		t.Fatal("CRITICAL: request accepted despite catalog being unavailable!")
	}
	if pendingReq == nil || pendingReq.Status != model.ReqStatusAutoRejected {
		t.Fatalf("expected auto-rejected request, got: %+v", pendingReq)
	}
	reason := ""
	if pendingReq.Decision != nil {
		reason = pendingReq.Decision.Reason
	}
	if !strings.Contains(reason, "catalogue unreachable, no degraded validation") {
		t.Errorf("expected refusal message to state 'catalogue unreachable, no degraded validation', got: %s", reason)
	}
	t.Logf("✓ Scenario 3: Offline catalog rejected without degraded validation: %s", reason)
}

// Scenario 4: an SD-JWT attestation other than the PID -> accepted.
//
// The scenario is opt-in because it depends on what the catalogue under test
// offers: CATALOG_E2E_SDJWT_VCT names the attestation type and
// CATALOG_E2E_SDJWT_CLAIMS lists some of its top-level claims, separated by
// commas (for example "iban,currency").
func TestCatalogE2E_Scenario4_SDJWT_Custom_Valid(t *testing.T) {
	vct := strings.TrimSpace(os.Getenv("CATALOG_E2E_SDJWT_VCT"))
	var claimNames []string
	for _, name := range strings.Split(os.Getenv("CATALOG_E2E_SDJWT_CLAIMS"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			claimNames = append(claimNames, name)
		}
	}
	if vct == "" || len(claimNames) == 0 {
		t.Skip("set CATALOG_E2E_SDJWT_VCT and CATALOG_E2E_SDJWT_CLAIMS to run this scenario")
	}

	client := getE2ECatalogClient(t)
	loader := getCALoader(t)
	publicURL := "https://registrar.example.org"

	regWRP := baseRegisteredWRP(publicURL)
	propWRP := baseRegisteredWRP(publicURL)

	cred := model.Credential{
		Format: "dc+sd-jwt",
		Type:   vct,
	}
	for _, name := range claimNames {
		cred.Claims = append(cred.Claims, model.Claim{Path: []any{name}})
	}

	propWRP.Services[0].IntendedUses = []model.IntendedUse{
		{
			IntendedUseID: "iuse-sdjwt-01",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "Custom SD-JWT attestation"}},
			PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
			Credentials:   []model.Credential{cred},
			Status:        "ACTIVE",
		},
	}

	idGen := func() string { return fmt.Sprintf("req-s4-%d", time.Now().UnixNano()) }

	appliedReq, pendingReq, resultingWRP, err := workflow.ProcessSubmission(
		regWRP,
		propWRP,
		"operator-alice",
		nil,
		idGen,
		workflow.WithCatalogValidator(client),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pendingReq != nil {
		t.Fatalf("expected the request to be accepted immediately, got pending: %s (reason: %s)", pendingReq.Status, pendingReq.Decision.Reason)
	}
	if appliedReq == nil || resultingWRP == nil {
		t.Fatal("expected appliedReq and resultingWRP to be non-nil")
	}

	resultingIuse := resultingWRP.Services[0].IntendedUses[0]

	wrpacRes, err := crypto.IssueWRPAC(loader.WRPACCA, resultingWRP, publicURL, 365)
	if err != nil {
		t.Fatalf("failed to issue WRPAC: %v", err)
	}

	wrprcJWT, err := crypto.IssueWRPRC(
		loader.WRPRCSigner,
		resultingWRP,
		&resultingWRP.Services[0],
		&resultingIuse,
		0,
		publicURL,
		wrpacRes.Certificate,
		nil,
		"wrprc-s4-cert",
	)
	if err != nil {
		t.Fatalf("failed to issue WRPRC: %v", err)
	}

	payload := decodeWRPRCPayload(t, wrprcJWT)
	credsRaw := payload["credentials"].([]any)
	cred0 := credsRaw[0].(map[string]any)

	if cred0["format"] != "dc+sd-jwt" {
		t.Errorf("expected format dc+sd-jwt, got %v", cred0["format"])
	}
	meta := cred0["meta"].(map[string]any)
	vcts := meta["vct_values"].([]any)
	if len(vcts) == 0 || vcts[0] != vct {
		t.Errorf("expected vct_values [%q], got %v", vct, vcts)
	}

	claimsRaw := cred0["claims"].([]any)
	if len(claimsRaw) != len(claimNames) {
		t.Fatalf("expected %d claims, got %d", len(claimNames), len(claimsRaw))
	}
	for i, name := range claimNames {
		c := claimsRaw[i].(map[string]any)
		if !reflect.DeepEqual(c["path"], []any{name}) {
			t.Errorf("expected path [%q], got %v", name, c["path"])
		}
	}
	t.Logf("✓ Scenario 4: SD-JWT %s accepted and WRPRC issued with vct_values and claims", vct)
}

// Scenario 5: SD-JWT PID urn:eudi:pid:1, claims ["family_name"], ["address", "locality"] -> accepted
func TestCatalogE2E_Scenario5_SDJWT_PID_Valid(t *testing.T) {
	client := getE2ECatalogClient(t)
	loader := getCALoader(t)
	publicURL := "https://registrar.example.org"

	regWRP := baseRegisteredWRP(publicURL)
	propWRP := baseRegisteredWRP(publicURL)

	cred := model.Credential{
		Format: "dc+sd-jwt",
		Type:   "urn:eudi:pid:1",
		Claims: []model.Claim{
			{Path: []any{"family_name"}},
			{Path: []any{"address", "locality"}},
		},
	}

	propWRP.Services[0].IntendedUses = []model.IntendedUse{
		{
			IntendedUseID: "iuse-pid-sdjwt-01",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "SD-JWT identity verification"}},
			PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
			Credentials:   []model.Credential{cred},
			Status:        "ACTIVE",
		},
	}

	idGen := func() string { return fmt.Sprintf("req-s5-%d", time.Now().UnixNano()) }

	appliedReq, pendingReq, resultingWRP, err := workflow.ProcessSubmission(
		regWRP,
		propWRP,
		"operator-alice",
		nil,
		idGen,
		workflow.WithCatalogValidator(client),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pendingReq != nil {
		t.Fatalf("expected SD-JWT PID request to be accepted immediately, got pending: %s (reason: %s)", pendingReq.Status, pendingReq.Decision.Reason)
	}
	if appliedReq == nil || resultingWRP == nil {
		t.Fatal("expected appliedReq and resultingWRP to be non-nil")
	}

	resultingIuse := resultingWRP.Services[0].IntendedUses[0]

	wrpacRes, err := crypto.IssueWRPAC(loader.WRPACCA, resultingWRP, publicURL, 365)
	if err != nil {
		t.Fatalf("failed to issue WRPAC: %v", err)
	}

	wrprcJWT, err := crypto.IssueWRPRC(
		loader.WRPRCSigner,
		resultingWRP,
		&resultingWRP.Services[0],
		&resultingIuse,
		0,
		publicURL,
		wrpacRes.Certificate,
		nil,
		"wrprc-s5-cert",
	)
	if err != nil {
		t.Fatalf("failed to issue WRPRC: %v", err)
	}

	// Persist to temporary test directory (never write into registrar/data)
	s5Dir := filepath.Join(t.TempDir(), "certs", resultingWRP.Identifier, "wrprc")
	_ = os.MkdirAll(s5Dir, 0755)
	_ = os.WriteFile(filepath.Join(s5Dir, "scenario5.jwt"), []byte(wrprcJWT), 0644)

	payload := decodeWRPRCPayload(t, wrprcJWT)
	credsRaw := payload["credentials"].([]any)
	cred0 := credsRaw[0].(map[string]any)

	if cred0["format"] != "dc+sd-jwt" {
		t.Errorf("expected format dc+sd-jwt, got %v", cred0["format"])
	}
	meta := cred0["meta"].(map[string]any)
	vcts := meta["vct_values"].([]any)
	if len(vcts) == 0 || vcts[0] != "urn:eudi:pid:1" {
		t.Errorf("expected vct_values ['urn:eudi:pid:1'], got %v", vcts)
	}

	claimsRaw := cred0["claims"].([]any)
	if len(claimsRaw) != 2 {
		t.Fatalf("expected 2 claims, got %d", len(claimsRaw))
	}
	c0 := claimsRaw[0].(map[string]any)
	if !reflect.DeepEqual(c0["path"], []any{"family_name"}) {
		t.Errorf("expected path ['family_name'], got %v", c0["path"])
	}
	c1 := claimsRaw[1].(map[string]any)
	if !reflect.DeepEqual(c1["path"], []any{"address", "locality"}) {
		t.Errorf("expected path ['address', 'locality'], got %v", c1["path"])
	}
	t.Logf("✓ Scenario 5: SD-JWT PID accepted and WRPRC issued with address locality path")
}

// Scenario 6: vct absent from the catalogue -> non-blocking WARN, request applied, empty catalog_version
func TestCatalogE2E_Scenario6_Unknown_VCT_Warn_NonBlocking(t *testing.T) {
	client := getE2ECatalogClient(t)
	publicURL := "https://registrar.example.org"

	regWRP := baseRegisteredWRP(publicURL)
	propWRP := baseRegisteredWRP(publicURL)

	cred := model.Credential{
		Format: "dc+sd-jwt",
		Type:   "urn:custom:unregistered:vct:1",
		Claims: []model.Claim{
			{Path: []any{"custom_prop"}},
		},
	}

	propWRP.Services[0].IntendedUses = []model.IntendedUse{
		{
			IntendedUseID: "iuse-unknown-vct",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "Custom attestation outside the catalogue"}},
			PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
			Credentials:   []model.Credential{cred},
			Status:        "ACTIVE",
		},
	}

	idGen := func() string { return fmt.Sprintf("req-s6-%d", time.Now().UnixNano()) }

	appliedReq, pendingReq, resultingWRP, err := workflow.ProcessSubmission(
		regWRP,
		propWRP,
		"operator-alice",
		nil,
		idGen,
		workflow.WithCatalogValidator(client),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pendingReq != nil {
		t.Fatalf("expected uncatalogued attestation to be non-blocking (WARN), but got pending: %s (reason: %s)", pendingReq.Status, pendingReq.Decision.Reason)
	}
	if appliedReq == nil || resultingWRP == nil {
		t.Fatal("expected request to be applied despite unknown VCT")
	}

	resultingIuse := resultingWRP.Services[0].IntendedUses[0]
	// Catalog version MUST be empty for uncatalogued attestations
	if resultingIuse.CatalogVersion != "" {
		t.Errorf("expected empty catalog_version for uncatalogued attestation, got %q", resultingIuse.CatalogVersion)
	}

	// Verify that a WARN check was generated
	foundWarn := false
	for _, chk := range appliedReq.Checks {
		if chk.Result == "WARN" && strings.Contains(chk.Detail, "attestation not covered by the catalogue") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Errorf("expected WARN check for uncatalogued attestation, got checks: %+v", appliedReq.Checks)
	}
	t.Logf("✓ Scenario 6: Unknown VCT generated non-blocking WARN, applied with empty catalog_version")
}

// Scenario 7: known attestation with the wrong format (e.g. mdoc doctype declared as dc+sd-jwt) -> FAIL
func TestCatalogE2E_Scenario7_Mdoc_Declared_As_SDJWT_Format_Mismatch_Rejected(t *testing.T) {
	client := getE2ECatalogClient(t)
	publicURL := "https://registrar.example.org"

	regWRP := baseRegisteredWRP(publicURL)
	propWRP := baseRegisteredWRP(publicURL)

	// eu.europa.ec.eudi.pid.1 is registered as mso_mdoc in the catalog.
	// Intentionally declaring format as dc+sd-jwt with doctype_value in meta:
	cred := model.Credential{
		Format: "dc+sd-jwt",
		Type:   "eu.europa.ec.eudi.pid.1",
		Claims: []model.Claim{
			{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name"}},
		},
	}

	propWRP.Services[0].IntendedUses = []model.IntendedUse{
		{
			IntendedUseID: "iuse-mismatch-format",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "Format mismatch test"}},
			PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
			Credentials:   []model.Credential{cred},
			Status:        "ACTIVE",
		},
	}

	idGen := func() string { return fmt.Sprintf("req-s7-%d", time.Now().UnixNano()) }

	appliedReq, pendingReq, _, err := workflow.ProcessSubmission(
		regWRP,
		propWRP,
		"operator-alice",
		nil,
		idGen,
		workflow.WithCatalogValidator(client),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if appliedReq != nil {
		t.Fatal("CRITICAL: format mismatch was accepted! It MUST be rejected with FAIL")
	}
	if pendingReq == nil || pendingReq.Status != model.ReqStatusAutoRejected {
		t.Fatalf("expected auto-rejected request, got: %+v", pendingReq)
	}

	reason := ""
	if pendingReq.Decision != nil {
		reason = pendingReq.Decision.Reason
	}
	if !strings.Contains(reason, "Attestation format differs from the catalogue") && !strings.Contains(reason, "differs from the catalogue") {
		t.Errorf("expected rejection reason to state that the format differs from the catalogue, got: %s", reason)
	}
	t.Logf("✓ Scenario 7: Format mismatch rejected with FAIL: %s", reason)
}

func findRootDir() string {
	candidates := []string{
		".",
		"..",
		"../..",
	}
	for _, c := range candidates {
		if abs, err := filepath.Abs(c); err == nil {
			if _, err := os.Stat(filepath.Join(abs, "data", "seed", "wrp")); err == nil {
				return abs
			}
		}
	}
	return "."
}

// TestCatalogE2E_SeedValidation validates all seed WRP files against the real catalog.
// It verifies that no WARN or FAIL checks are generated for any seed WRP.
func TestCatalogE2E_SeedValidation(t *testing.T) {
	client := getE2ECatalogClient(t)

	seedDir := filepath.Join(findRootDir(), "data", "seed", "wrp")
	files, err := filepath.Glob(filepath.Join(seedDir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no seed WRP files found in %s: %v", seedDir, err)
	}

	val, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("initializing validator: %v", err)
	}
	val.SetCatalogValidator(client)

	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("reading seed file %s: %v", f, err)
		}
		var wrp model.WalletRelyingParty
		if err := json.Unmarshal(data, &wrp); err != nil {
			t.Fatalf("unmarshalling seed file %s: %v", f, err)
		}

		t.Run(filepath.Base(f), func(t *testing.T) {
			checks := val.ValidateWRP(&wrp)
			for _, chk := range checks {
				if chk.Result == "WARN" || chk.Result == "FAIL" {
					t.Errorf("unexpected %s on seed WRP %s: [%s] %s (%s)", chk.Result, wrp.Identifier, chk.Block, chk.Title, chk.Detail)
				}
			}
		})
	}
}
