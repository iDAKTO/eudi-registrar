// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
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

func assertDataDirNotInRepo(t *testing.T, dataDir string) {
	t.Helper()
	repoDataAbs, err := filepath.Abs("../../data")
	if err != nil {
		t.Fatalf("resolving repo data dir: %v", err)
	}
	targetAbs, err := filepath.Abs(dataDir)
	if err != nil {
		t.Fatalf("resolving target data dir: %v", err)
	}
	if targetAbs == repoDataAbs || strings.HasPrefix(targetAbs, repoDataAbs+string(filepath.Separator)) {
		t.Fatalf("GUARD: DataDir (%s) points inside registrar/data (%s)", targetAbs, repoDataAbs)
	}
}

func seedTempDataDir(t *testing.T) (*repository.FileRepository, *crypto.CALoader, *issuance.Service, *config.Config, string) {
	t.Helper()
	tempDir := t.TempDir()
	assertDataDirNotInRepo(t, tempDir)

	seedDir, err := filepath.Abs("../../data/seed")
	if err != nil {
		t.Fatalf("resolving seed dir: %v", err)
	}

	usersData, err := os.ReadFile(filepath.Join(seedDir, "users.json"))
	if err != nil {
		t.Fatalf("reading seed users.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tempDir, "users.json"), usersData, 0644); err != nil {
		t.Fatalf("writing temp users.json: %v", err)
	}

	wrpOutDir := filepath.Join(tempDir, "wrp")
	if err := os.MkdirAll(wrpOutDir, 0755); err != nil {
		t.Fatalf("creating temp wrp dir: %v", err)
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

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("initializing repository: %v", err)
	}

	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatalf("resolving caDir: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = tempDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "test-kek-passphrase-32bytes-secret!"

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("initializing CALoader: %v", err)
	}

	issSvc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("initializing issuance service: %v", err)
	}

	if err := issuance.SeedRealCertificates(issSvc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates failed: %v", err)
	}

	return repo, loader, issSvc, cfg, tempDir
}

func setupTestRouter(t *testing.T) http.Handler {
	t.Helper()
	repo, loader, issSvc, cfg, _ := seedTempDataDir(t)

	uiHandler, err := ui.NewUIHandler(repo, cfg.Server.PublicURL)
	if err != nil {
		t.Fatalf("initializing UI handler: %v", err)
	}
	uiHandler.SetAuthMode("mock")
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issSvc)

	authSvc := auth.NewService(repo, "test-secret-key-32b-at-least-!")
	uiHandler.SetAuthService(authSvc)

	apiHandler := api.NewAPIHandler(repo, nil, cfg.Server.PublicURL)
	return api.NewRouter(apiHandler, authSvc, uiHandler)
}

func TestNoWriteToRepoData(t *testing.T) {
	repoDataAbs, err := filepath.Abs("../../data")
	if err != nil {
		t.Fatalf("resolving repo data dir: %v", err)
	}
	after := snapshotDir(repoDataAbs)
	if repoDataSnapshotBefore != after {
		t.Fatalf("registrar/data was modified while the ui package tests were running")
	}
}

func TestPublicPagesRendering(t *testing.T) {
	router := setupTestRouter(t)

	pages := []struct {
		url      string
		expected []string
	}{
		{
			url: "/",
			expected: []string{
				"EUDI Registrar",
				"Active Organisations",
				"Registered Services",
				"Browse Directory",
			},
		},
		{
			url: "/services",
			expected: []string{
				"Services Directory",
				"srv-acme-onboarding",
				"Acme Bank",
				"Status",
			},
		},
		{
			url: "/services/FR-SIREN-000000018/srv-acme-onboarding",
			expected: []string{
				"srv-acme-onboarding",
				"Acme Bank",
				"Declared Intended Uses",
				"WRPAC",
				"WRPRC",
			},
		},
		{
			url: "/wrp/FR-SIREN-000000018",
			expected: []string{
				"Acme Bank",
				"FR-SIREN-000000018",
				"Commission Nationale de l&#39;Informatique et des Libertés",
			},
		},
		{
			url: "/trust",
			expected: []string{
				"Trust &amp; Keys",
				"DEMO Registrar",
				"DEMO AC WRPAC",
				"DEMO WRPRC Provider Signer",
			},
		},
		{
			url: "/registration-policy",
			expected: []string{
				"Registration Policy",
				"10 working days",
				"Means and deadlines for appeal",
			},
		},
		{
			url: "/policies/general-access",
			expected: []string{
				"Access Policy",
				"Article 8(2)(c)",
				"Commitment to data minimisation",
			},
		},
		{
			url: "/login",
			expected: []string{
				"Simulated authentication",
				"Alice Dupont",
				"Bob Martin",
				"Claire Bernard",
			},
		},
	}

	for _, p := range pages {
		req := httptest.NewRequest(http.MethodGet, p.url, nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()

		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("GET %s returned HTTP %d, expected 200", p.url, rec.Code)
		}

		body := rec.Body.String()
		for _, exp := range p.expected {
			if !strings.Contains(body, exp) {
				t.Errorf("GET %s missing expected string %q", p.url, exp)
			}
		}
	}
}

// TestStrictPrivacyCompliance verifies that NO public page exposes postal address,
// legal representative, justification documents or proportionality assessment.
func TestStrictPrivacyCompliance(t *testing.T) {
	router := setupTestRouter(t)

	// List of sensitive values from seed data that MUST NEVER appear on public pages
	forbiddenTerms := []string{
		// Physical address lines
		"5 Rue de l'Exemple",
		"4 Rue de l'Exemple",
		"75002",
		"75001",
		// Legal representative identities
		"Jean Dupont",
		"Alice Martin",
		"j.dupont@acme-bank.example",
		"a.martin@quorvalis.example",
		"+33 1 99 00 68 10",
		// Proportionality assessment internals
		"fundamentalRightsImpact",
		"disruptionSeverity",
		"proportionalityAssessment",
	}

	testURLs := []string{
		"/",
		"/services",
		"/services?status=ALL",
		"/services/FR-SIREN-000000018/srv-acme-onboarding",
		"/services/FR-SIREN-000000059/srv-quorvalis-checkout",
		"/wrp/FR-SIREN-000000018",
		"/wrp/FR-SIREN-000000059",
		"/trust",
		"/registration-policy",
		"/policies/general-access",
	}

	for _, u := range testURLs {
		req := httptest.NewRequest(http.MethodGet, u, nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()

		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s returned HTTP %d", u, rec.Code)
		}

		body := rec.Body.String()
		for _, forbidden := range forbiddenTerms {
			if strings.Contains(body, forbidden) {
				t.Errorf("CRITICAL PRIVACY VIOLATION: Page %s leaks confidential data: %q", u, forbidden)
			}
		}
	}
}

// TestHumanReadableLabelsWithTechnicalHover verifies that claims are displayed
// with friendly names (displayName) and the technical path in title/code.
func TestHumanReadableLabelsWithTechnicalHover(t *testing.T) {
	router := setupTestRouter(t)

	req := httptest.NewRequest(http.MethodGet, "/services/FR-SIREN-000000018/srv-acme-onboarding", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET returned HTTP %d", rec.Code)
	}

	body := rec.Body.String()

	// Human-readable labels must be present
	expectedDisplayNames := []string{
		"Family Name",
		"First Name(s)",
		"Date of Birth",
	}
	for _, exp := range expectedDisplayNames {
		if !strings.Contains(body, exp) {
			t.Errorf("Missing friendly claim name %q in service detail", exp)
		}
	}

	// Technical paths must be present for tooltips / inspection
	expectedPaths := []string{
		"family_name",
		"given_name",
		"birthdate",
		"title=\"Technical TS5 path: family_name\"",
	}
	for _, path := range expectedPaths {
		if !strings.Contains(body, path) {
			t.Errorf("Missing technical claim path %q in tooltip or tag", path)
		}
	}
}

// TestSuspendedAndRevokedWRPBadges verifies that suspended or revoked entities
// are clearly visible with their corresponding badge.
func TestSuspendedAndRevokedWRPBadges(t *testing.T) {
	router := setupTestRouter(t)

	// 1. Query suspended WRP directly
	reqWRP := httptest.NewRequest(http.MethodGet, "/wrp/FR-SIREN-000000059", nil)
	reqWRP.Header.Set("Accept", "text/html")
	recWRP := httptest.NewRecorder()

	router.ServeHTTP(recWRP, reqWRP)
	if recWRP.Code != http.StatusOK {
		t.Fatalf("GET /wrp/FR-SIREN-000000059 returned HTTP %d", recWRP.Code)
	}

	bodyWRP := recWRP.Body.String()
	if !strings.Contains(bodyWRP, "badge-suspended") || !strings.Contains(bodyWRP, "Suspended") {
		t.Errorf("Expected badge-suspended on /wrp/FR-SIREN-000000059")
	}

	// 2. Query services directory with status=SUSPENDED
	reqSrv := httptest.NewRequest(http.MethodGet, "/services?status=SUSPENDED", nil)
	reqSrv.Header.Set("Accept", "text/html")
	recSrv := httptest.NewRecorder()

	router.ServeHTTP(recSrv, reqSrv)
	if recSrv.Code != http.StatusOK {
		t.Fatalf("GET /services?status=SUSPENDED returned HTTP %d", recSrv.Code)
	}

	bodySrv := recSrv.Body.String()
	if !strings.Contains(bodySrv, "Fintech Suspendue") || !strings.Contains(bodySrv, "badge-suspended") {
		t.Errorf("Expected Fintech Suspendue with badge-suspended on filtered services list")
	}
}

// TestLanguageSwitching verifies that language query param toggles between FR and EN.
func TestLanguageSwitching(t *testing.T) {
	router := setupTestRouter(t)

	// French
	reqFR := httptest.NewRequest(http.MethodGet, "/?lang=fr", nil)
	recFR := httptest.NewRecorder()
	router.ServeHTTP(recFR, reqFR)
	if !strings.Contains(recFR.Body.String(), "Registre National EUDI Wallet") {
		t.Errorf("FR page missing French site title")
	}

	// English
	reqEN := httptest.NewRequest(http.MethodGet, "/?lang=en", nil)
	recEN := httptest.NewRecorder()
	router.ServeHTTP(recEN, reqEN)
	if !strings.Contains(recEN.Body.String(), "EUDI Wallet National Relying Party Register") {
		t.Errorf("EN page missing English site title")
	}
}
