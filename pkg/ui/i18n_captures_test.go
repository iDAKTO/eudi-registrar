// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// Screenshots of the main pages in English, French and Greek: a test registrar
// (with disposable demonstration data) driven by scripts/i18n-captures.mjs in
// Chrome. Skipped unless I18N_CAPTURES=1.
//
//	I18N_CAPTURES=1 [I18N_BROWSER=<chrome>] I18N_TOOLS=<playwright-core folder> \
//	  go test ./pkg/ui/ -run TestI18n_Captures -v
//
// Output: proofs/i18n/captures/<language>-<area>-<page>.png and proofs/i18n/captures.json.

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestI18n_Captures(t *testing.T) {
	if os.Getenv("I18N_CAPTURES") == "" {
		t.Skip("I18N_CAPTURES not set: screenshots skipped")
	}
	chrome := os.Getenv("I18N_BROWSER")
	if chrome == "" {
		home, _ := os.UserHomeDir()
		m, _ := filepath.Glob(filepath.Join(home, ".cache/puppeteer/chrome/*/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"))
		if len(m) == 0 {
			t.Skip("browser not found (I18N_BROWSER)")
		}
		chrome = m[len(m)-1]
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found")
	}
	tools := os.Getenv("I18N_TOOLS")
	if tools == "" {
		t.Skip("I18N_TOOLS not set (folder containing node_modules/playwright-core)")
	}
	if _, err := os.Stat(filepath.Join(tools, "node_modules", "playwright-core")); err != nil {
		t.Skipf("playwright-core not found in %s", tools)
	}
	output, _ := filepath.Abs("../../proofs/i18n")
	if err := os.MkdirAll(output, 0o755); err != nil {
		t.Fatal(err)
	}

	router, tokens, regRequest, storage := setupI18nRouterWithRepo(t, "idakto")
	// Edge cases: audit entry without hash, expired WRPAC that was not revoked
	// (audit log, operator's WRP page).
	regressionFixture(t, storage)
	// Request under review (organisation names, power of attorney, entitlements
	// h and i): request page, review grid, power of attorney.
	regRequest = terminologyFixture(t, storage)
	srv := httptest.NewServer(router)
	defer srv.Close()

	params := map[string]any{
		"base": srv.URL, "tokens": tokens, "chrome": chrome, "tools": tools,
		"output": output, "request": regRequest,
	}
	fp := filepath.Join(t.TempDir(), "parametres.json")
	data, _ := json.Marshal(params)
	if err := os.WriteFile(fp, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "../../scripts/i18n-captures.mjs", fp)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("captures: %v", err)
	}
}
