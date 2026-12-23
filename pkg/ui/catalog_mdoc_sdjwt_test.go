// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/model"
)

// findLocalCatalogueDir returns the catalogue checkout named by
// REGISTRAR_TEST_CATALOGUE_DIR, or "" when the variable is unset or the
// directory does not hold the catalogue data.
func findLocalCatalogueDir() string {
	dir := os.Getenv("REGISTRAR_TEST_CATALOGUE_DIR")
	if dir == "" {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	if info, statErr := os.Stat(filepath.Join(abs, "data", "pid.json")); statErr != nil || info.IsDir() {
		return ""
	}
	return abs
}

func startRealLocalCatalogServer(t *testing.T) (*catalogclient.Client, func()) {
	t.Helper()
	catDir := findLocalCatalogueDir()
	if catDir == "" {
		t.Skip("REGISTRAR_TEST_CATALOGUE_DIR is not set to a catalogue checkout, skipping real catalogue tests")
	}

	// Find free port
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolving free tcp addr: %v", err)
	}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		t.Fatalf("listening on tcp: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	// Build temporary catalogue binary
	tmpBin := filepath.Join(t.TempDir(), "cat-server-test")
	buildCmd := exec.Command("go", "build", "-o", tmpBin, "./cmd/server")
	buildCmd.Dir = catDir
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed building local catalogue: %v\nOutput: %s", err, string(out))
	}

	cmd := exec.Command(
		tmpBin,
		"-port", fmt.Sprintf("%d", port),
		"-data", filepath.Join(catDir, "data"),
		"-openapi", filepath.Join(catDir, "openapi.yaml"),
		"-templates", filepath.Join(catDir, "web", "templates"),
		"-static", filepath.Join(catDir, "web", "static"),
	)
	cmd.Dir = catDir
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed starting catalogue server: %v", err)
	}

	cleanup := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}

	serverURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := client.Get(serverURL + "/api/v1/catalog/version")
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
		cleanup()
		t.Fatalf("local catalogue did not become ready within 10s on %s", serverURL)
	}

	catClient, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: serverURL,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		cleanup()
		t.Fatalf("creating catalog client: %v", err)
	}

	return catClient, cleanup
}

func TestMdocAndSDJWT_CatalogValidation_And_ServerRejection(t *testing.T) {
	catClient, cleanup := startRealLocalCatalogServer(t)
	defer cleanup()

	// 1. PID mdoc place_of_birth -> path ["eu.europa.ec.eudi.pid.1", "place_of_birth"] accepted by the local catalogue
	mdocReq := &catalogclient.ValidateRequest{
		Credentials: []model.DCQLCredential{
			{
				ID:     "cred_pid_mdoc",
				Format: "mso_mdoc",
				Meta: model.DCQLMeta{
					DoctypeValue: "eu.europa.ec.eudi.pid.1",
				},
				Claims: []model.DCQLClaim{
					{
						ID:   "c_pob",
						Path: []any{"eu.europa.ec.eudi.pid.1", "place_of_birth"},
					},
				},
			},
		},
	}
	mdocResp, err := catClient.Validate(context.Background(), mdocReq)
	if err != nil {
		t.Fatalf("catClient.Validate mdoc failed: %v", err)
	}
	if !mdocResp.Valid {
		t.Fatalf("expected mdoc validation to be valid, got resp: %+v", mdocResp)
	}
	if len(mdocResp.Credentials) != 1 || len(mdocResp.Credentials[0].Claims) != 1 {
		t.Fatalf("unexpected mdoc credentials response structure: %+v", mdocResp)
	}
	if mdocResp.Credentials[0].Claims[0].Status != "ok" {
		t.Errorf("expected mdoc place_of_birth status 'ok', got %q", mdocResp.Credentials[0].Claims[0].Status)
	}

	// 2. PID SD-JWT place_of_birth.country -> ["place_of_birth", "country"] ok
	sdjwtReq := &catalogclient.ValidateRequest{
		Credentials: []model.DCQLCredential{
			{
				ID:     "cred_pid_sdjwt",
				Format: "dc+sd-jwt",
				Meta: model.DCQLMeta{
					VctValues: []string{"urn:eudi:pid:1"},
				},
				Claims: []model.DCQLClaim{
					{
						ID:   "c_pob_country",
						Path: []any{"place_of_birth", "country"},
					},
				},
			},
		},
	}
	sdjwtResp, err := catClient.Validate(context.Background(), sdjwtReq)
	if err != nil {
		t.Fatalf("catClient.Validate sd-jwt failed: %v", err)
	}
	if !sdjwtResp.Valid {
		t.Fatalf("expected sd-jwt validation to be valid, got resp: %+v", sdjwtResp)
	}
	if len(sdjwtResp.Credentials) != 1 || len(sdjwtResp.Credentials[0].Claims) != 1 {
		t.Fatalf("unexpected sd-jwt credentials response structure: %+v", sdjwtResp)
	}
	if sdjwtResp.Credentials[0].Claims[0].Status != "ok" {
		t.Errorf("expected sd-jwt place_of_birth.country status 'ok', got %q", sdjwtResp.Credentials[0].Claims[0].Status)
	}

	// 3. An mdoc path with 3 elements forced in a POST -> server refusal (HTTP 400)
	router, _, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)

	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	var csrfCookie *http.Cookie
	for _, c := range recGet.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
		}
	}
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)

	forced3ElementsJSON := `[
		{
			"format": "mso_mdoc",
			"type": "eu.europa.ec.eudi.pid.1",
			"claims": [
				{
					"path": ["eu.europa.ec.eudi.pid.1", "place_of_birth", "country"]
				}
			]
		}
	]`

	form := url.Values{}
	form.Set("csrf_token", csrfVal)
	form.Set("wrp_identifier", "FR-SIREN-000000026")
	form.Set("legal_name", "Test Corp")
	form.Set("trade_name", "Test Corp")
	form.Set("country", "FR")
	form.Set("service_name", "Service Test")
	form.Set("policy_url", "https://example.com/privacy")
	form.Set("purpose_fr", "Finalité de test")
	form.Set("purpose_en", "Test purpose")
	form.Set("entitlements", "Service_Provider")
	form.Set("credentials_json", forced3ElementsJSON)

	postReq := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		postReq.AddCookie(csrfCookie)
	}
	postRec := httptest.NewRecorder()

	router.ServeHTTP(postRec, postReq)

	if postRec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 Bad Request for 3-element mdoc path, got %d: %s", postRec.Code, postRec.Body.String())
	}
	respBody := postRec.Body.String()
	if !strings.Contains(respBody, "Invalid claim path") || !strings.Contains(respBody, "exactly 2 elements") {
		t.Errorf("expected clear rejection message about 2 elements, got: %s", respBody)
	}
}
