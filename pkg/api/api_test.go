// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/validator"

	"github.com/santhosh-tekuri/jsonschema/v6"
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

func seedTempDataDir(t *testing.T, withCerts bool) (*repository.FileRepository, string) {
	t.Helper()
	baseDir := t.TempDir()

	repoDataAbs, err := filepath.Abs("../../data")
	if err != nil {
		t.Fatalf("resolving repo data dir: %v", err)
	}
	targetAbs, err := filepath.Abs(baseDir)
	if err != nil {
		t.Fatalf("resolving target data dir: %v", err)
	}
	if targetAbs == repoDataAbs || strings.HasPrefix(targetAbs, repoDataAbs+string(filepath.Separator)) {
		t.Fatalf("GUARD: DataDir (%s) points into registrar/data (%s)", targetAbs, repoDataAbs)
	}

	seedDir, err := filepath.Abs("../../data/seed")
	if err != nil {
		t.Fatalf("resolving seed dir: %v", err)
	}

	usersData, err := os.ReadFile(filepath.Join(seedDir, "users.json"))
	if err != nil {
		t.Fatalf("reading seed users.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(baseDir, "users.json"), usersData, 0644); err != nil {
		t.Fatalf("writing temp users.json: %v", err)
	}

	wrpOutDir := filepath.Join(baseDir, "wrp")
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

	repo, err := repository.NewFileRepository(baseDir)
	if err != nil {
		t.Fatalf("creating file repository: %v", err)
	}

	return repo, baseDir
}

func setupTestServer(t *testing.T) (http.Handler, *api.Signer, *jsonschema.Schema) {
	t.Helper()

	repo, baseDir := seedTempDataDir(t, true)

	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatalf("resolving ca dir: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = baseDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "test-kek-passphrase-32bytes-secret!"

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating CALoader: %v", err)
	}

	signer, err := api.NewSigner(
		loader.RegisterSigner.Certificate,
		loader.RegisterSigner.PrivateKey,
		loader.RegisterSigner.Chain,
		cfg.Server.PublicURL,
	)
	if err != nil {
		t.Fatalf("creating Signer: %v", err)
	}

	issuanceSvc, err := issuance.NewService(repo, loader, cfg, baseDir)
	if err != nil {
		t.Fatalf("creating issuance service: %v", err)
	}

	if err := issuance.SeedRealCertificates(issuanceSvc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates: %v", err)
	}

	authSvc := auth.NewService(repo, cfg.Security.KEKSecret)

	handler := api.NewAPIHandler(repo, signer, cfg.Server.PublicURL)
	handler.SetCALoader(loader)
	handler.SetIssuanceService(issuanceSvc)

	router := api.NewRouter(handler, authSvc)

	// Compile TS5 JSON Schema with in-memory tolerance for array path (TS5 Table 2.4.2 erratum)
	schemaPath, err := filepath.Abs("../../spec/ts5/data-model.schema.json")
	if err != nil {
		t.Fatalf("resolving TS5 schema path: %v", err)
	}
	rawSchema, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("reading TS5 schema file: %v", err)
	}
	var schemaMap map[string]any
	if err := json.Unmarshal(rawSchema, &schemaMap); err != nil {
		t.Fatalf("parsing TS5 schema: %v", err)
	}
	if defs, ok := schemaMap["definitions"].(map[string]any); ok {
		if claim, ok := defs["Claim"].(map[string]any); ok {
			if props, ok := claim["properties"].(map[string]any); ok {
				if pathProp, ok := props["path"].(map[string]any); ok {
					pathProp["type"] = []any{"string", "array"}
				}
			}
		}
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("file:///ts5/data-model.schema.json", schemaMap); err != nil {
		t.Fatalf("adding in-memory schema: %v", err)
	}
	sch, err := c.Compile("file:///ts5/data-model.schema.json")
	if err != nil {
		t.Fatalf("compiling TS5 schema: %v", err)
	}

	return router, signer, sch
}

func checkNoForbiddenKeys(t *testing.T, payloadJSON []byte, context string) {
	t.Helper()
	forbidden := []string{
		`"postalAddress"`,
		`"streetAddress"`,
		`"postalCode"`,
		`"locality"`,
		`"legalRepresentative"`,
		`"noOtherNationalRegistration"`,
		`"evidence"`,
		`"statusHistory"`,
		`"proportionalityAssessment"`,
		`"notifiedWrpAt"`,
		`"notifiedProvidersAt"`,
		`"displayName"`,
	}
	s := string(payloadJSON)
	for _, f := range forbidden {
		if strings.Contains(s, f) {
			t.Errorf("[%s] forbidden internal key %s found in API response:\n%s", context, f, s)
		}
	}
}

// 1. Test JWS verification with x5c and typ: JWT
func TestAPI_JWS_Verification_And_Headers(t *testing.T) {
	router, _, _ := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/wrp/FR-SIREN-000000018", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify HTTP headers
	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/jwt" {
		t.Errorf("expected Content-Type application/jwt, got %s", contentType)
	}
	jku := rec.Header().Get("x-jku-url")
	if jku != "http://localhost:8080/.well-known/jwks.json" {
		t.Errorf("expected x-jku-url http://localhost:8080/.well-known/jwks.json, got %s", jku)
	}

	token := rec.Body.String()
	parsed, err := api.VerifyJWS(token)
	if err != nil {
		t.Fatalf("VerifyJWS failed: %v", err)
	}

	// Verify JWS header
	if parsed.HeaderRaw["alg"] != "ES256" {
		t.Errorf("expected alg ES256, got %v", parsed.HeaderRaw["alg"])
	}
	if parsed.HeaderRaw["typ"] != "JWT" {
		t.Errorf("expected typ JWT, got %v", parsed.HeaderRaw["typ"])
	}
	if parsed.HeaderRaw["kid"] == "" {
		t.Errorf("expected kid in JWS header, got empty")
	}
	// Verify standard jku parameter (RFC 7515 §4.1.2) and absence of custom x-jku-url in JOSE header
	if parsed.HeaderRaw["jku"] != "http://localhost:8080/.well-known/jwks.json" {
		t.Errorf("expected jku http://localhost:8080/.well-known/jwks.json in JOSE header, got %v", parsed.HeaderRaw["jku"])
	}
	if _, exists := parsed.HeaderRaw["x-jku-url"]; exists {
		t.Errorf("x-jku-url should not be present in JOSE header (must use standard jku)")
	}
	// Verify x5c certificate chain
	x5cList, ok := parsed.HeaderRaw["x5c"].([]any)
	if !ok || len(x5cList) != 2 {
		t.Fatalf("expected x5c chain with 2 certificates, got %d", len(x5cList))
	}

	// Verify payload
	if parsed.PayloadRaw["iss"] != "http://localhost:8080" {
		t.Errorf("expected iss http://localhost:8080, got %v", parsed.PayloadRaw["iss"])
	}
	if parsed.PayloadRaw["data"] == nil {
		t.Fatalf("expected data in payload, got nil")
	}
}

// 2. Test Partial Search (Annexe II §2.1(b))
func TestAPI_PartialSearch(t *testing.T) {
	router, _, sch := setupTestServer(t)

	// Search "acm" -> should match "Acme Bank & Trust S.A."
	req := httptest.NewRequest(http.MethodGet, "/wrp?legalname=acm", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	parsed, err := api.VerifyJWS(rec.Body.String())
	if err != nil {
		t.Fatalf("VerifyJWS: %v", err)
	}

	dataList, ok := parsed.PayloadRaw["data"].([]any)
	if !ok || len(dataList) == 0 {
		t.Fatalf("expected non-empty data array for search 'acm'")
	}

	foundAcme := false
	for _, item := range dataList {
		wrpMap := item.(map[string]any)
		if wrpMap["identifier"] == "FR-SIREN-000000018" {
			foundAcme = true
		}
		// Validate against TS5 schema
		raw, _ := json.Marshal(wrpMap)
		checkNoForbiddenKeys(t, raw, "PartialSearch:acm")
		var vData any
		_ = json.Unmarshal(raw, &vData)
		if err := sch.Validate(vData); err != nil {
			t.Errorf("item failed TS5 schema validation: %v", err)
		}
	}

	if !foundAcme {
		t.Errorf("expected Acme Bank in search results for 'acm'")
	}
}

// 3. Test Every Filter on GET /wrp
func TestAPI_AllFilters(t *testing.T) {
	router, _, sch := setupTestServer(t)

	tests := []struct {
		name       string
		query      string
		expectedID string
	}{
		{"identifier_filter", "identifier=000000091", "FR-SIREN-000000091"}, // PID provider
		{"country_filter", "country=FR", "FR-SIREN-000000018"},
		{"entitlement_pid", "entitlement=PID_Provider", "FR-SIREN-000000091"},             // PID provider
		{"entitlement_qeaa", "entitlement=QEAA_Provider", "FR-SIREN-000000075"},           // QEAA provider
		{"isintermediary", "isintermediary=true", "FR-SIREN-000000042"},                   // Passerelle
		{"usesintermediary", "usesintermediary=FR-SIREN-000000042", "FR-SIREN-000000018"}, // Acme
		{"policy_filter", "policy=privacy", "FR-SIREN-000000018"},
		{"service_identifier", "serviceidentifier=srv-national-pid", "FR-SIREN-000000091"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/wrp?"+tt.query, nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}

			parsed, err := api.VerifyJWS(rec.Body.String())
			if err != nil {
				t.Fatalf("VerifyJWS: %v", err)
			}

			dataList, ok := parsed.PayloadRaw["data"].([]any)
			if !ok {
				t.Fatalf("expected data array")
			}

			found := false
			for _, item := range dataList {
				wrpMap := item.(map[string]any)
				if wrpMap["identifier"] == tt.expectedID {
					found = true
				}
				raw, _ := json.Marshal(wrpMap)
				checkNoForbiddenKeys(t, raw, tt.name)
				var vData any
				_ = json.Unmarshal(raw, &vData)
				if err := sch.Validate(vData); err != nil {
					t.Errorf("schema validation error in %s: %v", tt.name, err)
				}
			}

			if !found {
				t.Errorf("[%s] expected to find %s with query %s", tt.name, tt.expectedID, tt.query)
			}
		})
	}
}

// 4. Test Service Isolation (isolateService=true)
func TestAPI_ServiceIsolation(t *testing.T) {
	router, _, _ := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/wrp?serviceidentifier=srv-acme-onboarding&isolateService=true", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}

	parsed, err := api.VerifyJWS(rec.Body.String())
	if err != nil {
		t.Fatalf("VerifyJWS: %v", err)
	}

	dataList := parsed.PayloadRaw["data"].([]any)
	if len(dataList) == 0 {
		t.Fatalf("expected results")
	}

	wrp := dataList[0].(map[string]any)
	services := wrp["services"].([]any)
	if len(services) != 1 {
		t.Errorf("expected exactly 1 isolated service, got %d", len(services))
	}
	s := services[0].(map[string]any)
	if s["serviceIdentifier"] != "srv-acme-onboarding" {
		t.Errorf("expected serviceIdentifier srv-acme-onboarding, got %v", s["serviceIdentifier"])
	}
}

// 5. Test Suspended WRP visible on GET /wrp/{id} and check-intended-use returning false
func TestAPI_SuspendedWRP_And_CheckIntendedUse(t *testing.T) {
	router, _, sch := setupTestServer(t)

	// A. Query suspended WRP directly: must return 200 with status SUSPENDED
	req := httptest.NewRequest(http.MethodGet, "/wrp/FR-SIREN-000000059", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for suspended WRP, got %d: %s", rec.Code, rec.Body.String())
	}

	parsed, err := api.VerifyJWS(rec.Body.String())
	if err != nil {
		t.Fatalf("VerifyJWS: %v", err)
	}

	dataMap := parsed.PayloadRaw["data"].(map[string]any)
	if dataMap["status"] != "SUSPENDED" {
		t.Errorf("expected status SUSPENDED, got %v", dataMap["status"])
	}

	// Validate against TS5 schema and forbidden keys
	raw, _ := json.Marshal(dataMap)
	checkNoForbiddenKeys(t, raw, "SuspendedWRP")
	var vData any
	_ = json.Unmarshal(raw, &vData)
	if err := sch.Validate(vData); err != nil {
		t.Errorf("suspended WRP failed TS5 schema validation: %v", err)
	}

	// B. check-intended-use for active WRP (Acme Bank) -> must return isRegistered: true, valid: true
	activeQuery := url.Values{
		"identifier":            {"FR-SIREN-000000018"},
		"serviceidentifier":     {"srv-acme-onboarding"},
		"intendeduseidentifier": {"ouverture-compte"},
		"credentialformat":      {"dc+sd-jwt"},
		"claimpath":             {"family_name"},
	}
	reqActive := httptest.NewRequest(http.MethodGet, "/wrp/check-intended-use?"+activeQuery.Encode(), nil)
	recActive := httptest.NewRecorder()
	router.ServeHTTP(recActive, reqActive)

	if recActive.Code != http.StatusOK {
		t.Fatalf("expected 200 for active intended use, got %d: %s", recActive.Code, recActive.Body.String())
	}
	parsedActive, err := api.VerifyJWS(recActive.Body.String())
	if err != nil {
		t.Fatalf("VerifyJWS active: %v", err)
	}
	activeData := parsedActive.PayloadRaw["data"].(map[string]any)
	if activeData["isRegistered"] != true || activeData["valid"] != true {
		t.Errorf("expected isRegistered=true for active WRP, got %+v", activeData)
	}

	// C. check-intended-use for SUSPENDED WRP -> must return isRegistered: false, valid: false
	suspQuery := url.Values{
		"identifier":            {"FR-SIREN-000000059"},
		"serviceidentifier":     {"srv-quorvalis-checkout"},
		"intendeduseidentifier": {"iuse-quorvalis-01"},
	}
	reqSusp := httptest.NewRequest(http.MethodGet, "/wrp/check-intended-use?"+suspQuery.Encode(), nil)
	recSusp := httptest.NewRecorder()
	router.ServeHTTP(recSusp, reqSusp)

	if recSusp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", recSusp.Code, recSusp.Body.String())
	}
	parsedSusp, err := api.VerifyJWS(recSusp.Body.String())
	if err != nil {
		t.Fatalf("VerifyJWS suspended: %v", err)
	}
	suspData := parsedSusp.PayloadRaw["data"].(map[string]any)
	if suspData["isRegistered"] != false || suspData["valid"] != false {
		t.Errorf("expected isRegistered=false for suspended WRP, got %+v", suspData)
	}
}

// 6. Test Revoked Certificate in History
func TestAPI_RevokedCertificateInHistory(t *testing.T) {
	router, _, _ := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/wrp/FR-SIREN-000000018", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	parsed, err := api.VerifyJWS(rec.Body.String())
	if err != nil {
		t.Fatalf("VerifyJWS: %v", err)
	}

	dataMap := parsed.PayloadRaw["data"].(map[string]any)
	certs, ok := dataMap["certificates"].([]any)
	if !ok || len(certs) == 0 {
		t.Fatalf("expected certificates in response for Acme Bank")
	}

	foundRevoked := false
	foundValid := false
	for _, c := range certs {
		cMap := c.(map[string]any)
		if cMap["status"] == "REVOKED" {
			foundRevoked = true
			if cMap["revokedAt"] == "" {
				t.Errorf("revoked certificate missing revokedAt timestamp")
			}
		}
		if cMap["status"] == "VALID" {
			foundValid = true
		}
	}

	if !foundRevoked {
		t.Errorf("expected to find a revoked certificate in certificates history (Annex II §2.1(c))")
	}
	if !foundValid {
		t.Errorf("expected to find a valid certificate in certificates history")
	}
}

// 7. Test JWKS, OpenAPI 3.1 JSON, and Interactive Documentation
func TestAPI_JWKS_And_OpenAPI(t *testing.T) {
	router, signer, _ := setupTestServer(t)

	// A. /.well-known/jwks.json
	reqJWKS := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	recJWKS := httptest.NewRecorder()
	router.ServeHTTP(recJWKS, reqJWKS)

	if recJWKS.Code != http.StatusOK {
		t.Fatalf("JWKS status %d", recJWKS.Code)
	}
	var jwks api.JWKS
	if err := json.Unmarshal(recJWKS.Body.Bytes(), &jwks); err != nil {
		t.Fatalf("parsing JWKS: %v", err)
	}
	if len(jwks.Keys) == 0 || jwks.Keys[0].Kid != signer.KeyID() {
		t.Errorf("JWKS key mismatch: got %+v", jwks)
	}

	// B. /api/openapi.json
	reqSpec := httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil)
	recSpec := httptest.NewRecorder()
	router.ServeHTTP(recSpec, reqSpec)

	if recSpec.Code != http.StatusOK {
		t.Fatalf("openapi.json status %d", recSpec.Code)
	}
	var openapiDoc map[string]any
	if err := json.Unmarshal(recSpec.Body.Bytes(), &openapiDoc); err != nil {
		t.Fatalf("parsing openapi.json: %v", err)
	}
	if openapiDoc["openapi"] == nil || openapiDoc["paths"] == nil {
		t.Errorf("invalid OpenAPI 3.1 structure: missing openapi or paths")
	}

	// C. /api interactive docs
	reqDocs := httptest.NewRequest(http.MethodGet, "/api", nil)
	recDocs := httptest.NewRecorder()
	router.ServeHTTP(recDocs, reqDocs)

	if recDocs.Code != http.StatusOK {
		t.Fatalf("/api docs status %d", recDocs.Code)
	}
	if !strings.Contains(recDocs.Body.String(), "<!DOCTYPE html>") {
		t.Errorf("/api did not return HTML")
	}

	// D. A path under /api/ that is not a route is not found: it does not answer with the page.
	for _, unknown := range []string{"/api/v1/nothing", "/api/v1/test/entities", "/api/unknown"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, unknown, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s: HTTP %d, want 404", unknown, rec.Code)
		}
	}
}

// TestPrintDecodedExamples outputs the decoded JWS responses (header and payload) for manual inspection.

func TestPrintDecodedExamples(t *testing.T) {
	router, _, _ := setupTestServer(t)

	// 1. GET /wrp?legalname=acm
	req1 := httptest.NewRequest(http.MethodGet, "/wrp?legalname=acm", nil)
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, req1)
	parsed1, err := api.VerifyJWS(rec1.Body.String())
	if err != nil {
		t.Fatalf("decode 1: %v", err)
	}
	h1, _ := json.MarshalIndent(parsed1.HeaderRaw, "", "  ")
	p1, _ := json.MarshalIndent(parsed1.PayloadRaw, "", "  ")
	t.Logf("=== 1. GET /wrp?legalname=acm ===\n--- JWS HEADER ---\n%s\n--- JWS PAYLOAD ---\n%s\n", h1, p1)

	// 2. GET /wrp/{id} of a suspended WRP (FR-SIREN-000000059)
	req2 := httptest.NewRequest(http.MethodGet, "/wrp/FR-SIREN-000000059", nil)
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	parsed2, err := api.VerifyJWS(rec2.Body.String())
	if err != nil {
		t.Fatalf("decode 2: %v", err)
	}
	h2, _ := json.MarshalIndent(parsed2.HeaderRaw, "", "  ")
	p2, _ := json.MarshalIndent(parsed2.PayloadRaw, "", "  ")
	t.Logf("=== 2. GET /wrp/FR-SIREN-000000059 (SUSPENDED WRP) ===\n--- JWS HEADER ---\n%s\n--- JWS PAYLOAD ---\n%s\n", h2, p2)

	// 3. GET /wrp/check-intended-use
	query3 := url.Values{
		"identifier":            {"FR-SIREN-000000018"},
		"serviceidentifier":     {"srv-acme-onboarding"},
		"intendeduseidentifier": {"ouverture-compte"},
		"credentialformat":      {"dc+sd-jwt"},
		"claimpath":             {"family_name"},
	}
	req3 := httptest.NewRequest(http.MethodGet, "/wrp/check-intended-use?"+query3.Encode(), nil)
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, req3)
	parsed3, err := api.VerifyJWS(rec3.Body.String())
	if err != nil {
		t.Fatalf("decode 3: %v", err)
	}
	h3, _ := json.MarshalIndent(parsed3.HeaderRaw, "", "  ")
	p3, _ := json.MarshalIndent(parsed3.PayloadRaw, "", "  ")
	t.Logf("=== 3. GET /wrp/check-intended-use (ACTIVE) ===\n--- JWS HEADER ---\n%s\n--- JWS PAYLOAD ---\n%s\n", h3, p3)

	// Also query check-intended-use on the suspended WRP to demonstrate valid=false / isRegistered=false
	querySusp := url.Values{
		"identifier":            {"FR-SIREN-000000059"},
		"serviceidentifier":     {"srv-quorvalis-checkout"},
		"intendeduseidentifier": {"iuse-quorvalis-01"},
	}
	reqSusp := httptest.NewRequest(http.MethodGet, "/wrp/check-intended-use?"+querySusp.Encode(), nil)
	recSusp := httptest.NewRecorder()
	router.ServeHTTP(recSusp, reqSusp)
	parsedSusp, err := api.VerifyJWS(recSusp.Body.String())
	if err != nil {
		t.Fatalf("decode susp: %v", err)
	}
	hSusp, _ := json.MarshalIndent(parsedSusp.HeaderRaw, "", "  ")
	pSusp, _ := json.MarshalIndent(parsedSusp.PayloadRaw, "", "  ")
	t.Logf("=== 3bis. GET /wrp/check-intended-use (ON SUSPENDED WRP) ===\n--- JWS HEADER ---\n%s\n--- JWS PAYLOAD ---\n%s\n", hSusp, pSusp)
}

// 7. Security & Workflow Test: POST /wrp requires authentication and creates a Request (never writes directly to register)
func TestAPI_POST_WRP_Security_And_Workflow(t *testing.T) {
	repo, baseDir := seedTempDataDir(t, false)
	caDir, _ := filepath.Abs(testpki.Dir(t))
	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = baseDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "super-secret-kek-key-for-test-32b"
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating CALoader: %v", err)
	}
	signer, _ := api.NewSigner(loader.RegisterSigner.Certificate, loader.RegisterSigner.PrivateKey, loader.RegisterSigner.Chain, cfg.Server.PublicURL)
	issuanceSvc, _ := issuance.NewService(repo, loader, cfg, baseDir)
	if err := issuance.SeedRealCertificates(issuanceSvc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates: %v", err)
	}
	authSvc := auth.NewService(repo, cfg.Security.KEKSecret)

	handler := api.NewAPIHandler(repo, signer, cfg.Server.PublicURL)
	handler.SetCALoader(loader)
	handler.SetIssuanceService(issuanceSvc)
	router := api.NewRouter(handler, authSvc)

	// Generate a unique valid Luhn SIREN not present in repo
	var testSIREN string
	for i := 0; i < 100; i++ {
		prefix := fmt.Sprintf("%08d", (time.Now().UnixNano()+int64(i*997))%100000000)
		for c := 0; c <= 9; c++ {
			cand := fmt.Sprintf("%s%d", prefix, c)
			if validator.VerifyLuhn(cand) {
				if _, err := repo.GetWRP("FR-SIREN-" + cand); err != nil {
					testSIREN = cand
					break
				}
			}
		}
		if testSIREN != "" {
			break
		}
	}
	testID := "FR-SIREN-" + testSIREN
	defer func() {
		_ = os.Remove(filepath.Join(baseDir, "wrp", testID+".json"))
	}()

	wrpPayload := model.WalletRelyingParty{
		Identifier: testID,
		LegalName:  "Banque Test Authentification & Workflow",
		Country:    "FR",
		Status:     "ACTIVE",
		Contact: &model.ElectronicAddress{
			Email: "contact@banque-test.example",
			Phone: "+33199001234",
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-test-auth",
				ServiceTradeName:  "Test Auth Service",
				Entitlements:      []string{"Service_Provider"},
			},
		},
	}
	bodyBytes, _ := json.Marshal(wrpPayload)

	// Step 1: Anonymous call -> MUST return 401 Unauthorized
	reqAnon := httptest.NewRequest(http.MethodPost, "/wrp", bytes.NewReader(bodyBytes))
	reqAnon.Header.Set("Content-Type", "application/json")
	recAnon := httptest.NewRecorder()
	router.ServeHTTP(recAnon, reqAnon)

	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for anonymous POST /wrp, got %d: %s", recAnon.Code, recAnon.Body.String())
	}
	t.Logf("✓ Anonymous call to POST /wrp rejected with 401 Unauthorized: %s", recAnon.Body.String())

	// Step 2: Authenticated call with declarant role (alice)
	tokenDeclarant, _, err := authSvc.Authenticate("alice")
	if err != nil {
		t.Fatalf("authenticating alice: %v", err)
	}

	reqDecl := httptest.NewRequest(http.MethodPost, "/wrp?mandateRef=KBIS-2026-0001", bytes.NewReader(bodyBytes))
	reqDecl.Header.Set("Content-Type", "application/json")
	reqDecl.Header.Set("Authorization", "Bearer "+tokenDeclarant)
	recDecl := httptest.NewRecorder()
	router.ServeHTTP(recDecl, reqDecl)

	if recDecl.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for declarant POST /wrp, got %d: %s", recDecl.Code, recDecl.Body.String())
	}

	var respMap map[string]any
	if err := json.Unmarshal(recDecl.Body.Bytes(), &respMap); err != nil {
		t.Fatalf("unmarshalling 202 response: %v", err)
	}

	reqID, ok := respMap["requestId"].(string)
	if !ok || reqID == "" {
		t.Fatalf("expected non-empty requestId in 202 response: %v", respMap)
	}
	t.Logf("✓ Declarant call to POST /wrp returned 202 Accepted with requestId=%s", reqID)

	// Verify WRP is NOT in the registry!
	existingWRP, _ := repo.GetWRP(testID)
	if existingWRP != nil {
		t.Fatalf("CRITICAL SECURITY ERROR: WRP %s was written directly to registry before review!", testID)
	}
	t.Logf("✓ Confirmed: WRP %s does NOT exist in registry directly after submission", testID)

	// Verify Request IS in repository with status UNDER_REVIEW
	pendingReq, err := repo.GetRequest(reqID)
	if err != nil || pendingReq == nil {
		t.Fatalf("expected request %s to exist in repository: %v", reqID, err)
	}
	if pendingReq.Status != model.ReqStatusUnderReview {
		t.Fatalf("expected request status UNDER_REVIEW, got %s", pendingReq.Status)
	}
	if pendingReq.Type != model.ReqTypeCreate {
		t.Fatalf("expected request type CREATE, got %s", pendingReq.Type)
	}
	t.Logf("✓ Confirmed: Request %s exists in repository with status UNDER_REVIEW and type CREATE", reqID)

	// Step 3: Operator (claire) accepts the request
	tokenOp, _, err := authSvc.Authenticate("claire")
	if err != nil {
		t.Fatalf("authenticating claire: %v", err)
	}

	decisionPayload := map[string]any{
		"decision": "ACCEPTED",
		"reason":   "Identity check passed and mandate validated",
		// The same confirmations as the review grid of the portal.
		"checks": map[string]bool{
			"check_legal_name": true, "check_identifiers": true, "check_url": true, "check_mandate": true,
			"check_entitlements": true, "check_intermediary": true, "check_no_other_registration": true,
		},
	}
	decBody, _ := json.Marshal(decisionPayload)

	reqDecision := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/requests/%s/decision", reqID), bytes.NewReader(decBody))
	reqDecision.Header.Set("Content-Type", "application/json")
	reqDecision.Header.Set("Authorization", "Bearer "+tokenOp)
	recDecision := httptest.NewRecorder()
	router.ServeHTTP(recDecision, reqDecision)

	if recDecision.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for operator decision, got %d: %s", recDecision.Code, recDecision.Body.String())
	}
	t.Logf("✓ Operator decision accepted request %s", reqID)

	// Now verify that the WRP IS present in registry!
	finalWRP, err := repo.GetWRP(testID)
	if err != nil || finalWRP == nil {
		t.Fatalf("expected WRP %s to exist in registry after operator acceptance: %v", testID, err)
	}
	t.Logf("✓ Confirmed: WRP %s is now active in registry with version %d", testID, finalWRP.Version)
}

func TestAPI_POST_Decision_RoleRestriction(t *testing.T) {
	repo, baseDir := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, "ZGV2LWtlay1zZWNyZXQta2V5LTMyLWJ5dGVzLWxvbmchIQ==")

	// Create a dummy request in UNDER_REVIEW status
	reqID := fmt.Sprintf("req-test-decision-%d", time.Now().UnixNano())
	defer func() {
		_ = os.Remove(filepath.Join(baseDir, "requests", reqID+".json"))
	}()

	dummyReq := &model.Request{
		RequestID:     reqID,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: "FR-SIREN-123456789",
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "alice",
		BaseVersion:   0,
		Proposed: model.WalletRelyingParty{
			Identifier: "FR-SIREN-123456789",
			LegalName:  "Test Decision Corp",
			Country:    "FR",
		},
	}
	_ = repo.SaveRequest(dummyReq)

	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	router := api.NewRouter(handler, authSvc)

	// Step 1: Declarant (alice) attempts to decide request -> MUST BE 403 Forbidden
	tokenDeclarant, _, err := authSvc.Authenticate("alice")
	if err != nil {
		t.Fatalf("authenticating alice: %v", err)
	}

	decBody, _ := json.Marshal(map[string]string{
		"decision": "ACCEPTED",
		"reason":   "Attempted self-validation by a declarant",
	})

	reqDec := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/requests/%s/decision", reqID), bytes.NewReader(decBody))
	reqDec.Header.Set("Content-Type", "application/json")
	reqDec.Header.Set("Authorization", "Bearer "+tokenDeclarant)
	recDec := httptest.NewRecorder()
	router.ServeHTTP(recDec, reqDec)

	if recDec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for declarant calling decision, got %d: %s", recDec.Code, recDec.Body.String())
	}
	t.Logf("✓ Confirmed: Declarant calling POST /api/requests/{id}/decision is rejected with 403 Forbidden")

	// Step 2: Anonymous call -> MUST BE 401 Unauthorized
	reqAnon := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/requests/%s/decision", reqID), bytes.NewReader(decBody))
	reqAnon.Header.Set("Content-Type", "application/json")
	recAnon := httptest.NewRecorder()
	router.ServeHTTP(recAnon, reqAnon)

	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for anonymous calling decision, got %d: %s", recAnon.Code, recAnon.Body.String())
	}
	t.Logf("✓ Confirmed: Anonymous calling POST /api/requests/{id}/decision is rejected with 401 Unauthorized")
}

func TestAPI_GET_Mandate_AccessControl(t *testing.T) {
	repo, baseDir := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, "ZGV2LWtlay1zZWNyZXQta2V5LTMyLWJ5dGVzLWxvbmchIQ==")

	// Create dummy mandate file on disk in mandates/{id}/
	reqID := fmt.Sprintf("req-test-mandate-%d", time.Now().UnixNano())
	mandateDir := filepath.Join(repo.BaseDir(), "mandates", reqID)
	_ = os.MkdirAll(mandateDir, 0700)
	mandateFilename := "pouvoir_representation.pdf"
	mandateContent := []byte("%PDF-1.4 Mock Legal Power of Attorney for EUDI Wallet Test")
	_ = os.WriteFile(filepath.Join(mandateDir, mandateFilename), mandateContent, 0600)

	defer func() {
		_ = os.RemoveAll(mandateDir)
		_ = os.Remove(filepath.Join(baseDir, "requests", reqID+".json"))
	}()

	// Create request with mandate evidence
	dummyReq := &model.Request{
		RequestID:     reqID,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: "FR-SIREN-987654321",
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "alice",
		Evidence: []model.EvidenceEntry{
			{Kind: "power_of_attorney", Ref: "Pouvoir DG 2026", File: mandateFilename},
		},
	}
	_ = repo.SaveRequest(dummyReq)

	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	router := api.NewRouter(handler, authSvc)

	// 1. Anonymous -> 401 Unauthorized
	reqAnon := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/requests/%s/mandate", reqID), nil)
	recAnon := httptest.NewRecorder()
	router.ServeHTTP(recAnon, reqAnon)
	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for anonymous GET mandate, got %d", recAnon.Code)
	}
	t.Logf("✓ Confirmed: Anonymous GET /api/requests/{id}/mandate returns 401 Unauthorized")

	// 2. Declarant (alice) -> 403 Forbidden (Mandate is reserved for operator review)
	tokenDeclarant, _, err := authSvc.Authenticate("alice")
	if err != nil {
		t.Fatalf("authenticating alice: %v", err)
	}
	reqDecl := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/requests/%s/mandate", reqID), nil)
	reqDecl.Header.Set("Authorization", "Bearer "+tokenDeclarant)
	recDecl := httptest.NewRecorder()
	router.ServeHTTP(recDecl, reqDecl)
	if recDecl.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for declarant GET mandate, got %d", recDecl.Code)
	}
	t.Logf("✓ Confirmed: Declarant GET /api/requests/{id}/mandate returns 403 Forbidden")

	// 3. Operator (claire) -> 200 OK with content
	tokenOp, _, err := authSvc.Authenticate("claire")
	if err != nil {
		t.Fatalf("authenticating claire: %v", err)
	}
	reqOp := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/requests/%s/mandate", reqID), nil)
	reqOp.Header.Set("Authorization", "Bearer "+tokenOp)
	recOp := httptest.NewRecorder()
	router.ServeHTTP(recOp, reqOp)
	if recOp.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for operator GET mandate, got %d: %s", recOp.Code, recOp.Body.String())
	}
	if recOp.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("expected Content-Type application/pdf, got %s", recOp.Header().Get("Content-Type"))
	}
	if !bytes.Equal(recOp.Body.Bytes(), mandateContent) {
		t.Fatalf("mandate content mismatch")
	}
	t.Logf("✓ Confirmed: Operator GET /api/requests/{id}/mandate successfully downloads document (PDF, 200 OK)")
}

func TestAPI_Probes_Healthz_Readyz(t *testing.T) {
	handler, _, _ := setupTestServer(t)

	// 1. /healthz should return 200 OK
	reqHealth := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	recHealth := httptest.NewRecorder()
	handler.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 for /healthz, got %d", recHealth.Code)
	}
	if !strings.Contains(recHealth.Body.String(), `"status":"ok"`) {
		t.Fatalf("unexpected body for /healthz: %s", recHealth.Body.String())
	}

	// 2. /readyz should return 200 OK when storage is reachable
	reqReady := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	recReady := httptest.NewRecorder()
	handler.ServeHTTP(recReady, reqReady)
	if recReady.Code != http.StatusOK {
		t.Fatalf("expected 200 for /readyz, got %d", recReady.Code)
	}
	if !strings.Contains(recReady.Body.String(), `"status":"ready"`) {
		t.Fatalf("unexpected body for /readyz: %s", recReady.Body.String())
	}
	t.Logf("✓ Confirmed: /healthz and /readyz probes function correctly with storage check")
}

func TestNoWriteToRepoData(t *testing.T) {
	repoDataAbs, err := filepath.Abs("../../data")
	if err != nil {
		t.Fatalf("resolving repo data dir: %v", err)
	}
	after := snapshotDir(repoDataAbs)
	if repoDataSnapshotBefore != after {
		t.Fatalf("registrar/data was modified while the api package tests were running")
	}
}

// A mandate is a file uploaded by a declarant. Whatever was stored with it, it
// must never come back as a page of the registrar's origin: the type is decided
// from the content, and the response is a sandboxed download.
func TestAPI_GET_Mandate_NeverServedAsHTML(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, "ZGV2LWtlay1zZWNyZXQta2V5LTMyLWJ5dGVzLWxvbmchIQ==")

	reqID := fmt.Sprintf("req-test-mandate-html-%d", time.Now().UnixNano())
	payload := []byte("<html><script>alert(document.domain)</script></html>")
	if err := repo.SaveRequest(&model.Request{
		RequestID:     reqID,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: "FR-SIREN-987654321",
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "alice",
		Evidence:      []model.EvidenceEntry{{Kind: "power_of_attorney", Ref: "Mandate", File: "mandate.png"}},
	}); err != nil {
		t.Fatalf("SaveRequest: %v", err)
	}
	// As stored by a version that trusted content sniffing.
	if err := repo.SaveAttachment(&model.Attachment{
		ID:        "att-" + reqID,
		RequestID: reqID,
		Filename:  "mandate.png",
		MIMEType:  "text/html; charset=utf-8",
		SizeBytes: int64(len(payload)),
		Data:      payload,
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveAttachment: %v", err)
	}

	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	router := api.NewRouter(handler, authSvc)

	token, _, err := authSvc.Authenticate("claire")
	if err != nil {
		t.Fatalf("authenticating claire: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/requests/%s/mandate", reqID), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Content-Type %q, want application/octet-stream", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Errorf("Content-Disposition %q, want an attachment", cd)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") {
		t.Errorf("Content-Security-Policy %q, want a sandbox", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("X-Content-Type-Options missing")
	}
}

// POST /wrp takes a declaration, not a registry record: what the registrar manages
// (certificates, statuses, version, registry URI) is never read from the body.
func TestAPI_POST_WRP_ServerManagedFieldsIgnored(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, "ZGV2LWtlay1zZWNyZXQta2V5LTMyLWJ5dGVzLWxvbmchIQ==")
	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	router := api.NewRouter(handler, authSvc)

	token, _, err := authSvc.Authenticate("alice")
	if err != nil {
		t.Fatalf("authenticating alice: %v", err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/wrp?mandateRef=KBIS-2026-0001", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	const id = "FR-SIREN-000000125"
	rec := post(`{
		"identifier": "` + id + `",
		"legalName": "Forged Fields Ltd",
		"country": "FR",
		"identifiers": [{"type": "SIREN", "value": "000000125"}],
		"contact": {"email": "contact@forged.example"},
		"registryURI": "https://attacker.example/wrp/` + id + `",
		"organizationIdentifier": "NTRFR-999999999",
		"status": "REGISTERED",
		"version": 42,
		"certificates": [{"id": "forged", "type": "WRPAC", "serialHex": "01", "status": "VALID"}],
		"statusHistory": [{}],
		"services": [{
			"serviceIdentifier": "srv-01",
			"serviceTradeName": "Forged service",
			"entitlements": ["Service_Provider"],
			"status": "REVOKED"
		}]
	}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding response: %v", err)
	}
	reqID, _ := resp["requestId"].(string)
	stored, err := repo.GetRequest(reqID)
	if err != nil || stored == nil {
		t.Fatalf("request %q not stored: %v", reqID, err)
	}
	p := stored.Proposed
	if len(p.Certificates) != 0 || len(p.StatusHistory) != 0 {
		t.Errorf("submitted histories were kept: %d certificate(s), %d status entr(ies)", len(p.Certificates), len(p.StatusHistory))
	}
	if want := "http://localhost:8080/wrp/" + id; p.RegistryURI != want {
		t.Errorf("registry URI %q, want %q", p.RegistryURI, want)
	}
	if p.OrganizationIdentifier != "" || p.Version != 0 || p.Status == model.WRPStatusRegistered {
		t.Errorf("submitted organisation identifier, version or status kept: %q, %d, %q", p.OrganizationIdentifier, p.Version, p.Status)
	}
	if len(p.Services) != 1 || p.Services[0].Status != "ACTIVE" {
		t.Errorf("submitted service status kept: %+v", p.Services)
	}

	if rec := post(`{"identifier": "FR-SIREN-000000133", "legalName": "X", "country": "FR", "isAdmin": true}`); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field: HTTP %d, want 400", rec.Code)
	}
	if rec := post(`{"identifier": "FR-SIREN-000000133", "legalName": "X", "country": "FR"} {"second": 1}`); rec.Code != http.StatusBadRequest {
		t.Errorf("two JSON values: HTTP %d, want 400", rec.Code)
	}
}
