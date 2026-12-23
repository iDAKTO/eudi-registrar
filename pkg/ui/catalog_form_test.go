// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func setupTestCatalogServer(t *testing.T) (*httptest.Server, *catalogclient.Client) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/catalog/version":
			_ = json.NewEncoder(w).Encode(catalogclient.VersionResponse{
				CatalogVersion: "cat-v1.0.0",
				DoctypesCount:  2,
			})
		case r.URL.Path == "/api/v1/catalog/attestations":
			_ = json.NewEncoder(w).Encode(catalogclient.AttestationListResponse{
				CatalogVersion: "cat-v1.0.0",
				Attestations: []catalogclient.AttestationSummary{
					{
						Doctype: "eu.europa.ec.eudi.pid.1",
						Format:  "mso_mdoc",
						Type:    "eu.europa.ec.eudi.pid.1",
						Label: &catalogclient.AttestationLabel{
							FR: "Données d'identification personnelle (PID mdoc)",
							EN: "Person Identification Data (PID mdoc)",
						},
					},
					{
						Doctype: "eu.europa.ec.eudi.pid.1-sdjwt",
						Format:  "dc+sd-jwt",
						Type:    "urn:eudi:pid:1",
						Label: &catalogclient.AttestationLabel{
							FR: "Person identification data (PID SD-JWT)",
							EN: "Person Identification Data (PID SD-JWT)",
						},
					},
				},
			})
		case strings.HasPrefix(r.URL.Path, "/api/v1/catalog/attestations/") && strings.HasSuffix(r.URL.Path, "/claims"):
			parts := strings.Split(r.URL.Path, "/")
			doctype := parts[len(parts)-2]
			if doctype == "eu.europa.ec.eudi.pid.1" {
				_ = json.NewEncoder(w).Encode(catalogclient.ClaimsResponse{
					CatalogVersion: "cat-v1.0.0",
					Doctype:        doctype,
					Claims: []catalogclient.CatalogClaim{
						{
							Namespace: "eu.europa.ec.eudi.pid.1",
							Element:   "family_name",
							Path:      []any{"eu.europa.ec.eudi.pid.1", "family_name"},
							Mandatory: true,
						},
						{
							Namespace: "eu.europa.ec.eudi.pid.1",
							Element:   "given_name",
							Path:      []any{"eu.europa.ec.eudi.pid.1", "given_name"},
							Mandatory: true,
						},
					},
				})
			} else if doctype == "eu.europa.ec.eudi.pid.1-sdjwt" {
				_ = json.NewEncoder(w).Encode(catalogclient.ClaimsResponse{
					CatalogVersion: "cat-v1.0.0",
					Doctype:        doctype,
					Claims: []catalogclient.CatalogClaim{
						{
							Element:   "address",
							Path:      []any{"address"},
							Mandatory: false,
							Children: []catalogclient.CatalogChildClaim{
								{Name: "locality", Mandatory: false},
								{Name: "postal_code", Mandatory: false},
							},
						},
					},
				})
			} else {
				http.NotFound(w, r)
			}
		case r.URL.Path == "/api/v1/catalog/validate":
			var valReq catalogclient.ValidateRequest
			_ = json.NewDecoder(r.Body).Decode(&valReq)
			var validatedCreds []catalogclient.ValidatedCredential
			allValid := true
			for _, c := range valReq.Credentials {
				dt := c.Meta.DoctypeValue
				if dt == "" && len(c.Meta.VctValues) > 0 {
					dt = c.Meta.VctValues[0]
				}
				isKnown := dt == "eu.europa.ec.eudi.pid.1" || dt == "eu.europa.ec.eudi.pid.1-sdjwt" || dt == "urn:eudi:pid:1"
				vc := catalogclient.ValidatedCredential{
					ID:            c.ID,
					KnownDoctype:  isKnown,
					FormatMatches: isKnown,
				}
				for _, cl := range c.Claims {
					st := "ok"
					if !isKnown {
						st = "unknown"
					}
					vc.Claims = append(vc.Claims, catalogclient.ValidatedClaim{
						Path:   cl.Path,
						Status: st,
					})
				}
				if !isKnown {
					allValid = false
				}
				validatedCreds = append(validatedCreds, vc)
			}
			_ = json.NewEncoder(w).Encode(catalogclient.ValidateResponse{
				CatalogVersion: "cat-v1.0.0",
				Valid:          allValid,
				Credentials:    validatedCreds,
			})
		default:
			http.NotFound(w, r)
		}
	}))

	client, err := catalogclient.NewClient(catalogclient.Config{
		BaseURL: server.URL,
	})
	if err != nil {
		t.Fatalf("failed to create catalog client: %v", err)
	}

	return server, client
}

func setupTestEnvWithCatalog(t *testing.T, catalogClient *catalogclient.Client) (http.Handler, *repository.FileRepository, *auth.Service, string) {
	t.Helper()
	tempDir := t.TempDir()

	usersJSON := `[
		{
			"username": "declarant_alice",
			"displayName": "Alice Dupont",
			"email": "alice.dupont@test-corp.example",
			"role": "declarant",
			"wrpIdentifiers": ["FR-SIREN-000000026"]
		},
		{
			"username": "operator_bob",
			"displayName": "Bob Martin",
			"email": "bob.martin@cad.example",
			"role": "operator"
		}
	]`
	_ = os.WriteFile(filepath.Join(tempDir, "users.json"), []byte(usersJSON), 0644)
	_ = os.MkdirAll(filepath.Join(tempDir, "wrp"), 0755)
	_ = os.MkdirAll(filepath.Join(tempDir, "requests"), 0755)

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository failed: %v", err)
	}
	authSvc := auth.NewService(repo, "test-kek-secret-must-be-32-bytes!")

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler failed: %v", err)
	}
	uiHandler.SetAuthService(authSvc)
	if catalogClient != nil {
		uiHandler.SetCatalogClient(catalogClient)
		uiHandler.SetCatalogValidator(catalogClient)
	}

	apiHandler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	if catalogClient != nil {
		apiHandler.SetCatalogValidator(catalogClient)
	}

	router := api.NewRouter(apiHandler, authSvc, uiHandler)

	sessionToken, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}
	return router, repo, authSvc, sessionToken
}

func TestCatalogProxyHandlers(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, _, _, sessionToken := setupTestEnvWithCatalog(t, catClient)
	signedIn := func(req *http.Request) *http.Request {
		req.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
		return req
	}

	// 1. GET /api/catalog/attestations -> 200 with list
	req := signedIn(httptest.NewRequest(http.MethodGet, "/api/catalog/attestations", nil))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp catalogclient.AttestationListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshalling list response: %v", err)
	}
	if len(listResp.Attestations) != 2 {
		t.Errorf("expected 2 attestations, got %d", len(listResp.Attestations))
	}

	// 2. GET /api/catalog/attestations/{doctype}/claims -> 200 with claims
	reqClaims := signedIn(httptest.NewRequest(http.MethodGet, "/api/catalog/attestations/eu.europa.ec.eudi.pid.1/claims", nil))
	recClaims := httptest.NewRecorder()
	router.ServeHTTP(recClaims, reqClaims)

	if recClaims.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", recClaims.Code, recClaims.Body.String())
	}
	var claimsResp catalogclient.ClaimsResponse
	if err := json.Unmarshal(recClaims.Body.Bytes(), &claimsResp); err != nil {
		t.Fatalf("unmarshalling claims response: %v", err)
	}
	if len(claimsResp.Claims) != 2 {
		t.Errorf("expected 2 claims, got %d", len(claimsResp.Claims))
	}

	// 3. Test when catalog client is nil / unavailable -> 503
	routerNoCat, _, _, noCatToken := setupTestEnvWithCatalog(t, nil)
	reqFail := httptest.NewRequest(http.MethodGet, "/api/catalog/attestations", nil)
	reqFail.AddCookie(&http.Cookie{Name: "session_token", Value: noCatToken})
	recFail := httptest.NewRecorder()
	routerNoCat.ServeHTTP(recFail, reqFail)

	if recFail.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 Service Unavailable, got %d", recFail.Code)
	}
}

func TestNewRequest_CatalogUnavailable(t *testing.T) {
	// Setup with an unavailable catalog URL
	deadClient, _ := catalogclient.NewClient(catalogclient.Config{
		BaseURL: "http://127.0.0.1:54321", // closed port
	})

	router, _, _, sessionToken := setupTestEnvWithCatalog(t, deadClient)

	req := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	body := html.UnescapeString(rec.Body.String())
	if !strings.Contains(body, "Attestation catalogue unavailable") && !strings.Contains(body, "attestation catalogue is currently unreachable") {
		t.Errorf("expected catalog error banner in HTML, not found in body")
	}
	if !strings.Contains(body, "disabled") {
		t.Errorf("expected disabled attribute on button in HTML")
	}
	if !strings.Contains(body, "Submission disabled") {
		t.Errorf("expected 'Submission disabled' text in HTML")
	}
}

func TestNewRequest_CatalogAvailable(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, _, _, sessionToken := setupTestEnvWithCatalog(t, catClient)

	req := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	body := rec.Body.String()
	// Must not show error banner
	if strings.Contains(body, "Attestation catalogue unavailable") {
		t.Errorf("unexpected error banner when catalog is available")
	}
	// Must show catalog select options
	if !strings.Contains(body, "eu.europa.ec.eudi.pid.1") {
		t.Errorf("expected catalog doctype in select options, got: %s", body)
	}
	if !strings.Contains(body, "Other attestation (off-catalogue)...") {
		t.Errorf("expected 'Other attestation (off-catalogue)...' option, got: %s", body)
	}
}

func TestNewRequest_SubmitJSONClaimPaths(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// Fetch CSRF token
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	var csrfCookie *http.Cookie
	for _, c := range recGet.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
			break
		}
	}
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)

	// Submit with JSON array paths in claims
	formData := url.Values{
		"csrf_token":            {csrfVal},
		"confirm_accuracy":      {"true"}, // commitment ticked
		"legal_name":            {"Test Bank SAS"},
		"trade_name":            {"Test Bank"},
		"country":               {"FR"},
		"id_type":               {"SIREN"},
		"id_value":              {"000000026"},
		"url":                   {"https://www.testbank.example"},
		"contact_email":         {"contact@testbank.example"},
		"mandate_ref":           {"KBIS Greffe 2026-12345"},
		"no_other_registration": {"true"},
		"service_name":          {"Service Onboarding"},
		"privacy_policy":        {"https://www.testbank.example/privacy"},
		"purpose_fr":            {"Vérification d'identité"},
		"purpose_en":            {"Identity verification"},
		"catalog_attestation":   {"eu.europa.ec.eudi.pid.1-sdjwt"},
		"entitlements":          {"Service_Provider"},
		"cred_format":           {"dc+sd-jwt"},
		"cred_type":             {"urn:eudi:pid:1"},
		"claims": {
			`["address", "locality"]`,
			`["address", "postal_code"]`,
		},
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formData.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		reqPost.AddCookie(csrfCookie)
	}
	recPost := httptest.NewRecorder()

	router.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", recPost.Code, recPost.Body.String())
	}

	loc := recPost.Header().Get("Location")
	parts := strings.Split(loc, "/")
	reqID := strings.Split(parts[len(parts)-1], "?")[0]

	reqObj, err := repo.GetRequest(reqID)
	if err != nil || reqObj == nil {
		t.Fatalf("failed to retrieve created request %s: %v", reqID, err)
	}

	srv := reqObj.Proposed.Services[0]
	iuse := srv.IntendedUses[0]
	if len(iuse.Credentials) != 1 {
		t.Fatalf("expected 1 credential, got %d", len(iuse.Credentials))
	}
	cred := iuse.Credentials[0]
	if cred.Format != "dc+sd-jwt" {
		t.Errorf("expected format dc+sd-jwt, got %s", cred.Format)
	}
	if len(cred.Claims) != 2 {
		t.Fatalf("expected 2 claims, got %d", len(cred.Claims))
	}

	expectedPath0 := []any{"address", "locality"}
	if !reflect.DeepEqual(cred.Claims[0].Path, expectedPath0) {
		t.Errorf("expected claim 0 path %v, got %v", expectedPath0, cred.Claims[0].Path)
	}

	expectedPath1 := []any{"address", "postal_code"}
	if !reflect.DeepEqual(cred.Claims[1].Path, expectedPath1) {
		t.Errorf("expected claim 1 path %v, got %v", expectedPath1, cred.Claims[1].Path)
	}
}

func TestNewRequest_SubmitOutsideCatalogue(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// Fetch CSRF token
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	var csrfCookie *http.Cookie
	for _, c := range recGet.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
			break
		}
	}
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)

	// Submit with an off-catalogue attestation (__custom__)
	formData := url.Values{
		"csrf_token":            {csrfVal},
		"confirm_accuracy":      {"true"}, // commitment ticked
		"legal_name":            {"Custom Corp SAS"},
		"trade_name":            {"Custom Corp"},
		"country":               {"FR"},
		"id_type":               {"SIREN"},
		"id_value":              {"000000026"},
		"url":                   {"https://www.customcorp.example"},
		"contact_email":         {"contact@customcorp.example"},
		"mandate_ref":           {"Pouvoir DG 2026-987"},
		"no_other_registration": {"true"},
		"service_name":          {"Service Badging"},
		"privacy_policy":        {"https://www.customcorp.example/privacy"},
		"purpose_fr":            {"Badging d'accès"},
		"purpose_en":            {"Access badging"},
		"catalog_attestation":   {"__custom__"},
		"entitlements":          {"Service_Provider"},
		"custom_cred_format":    {"dc+sd-jwt"},
		"custom_cred_type":      {"urn:custom:company:badge:1"},
		"custom_claims_lines": {
			"[\"badge_id\"]\n[\"employee\", \"level\"]\nsimple_claim",
		},
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formData.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		reqPost.AddCookie(csrfCookie)
	}
	recPost := httptest.NewRecorder()

	router.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", recPost.Code, recPost.Body.String())
	}

	loc := recPost.Header().Get("Location")
	parts := strings.Split(loc, "/")
	reqID := strings.Split(parts[len(parts)-1], "?")[0]

	reqObj, err := repo.GetRequest(reqID)
	if err != nil || reqObj == nil {
		t.Fatalf("failed to retrieve created request %s: %v", reqID, err)
	}

	srv := reqObj.Proposed.Services[0]
	iuse := srv.IntendedUses[0]
	if len(iuse.Credentials) != 1 {
		t.Fatalf("expected 1 credential, got %d", len(iuse.Credentials))
	}
	cred := iuse.Credentials[0]
	if cred.Type != "urn:custom:company:badge:1" {
		t.Errorf("expected type urn:custom:company:badge:1, got %s", cred.Type)
	}
	if cred.Format != "dc+sd-jwt" {
		t.Errorf("expected format dc+sd-jwt, got %s", cred.Format)
	}
	if len(cred.Claims) != 3 {
		t.Fatalf("expected 3 claims, got %d", len(cred.Claims))
	}

	expected0 := []any{"badge_id"}
	if !reflect.DeepEqual(cred.Claims[0].Path, expected0) {
		t.Errorf("expected claim 0 path %v, got %v", expected0, cred.Claims[0].Path)
	}
	expected1 := []any{"employee", "level"}
	if !reflect.DeepEqual(cred.Claims[1].Path, expected1) {
		t.Errorf("expected claim 1 path %v, got %v", expected1, cred.Claims[1].Path)
	}
	expected2 := []any{"simple_claim"}
	if !reflect.DeepEqual(cred.Claims[2].Path, expected2) {
		t.Errorf("expected claim 2 path %v, got %v", expected2, cred.Claims[2].Path)
	}

	// Verify validator produces WARN for unknown attestation (non-blocking)
	foundWarn := false
	for _, check := range reqObj.Checks {
		if check.Result == "WARN" && strings.Contains(check.Detail, "attestation not covered by the catalogue") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Errorf("expected WARN report for unknown attestation, got: %+v", reqObj.Checks)
	}
}

func TestCatalogForm_SubmitMultipleCredentials(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)

	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	var csrfCookie *http.Cookie
	for _, c := range recGet.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
			break
		}
	}
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)

	// Multi-credentials JSON containing both PID (mso_mdoc) and mDL (mso_mdoc)
	credsPayload := `[
		{
			"format": "mso_mdoc",
			"type": "eu.europa.ec.eudi.pid.1",
			"claims": [
				{"path": ["eu.europa.ec.eudi.pid.1", "family_name"]},
				{"path": ["eu.europa.ec.eudi.pid.1", "given_name"]}
			]
		},
		{
			"format": "mso_mdoc",
			"type": "org.iso.18013.5.1.mDL",
			"claims": [
				{"path": ["org.iso.18013.5.1.mDL", "driving_privileges"]}
			]
		}
	]`

	formData := url.Values{
		"csrf_token":            {csrfVal},
		"confirm_accuracy":      {"true"}, // commitment ticked
		"legal_name":            {"Multi Mobility Corp"},
		"trade_name":            {"Multi Mobility"},
		"country":               {"FR"},
		"id_type":               {"SIREN"},
		"id_value":              {"123456789"},
		"url":                   {"https://www.mobility.example"},
		"contact_email":         {"contact@mobility.example"},
		"mandate_ref":           {"KBIS Mobility 2026"},
		"no_other_registration": {"true"},
		"service_name":          {"Vehicle Rental"},
		"privacy_policy":        {"https://www.mobility.example/privacy"},
		"purpose_fr":            {"Vérification permis et identité"},
		"purpose_en":            {"License and identity check"},
		"entitlements":          {"Service_Provider"},
		"credentials_json":      {credsPayload},
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formData.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		reqPost.AddCookie(csrfCookie)
	}
	recPost := httptest.NewRecorder()

	router.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", recPost.Code, recPost.Body.String())
	}

	loc := recPost.Header().Get("Location")
	parts := strings.Split(loc, "/")
	reqID := strings.Split(parts[len(parts)-1], "?")[0]

	reqObj, err := repo.GetRequest(reqID)
	if err != nil || reqObj == nil {
		t.Fatalf("failed to retrieve created request %s: %v", reqID, err)
	}

	srv := reqObj.Proposed.Services[0]
	iuse := srv.IntendedUses[0]
	if len(iuse.Credentials) != 2 {
		t.Fatalf("expected 2 credentials in intended use, got %d", len(iuse.Credentials))
	}

	// Credential 0: PID
	cred0 := iuse.Credentials[0]
	if cred0.Type != "eu.europa.ec.eudi.pid.1" || cred0.Format != "mso_mdoc" {
		t.Errorf("cred0 mismatch: %+v", cred0)
	}
	if len(cred0.Claims) != 2 {
		t.Errorf("expected 2 claims in cred0, got %d", len(cred0.Claims))
	}

	// Credential 1: mDL
	cred1 := iuse.Credentials[1]
	if cred1.Type != "org.iso.18013.5.1.mDL" || cred1.Format != "mso_mdoc" {
		t.Errorf("cred1 mismatch: %+v", cred1)
	}
	if len(cred1.Claims) != 1 {
		t.Errorf("expected 1 claim in cred1, got %d", len(cred1.Claims))
	}
}

func createTestCertPEM(t *testing.T, cn, org, country string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(123456789),
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{org},
			Country:      []string{country},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestNewRequest_PrePopulateFromExistingWRP(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// Seed an existing WRP for Alice
	existingWRP := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000026",
		LegalName:  "Test Corp Active SAS",
		TradeName:  "Test Corp",
		Country:    "FR",
		URL:        "https://www.test-corp.example",
		Status:     model.WRPStatusRegistered,
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000026"},
		},
		Contact: &model.ElectronicAddress{
			Email: "contact@test-corp.example",
			Phone: "+33 1 99 00 12 34",
			URI:   "https://www.test-corp.example/contact",
		},
		LegalRepresentative: &model.LegalRepresentative{
			Name:  "Alice Dupont",
			Role:  "Chair",
			Email: "alice.dupont@test-corp.example",
			Phone: "+33 6 39 98 00 01",
		},
		SupervisoryAuthority: model.SupervisoryAuthority{
			Name:    "CNIL",
			Country: "FR",
			URI:     "https://dpa.example",
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-onboarding",
				ServiceTradeName:  "Portail Onboarding",
				Status:            "ACTIVE",
				Entitlements:      []string{"Service_Provider"},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "use-pid-01",
						Purpose: []model.LanguageString{
							{Lang: "fr", Value: "Vérification initiale d'identité"},
							{Lang: "en", Value: "Initial identity check"},
						},
						PrivacyPolicy: model.Policy{
							PolicyURI: "https://www.test-corp.example/privacy",
						},
						Credentials: []model.Credential{
							{
								Format: "mso_mdoc",
								Type:   "eu.europa.ec.eudi.pid.1",
								Claims: []model.Claim{
									{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name"}},
								},
							},
						},
					},
				},
			},
		},
	}
	if err := repo.SaveWRP(existingWRP); err != nil {
		t.Fatalf("failed to save existing WRP: %v", err)
	}

	// 1. GET /declarant/new-request?from_wrp=FR-SIREN-000000026&service_id=srv-onboarding
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request?from_wrp=FR-SIREN-000000026&service_id=srv-onboarding", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", recGet.Code)
	}

	body := recGet.Body.String()

	// Verify banner and pre-populated values
	if !strings.Contains(body, "change of intended uses for: Test Corp Active SAS") {
		t.Errorf("expected banner for existing WRP in body")
	}
	if !strings.Contains(body, `value="Test Corp Active SAS"`) {
		t.Errorf("expected legal_name pre-filled in body")
	}
	if !strings.Contains(body, `value="000000026"`) {
		t.Errorf("expected SIREN pre-filled in body")
	}
	if !strings.Contains(body, `value="Portail Onboarding"`) {
		t.Errorf("expected service_name pre-filled in body")
	}
	if !strings.Contains(body, "initial-credentials-data") || !strings.Contains(body, "eu.europa.ec.eudi.pid.1") {
		t.Errorf("expected initial-credentials-data JSON containing PID in body")
	}
	if !strings.Contains(body, "initial-provided-data") || !strings.Contains(body, "Service_Provider") {
		t.Errorf("expected initial-provided-data JSON containing Service_Provider in body")
	}

	// 2. Submit modified request with an added claim
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)
	var csrfCookie *http.Cookie
	for _, c := range recGet.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
			break
		}
	}

	modifiedCredsJSON := `[
		{
			"format": "mso_mdoc",
			"type": "eu.europa.ec.eudi.pid.1",
			"claims": [
				{"path": ["eu.europa.ec.eudi.pid.1", "family_name"]},
				{"path": ["eu.europa.ec.eudi.pid.1", "given_name"]}
			]
		}
	]`

	formData := url.Values{
		"csrf_token":            {csrfVal},
		"confirm_accuracy":      {"true"}, // commitment ticked
		"from_wrp":              {"FR-SIREN-000000026"},
		"wrp_identifier":        {"FR-SIREN-000000026"},
		"service_id":            {"srv-onboarding"},
		"intended_use_id":       {"use-pid-01"},
		"entitlements":          {"Service_Provider"},
		"legal_name":            {"Test Corp Active SAS"},
		"trade_name":            {"Test Corp"},
		"country":               {"FR"},
		"id_type":               {"SIREN"},
		"id_value":              {"000000026"},
		"url":                   {"https://www.test-corp.example"},
		"contact_email":         {"contact@test-corp.example"},
		"no_other_registration": {"true"},
		"service_name":          {"Portail Onboarding"},
		"privacy_policy":        {"https://www.test-corp.example/privacy"},
		"purpose_fr":            {"Vérification d'identité étendue"},
		"purpose_en":            {"Extended identity check"},
		"credentials_json":      {modifiedCredsJSON},
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formData.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		reqPost.AddCookie(csrfCookie)
	}
	recPost := httptest.NewRecorder()

	router.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", recPost.Code, recPost.Body.String())
	}

	loc := recPost.Header().Get("Location")
	parts := strings.Split(loc, "/")
	reqID := strings.Split(parts[len(parts)-1], "?")[0]

	reqObj, err := repo.GetRequest(reqID)
	if err != nil || reqObj == nil {
		t.Fatalf("failed to retrieve created request %s: %v", reqID, err)
	}

	if reqObj.WRPIdentifier != "FR-SIREN-000000026" {
		t.Errorf("expected WRPIdentifier to be FR-SIREN-000000026, got %s", reqObj.WRPIdentifier)
	}
	submittedSrv := reqObj.Proposed.Services[0]
	submittedCreds := submittedSrv.IntendedUses[0].Credentials
	if len(submittedCreds) != 1 || len(submittedCreds[0].Claims) != 2 {
		t.Errorf("expected 1 credential with 2 claims, got: %+v", submittedCreds)
	}
}

func TestWRPAC_OpenSSLText_ServiceDetailAndCertificates(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, _, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// Create a test certificate
	certPEM := createTestCertPEM(t, "Portail Test", "Test Org SAS", "FR")

	// Verify crypto.FormatCertOpenSSLText directly
	text := crypto.FormatCertOpenSSLText(certPEM)
	if !strings.Contains(text, "Certificate:") || !strings.Contains(text, "Subject:") {
		t.Errorf("expected Certificate: and Subject: in OpenSSL text output, got:\n%s", text)
	}

	serialHex := "01a2b3c4d5e6"
	wrpID := "FR-SIREN-000000026"

	// Seed WRP with WRPAC certificate
	wrp := &model.WalletRelyingParty{
		Identifier: wrpID,
		LegalName:  "Test Org SAS",
		TradeName:  "Test Org",
		Country:    "FR",
		Status:     model.WRPStatusRegistered,
		Certificates: []model.CertificateHistoryEntry{
			{
				Type:      "WRPAC",
				SerialHex: serialHex,
				Status:    "VALID",
			},
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-01",
				ServiceTradeName:  "Portail Test",
				Status:            "ACTIVE",
			},
		},
	}
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("failed to save WRP: %v", err)
	}

	// Save cert PEM in repo
	if err := repo.SaveWRPACCert(wrpID, serialHex, certPEM, certPEM); err != nil {
		t.Fatalf("failed to save WRPAC cert PEM: %v", err)
	}

	// 1. Check GET /services/FR-SIREN-000000026/srv-01 (service detail)
	reqSrv := httptest.NewRequest(http.MethodGet, "/services/FR-SIREN-000000026/srv-01", nil)
	recSrv := httptest.NewRecorder()
	router.ServeHTTP(recSrv, reqSrv)
	if recSrv.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /services/FR-SIREN-000000026/srv-01, got %d", recSrv.Code)
	}
	bodySrv := recSrv.Body.String()
	if !strings.Contains(bodySrv, "OpenSSL description (x509 -text)") {
		t.Errorf("expected OpenSSL description summary in /services/FR-SIREN-000000026/srv-01")
	}
	if !strings.Contains(bodySrv, "Portail Test") {
		t.Errorf("expected Subject CN in /services/srv-01")
	}
	if !strings.Contains(bodySrv, "Edit intended uses / Request a new WRPRC") {
		t.Errorf("expected action button in /services/srv-01")
	}

	// 2. Check GET /declarant/certificates?wrp=FR-SIREN-000000026
	reqCert := httptest.NewRequest(http.MethodGet, "/declarant/certificates?wrp=FR-SIREN-000000026", nil)
	reqCert.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recCert := httptest.NewRecorder()
	router.ServeHTTP(recCert, reqCert)
	if recCert.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /declarant/certificates, got %d", recCert.Code)
	}
	bodyCert := recCert.Body.String()
	if !strings.Contains(bodyCert, "OpenSSL description of the WRPAC certificate") {
		t.Errorf("expected OpenSSL description summary in /declarant/certificates")
	}
	if !strings.Contains(bodyCert, "Portail Test") {
		t.Errorf("expected Subject CN in /declarant/certificates")
	}
}

func TestCatalogValidate_API(t *testing.T) {
	catalogServer, catalogClient := setupTestCatalogServer(t)
	defer catalogServer.Close()

	router, _, authSvc, sessionToken := setupTestEnvWithCatalog(t, catalogClient)

	// 1. Valid request with PID and mDL
	payloadValid := `{
		"credentials": [
			{
				"id": "cred_0",
				"format": "mso_mdoc",
				"meta": { "doctype_value": "eu.europa.ec.eudi.pid.1" },
				"claims": [
					{ "id": "c1", "path": ["eu.europa.ec.eudi.pid.1", "family_name"] },
					{ "id": "c2", "path": ["eu.europa.ec.eudi.pid.1~given_name"] }
				]
			}
		]
	}`

	req := httptest.NewRequest(http.MethodPost, "/api/catalog/validate", strings.NewReader(payloadValid))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(sessionToken))
	req.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp catalogclient.ValidateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if !resp.Valid {
		t.Errorf("expected valid=true, got false")
	}
	if len(resp.Credentials) != 1 {
		t.Fatalf("expected 1 credential, got %d", len(resp.Credentials))
	}
	if !resp.Credentials[0].KnownDoctype {
		t.Errorf("expected known doctype")
	}

	// 2. Invalid request with unknown doctype
	payloadInvalid := `{
		"credentials": [
			{
				"id": "cred_unknown",
				"format": "mso_mdoc",
				"meta": { "doctype_value": "org.unknown.credential.1" },
				"claims": [
					{ "id": "c1", "path": ["some_claim"] }
				]
			}
		]
	}`

	reqInv := httptest.NewRequest(http.MethodPost, "/api/catalog/validate", strings.NewReader(payloadInvalid))
	reqInv.Header.Set("Content-Type", "application/json")
	reqInv.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(sessionToken))
	reqInv.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recInv := httptest.NewRecorder()
	router.ServeHTTP(recInv, reqInv)

	if recInv.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", recInv.Code, recInv.Body.String())
	}

	var respInv catalogclient.ValidateResponse
	if err := json.Unmarshal(recInv.Body.Bytes(), &respInv); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if respInv.Valid {
		t.Errorf("expected valid=false for unknown doctype")
	}
}

func TestRequestDetail_OperatorBanner(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, _ := setupTestEnvWithCatalog(t, catClient)

	// Create a test request
	// The request is alice's registration request for an organisation that is not registered
	// yet: a declarant reads those, and the requests of the organisations they are linked to.
	req := &model.RegistrationRequest{
		RequestID:     "req-test-instruction-banner",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: "FR-SIREN-123456789",
		SubmittedBy:   "declarant_alice",
		Status:        "UNDER_REVIEW",
		Proposed: model.WalletRelyingParty{
			Identifier: "FR-SIREN-123456789",
			LegalName:  "Entreprise Test",
		},
	}
	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("failed to save request: %v", err)
	}

	// 1. Operator user viewing /declarant/requests/{id} -> should see operator instruction banner
	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("auth operator failed: %v", err)
	}

	rOp := httptest.NewRequest(http.MethodGet, "/declarant/requests/req-test-instruction-banner", nil)
	rOp.AddCookie(&http.Cookie{Name: "session_token", Value: opToken})
	recOp := httptest.NewRecorder()
	router.ServeHTTP(recOp, rOp)

	if recOp.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", recOp.Code, recOp.Body.String())
	}
	bodyOp := recOp.Body.String()
	if !strings.Contains(bodyOp, "Operator Portal — Review of this application") {
		t.Errorf("operator should see the instruction banner")
	}
	if !strings.Contains(bodyOp, "/operator/requests/req-test-instruction-banner") {
		t.Errorf("operator banner should link to /operator/requests/req-test-instruction-banner")
	}
	if !strings.Contains(bodyOp, "Under review") && !strings.Contains(bodyOp, "Under review") {
		t.Errorf("should display formatted badge for UNDER_REVIEW")
	}

	// 2. Declarant user viewing /declarant/requests/{id} -> should NOT see operator banner
	decToken, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("auth declarant failed: %v", err)
	}

	rDec := httptest.NewRequest(http.MethodGet, "/declarant/requests/req-test-instruction-banner", nil)
	rDec.AddCookie(&http.Cookie{Name: "session_token", Value: decToken})
	recDec := httptest.NewRecorder()
	router.ServeHTTP(recDec, rDec)

	if recDec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", recDec.Code, recDec.Body.String())
	}
	bodyDec := recDec.Body.String()
	if strings.Contains(bodyDec, "Operator Portal — Review of this application") {
		t.Errorf("declarant should NOT see the operator instruction banner")
	}
}

func TestNewRequest_ModifyPIDProviderService_PreservesEntitlementsAndProvidedAttestations(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// Seed existing registered WRP with PID_Provider service
	existingWRP := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000026",
		LegalName:  "PID Issuer Corp SAS",
		TradeName:  "PID Issuer Corp",
		Country:    "FR",
		URL:        "https://www.pid-issuer.example",
		Status:     model.WRPStatusRegistered,
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000026"},
		},
		Contact: &model.ElectronicAddress{
			Email: "contact@pid-issuer.example",
		},
		LegalRepresentative: &model.LegalRepresentative{
			Name:  "Alice Dupont",
			Role:  "Chair",
			Email: "alice.dupont@pid-issuer.example",
		},
		SupervisoryAuthority: model.SupervisoryAuthority{
			Name:    "CNIL",
			Country: "FR",
			URI:     "https://dpa.example",
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-pid-issuer",
				ServiceTradeName:  "PID Issuance Service",
				Status:            "ACTIVE",
				Entitlements:      []string{"PID_Provider"},
				SubEntitlements:   []string{"https://uri.etsi.org/19475/SubEntitlement/PID"},
				ProvidesAttestations: []model.ProvidedAttestation{
					{
						Format: "mso_mdoc",
						Type:   "eu.europa.ec.eudi.pid.1",
					},
				},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "use-pid-01",
						Purpose: []model.LanguageString{
							{Lang: "fr", Value: "Émission initiale de PID"},
							{Lang: "en", Value: "Initial PID issuance"},
						},
						PrivacyPolicy: model.Policy{
							PolicyURI: "https://www.pid-issuer.example/privacy",
						},
					},
				},
			},
		},
	}
	if err := repo.SaveWRP(existingWRP); err != nil {
		t.Fatalf("failed to save existing WRP: %v", err)
	}

	// 1. GET /declarant/new-request?from_wrp=FR-SIREN-000000026&service_id=srv-pid-issuer
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request?from_wrp=FR-SIREN-000000026&service_id=srv-pid-issuer", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", recGet.Code)
	}

	body := recGet.Body.String()
	if !strings.Contains(body, "initial-provided-data") || !strings.Contains(body, "PID_Provider") {
		t.Errorf("expected initial-provided-data JSON containing PID_Provider in body")
	}
	if !strings.Contains(body, "eu.europa.ec.eudi.pid.1") {
		t.Errorf("expected initial-provided-data JSON containing eu.europa.ec.eudi.pid.1 in body")
	}

	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)
	var csrfCookie *http.Cookie
	for _, c := range recGet.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
			break
		}
	}

	// 2. Reject POST if entitlements are missing
	formDataNoEnt := url.Values{
		"csrf_token":                  {csrfVal},
		"confirm_accuracy":            {"true"}, // commitment ticked
		"from_wrp":                    {"FR-SIREN-000000026"},
		"wrp_identifier":              {"FR-SIREN-000000026"},
		"service_id":                  {"srv-pid-issuer"},
		"intended_use_id":             {"use-pid-01"},
		"service_name":                {"PID Issuance Service"},
		"purpose_fr":                  {"Nouvelle finalité d'émission de PID"},
		"purpose_en":                  {"New PID issuance purpose"},
		"provided_attestation_format": {"mso_mdoc"},
		"provided_attestation_type":   {"eu.europa.ec.eudi.pid.1"},
	}
	reqPostNoEnt := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formDataNoEnt.Encode()))
	reqPostNoEnt.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPostNoEnt.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		reqPostNoEnt.AddCookie(csrfCookie)
	}
	recPostNoEnt := httptest.NewRecorder()
	router.ServeHTTP(recPostNoEnt, reqPostNoEnt)
	if recPostNoEnt.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request when entitlements are missing, got %d", recPostNoEnt.Code)
	}

	// 3. Reject POST if provided_attestations are missing on issuer service
	formDataNoPA := url.Values{
		"csrf_token":       {csrfVal},
		"confirm_accuracy": {"true"}, // commitment ticked
		"from_wrp":         {"FR-SIREN-000000026"},
		"wrp_identifier":   {"FR-SIREN-000000026"},
		"service_id":       {"srv-pid-issuer"},
		"intended_use_id":  {"use-pid-01"},
		"entitlements":     {"PID_Provider"},
		"service_name":     {"PID Issuance Service"},
		"purpose_fr":       {"Nouvelle finalité d'émission de PID"},
		"purpose_en":       {"New PID issuance purpose"},
	}
	reqPostNoPA := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formDataNoPA.Encode()))
	reqPostNoPA.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPostNoPA.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		reqPostNoPA.AddCookie(csrfCookie)
	}
	recPostNoPA := httptest.NewRecorder()
	router.ServeHTTP(recPostNoPA, reqPostNoPA)
	if recPostNoPA.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request when provided_attestations are missing, got %d", recPostNoPA.Code)
	}

	// 4. Submit purpose modification on existing PID_Provider service with pre-filled entitlements and provided_attestations
	formDataValid := url.Values{
		"csrf_token":                  {csrfVal},
		"confirm_accuracy":            {"true"}, // commitment ticked
		"from_wrp":                    {"FR-SIREN-000000026"},
		"wrp_identifier":              {"FR-SIREN-000000026"},
		"service_id":                  {"srv-pid-issuer"},
		"intended_use_id":             {"use-pid-01"},
		"entitlements":                {"PID_Provider"},
		"sub_entitlements":            {"https://uri.etsi.org/19475/SubEntitlement/PID"},
		"service_name":                {"PID Issuance Service"},
		"privacy_policy":              {"https://www.pid-issuer.example/privacy"},
		"purpose_fr":                  {"Nouvelle finalité d'émission de PID"},
		"purpose_en":                  {"New PID issuance purpose"},
		"provided_attestation_format": {"mso_mdoc"},
		"provided_attestation_type":   {"eu.europa.ec.eudi.pid.1"},
	}
	reqPostValid := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formDataValid.Encode()))
	reqPostValid.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPostValid.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		reqPostValid.AddCookie(csrfCookie)
	}
	recPostValid := httptest.NewRecorder()
	router.ServeHTTP(recPostValid, reqPostValid)
	if recPostValid.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d: %s", recPostValid.Code, recPostValid.Body.String())
	}

	loc := recPostValid.Header().Get("Location")
	parts := strings.Split(loc, "/")
	reqID := strings.Split(parts[len(parts)-1], "?")[0]

	reqObj, err := repo.GetRequest(reqID)
	if err != nil || reqObj == nil {
		t.Fatalf("failed to retrieve created request %s: %v", reqID, err)
	}

	if len(reqObj.Proposed.Services) == 0 {
		t.Fatalf("proposed services empty")
	}
	mergedSrv := reqObj.Proposed.Services[0]
	if len(mergedSrv.Entitlements) != 1 || mergedSrv.Entitlements[0] != "PID_Provider" {
		t.Errorf("expected Entitlements to be ['PID_Provider'], got %v", mergedSrv.Entitlements)
	}
	if len(mergedSrv.ProvidesAttestations) != 1 ||
		mergedSrv.ProvidesAttestations[0].Format != "mso_mdoc" ||
		mergedSrv.ProvidesAttestations[0].Type != "eu.europa.ec.eudi.pid.1" {
		t.Errorf("expected ProvidesAttestations to be [{mso_mdoc eu.europa.ec.eudi.pid.1}], got %+v", mergedSrv.ProvidesAttestations)
	}
	if len(mergedSrv.IntendedUses) > 0 && len(mergedSrv.IntendedUses[0].Purpose) > 0 {
		if mergedSrv.IntendedUses[0].Purpose[0].Value != "Nouvelle finalité d'émission de PID" {
			t.Errorf("expected purpose updated, got %s", mergedSrv.IntendedUses[0].Purpose[0].Value)
		}
	}
}

// The catalogue endpoints proxy an internal service: they answer a signed-in
// session only, and what they say about a failure carries no internal detail
// (catalogue address, network error, parsing error); the detail is logged.
func TestCatalogEndpoints_RequireSessionAndHideInternalErrors(t *testing.T) {
	routes := []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/catalog/attestations", ""},
		{http.MethodGet, "/api/catalog/attestations/eu.europa.ec.eudi.pid.1/claims", ""},
		{http.MethodPost, "/api/catalog/validate", `{"credentials":[]}`},
	}

	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()
	router, _, _, _ := setupTestEnvWithCatalog(t, catClient)
	for _, rt := range routes {
		req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("anonymous %s %s: HTTP %d, want 401: %s", rt.method, rt.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), catServer.URL) {
			t.Errorf("anonymous %s %s leaks the catalogue address", rt.method, rt.path)
		}
	}

	// A catalogue that cannot be reached: the answer does not carry the address
	// nor the network error.
	deadClient, err := catalogclient.NewClient(catalogclient.Config{BaseURL: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	router, _, authSvc, sessionToken := setupTestEnvWithCatalog(t, deadClient)
	for _, rt := range routes {
		req := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(sessionToken))
		req.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code < 500 {
			t.Errorf("%s %s with a dead catalogue: HTTP %d, want 5xx", rt.method, rt.path, rec.Code)
		}
		body := strings.ToLower(rec.Body.String())
		for _, leak := range []string{"127.0.0.1", "dial", "connection refused", "tcp", "http://"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s %s leaks %q: %s", rt.method, rt.path, leak, rec.Body.String())
			}
		}
	}

	// A body that is not JSON: the parsing error is not echoed.
	req := httptest.NewRequest(http.MethodPost, "/api/catalog/validate", strings.NewReader(`{"credentials": <script>`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(sessionToken))
	req.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON: HTTP %d, want 400", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "invalid character") || strings.Contains(rec.Body.String(), "script") {
		t.Errorf("the parsing error is echoed: %s", rec.Body.String())
	}
}

// R3 residue: POST /api/catalog/validate is guarded like the JSON routes of the API. The body must
// be application/json (415 otherwise) and a request authenticated by a session cookie must carry
// the X-CSRF-Token header of that session (403 otherwise); nothing is forwarded to the catalogue
// before both are met.
func TestCatalogValidate_RequiresJSONAndCSRFHeader(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()
	router, _, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)
	const body = `{"credentials":[]}`
	token := authSvc.GenerateCSRFToken(sessionToken)

	do := func(contentType, csrf string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/catalog/validate", strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		req.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}
	for name, c := range map[string]struct {
		contentType, csrf string
		want              int
	}{
		"no content type":      {"", token, http.StatusUnsupportedMediaType},
		"form content type":    {"application/x-www-form-urlencoded", token, http.StatusUnsupportedMediaType},
		"text/plain":           {"text/plain", token, http.StatusUnsupportedMediaType},
		"no CSRF header":       {"application/json", "", http.StatusForbidden},
		"wrong CSRF header":    {"application/json", "0000", http.StatusForbidden},
		"json with parameters": {"application/json; charset=utf-8", token, http.StatusOK},
		"json":                 {"application/json", token, http.StatusOK},
	} {
		if got := do(c.contentType, c.csrf); got != c.want {
			t.Errorf("%s: HTTP %d, want %d", name, got, c.want)
		}
	}
}
