// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/ui"
)

// TestNewRequest_ExistingSIREN_Returns409AndWRPUnchanged verifies that
// a new registration request for an already registered SIREN returns 409 Conflict
// and leaves the existing entity completely untouched (no merge).
func TestNewRequest_ExistingSIREN_Returns409AndWRPUnchanged(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// Seed registered WRP FR-SIREN-000000018
	existingWRP := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Original SAS",
		TradeName:  "Acme Original",
		Country:    "FR",
		URL:        "https://www.acme-original.example",
		Status:     model.WRPStatusRegistered,
		Version:    1,
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000018"},
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-original",
				ServiceTradeName:  "Original Service",
				Status:            "ACTIVE",
				Entitlements:      []string{"Service_Provider"},
			},
		},
	}
	if err := repo.SaveWRP(existingWRP); err != nil {
		t.Fatalf("failed to seed existing WRP: %v", err)
	}

	// Capture initial state JSON
	initialBefore, _ := repo.GetWRP("FR-SIREN-000000018")
	bytesBefore, _ := json.Marshal(initialBefore)

	// Get CSRF
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)
	var csrfCookie *http.Cookie
	for _, c := range recGet.Result().Cookies() {
		if c.Name == "csrf_token" {
			csrfCookie = c
			break
		}
	}

	// Submit POST without from_wrp on existing SIREN
	formData := url.Values{
		"csrf_token":   {csrfVal},
		"country":      {"FR"},
		"id_type":      {"SIREN"},
		"id_value":     {"000000018"},
		"legal_name":   {"Malicious Impostor SAS"},
		"trade_name":   {"Malicious Trade"},
		"url":          {"https://www.impostor.example"},
		"mandate_ref":  {"MANDAT-999"},
		"service_name": {"Hacked Service"},
		"entitlements": {"Service_Provider"},
		"purpose_fr":   {"Hacking purpose"},
		"cred_format":  {"dc+sd-jwt"},
		"claims":       {"family_name"},
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formData.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	if csrfCookie != nil {
		reqPost.AddCookie(csrfCookie)
	}
	recPost := httptest.NewRecorder()
	router.ServeHTTP(recPost, reqPost)

	if recPost.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict, got %d (body: %s)", recPost.Code, recPost.Body.String())
	}
	if !strings.Contains(recPost.Body.String(), "Organisation already registered") {
		t.Errorf("expected 409 page to contain 'Organisation already registered', got: %s", recPost.Body.String())
	}

	// Verify entity is strictly unchanged
	afterWRP, err := repo.GetWRP("FR-SIREN-000000018")
	if err != nil {
		t.Fatalf("failed to retrieve WRP after test: %v", err)
	}
	bytesAfter, _ := json.Marshal(afterWRP)
	if string(bytesBefore) != string(bytesAfter) {
		t.Fatalf("WRP entity was modified! Before: %s, After: %s", string(bytesBefore), string(bytesAfter))
	}
}

// TestIdentifierNormalization_FRSIREN tests normalization of FR-SIREN values.
func TestIdentifierNormalization_FRSIREN(t *testing.T) {
	val1, id1, err1 := ui.NormalizeIdentifier("FR", "SIREN", "FR000000174")
	if err1 != nil {
		t.Fatalf("unexpected error for FR000000174: %v", err1)
	}
	val2, id2, err2 := ui.NormalizeIdentifier("FR", "SIREN", "000000174")
	if err2 != nil {
		t.Fatalf("unexpected error for 000000174: %v", err2)
	}

	if val1 != "000000174" || val2 != "000000174" {
		t.Errorf("expected both normalized values to be '000000174', got val1=%s val2=%s", val1, val2)
	}
	if id1 != id2 || id1 != "FR-SIREN-000000174" {
		t.Errorf("expected both identifiers to be 'FR-SIREN-000000174', got id1=%s id2=%s", id1, id2)
	}

	// Refusal of already prefixed value
	_, _, errPrefixed := ui.NormalizeIdentifier("FR", "SIREN", "FR-SIREN-000000174")
	if errPrefixed == nil {
		t.Errorf("expected error for already prefixed 'FR-SIREN-000000174', got nil")
	} else if !strings.Contains(errPrefixed.Error(), "must not be prefixed") {
		t.Errorf("expected explicit message regarding prefix, got: %v", errPrefixed)
	}
}

// TestFromWRP_UnattachedEntity_Returns403 tests that submitting with from_wrp
// on an entity the user has no access to returns 403 Forbidden.
func TestFromWRP_UnattachedEntity_Returns403(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, authSvc, _ := setupTestEnvWithCatalog(t, catClient)

	// Seed registered WRP
	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000091",
		LegalName:  "Target Org SAS",
		Country:    "FR",
		Status:     model.WRPStatusRegistered,
		Version:    1,
	}
	_ = repo.SaveWRP(wrp)

	// Create user not attached to this WRP
	unattachedUser := &model.User{
		Username:       "stranger",
		Role:           model.RoleDeclarant,
		WRPIdentifiers: []string{"FR-SIREN-111111111"},
	}
	_ = repo.SaveUser(unattachedUser)
	unattachedToken, _, _ := authSvc.Authenticate("stranger")

	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: unattachedToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)
	csrfVal := authSvc.GetOrSetCSRFToken(recGet, reqGet)

	formData := url.Values{
		"csrf_token":   {csrfVal},
		"from_wrp":     {"FR-SIREN-000000091"},
		"service_name": {"Unauthorized Addition"},
		"entitlements": {"Service_Provider"},
		"purpose_fr":   {"Test"},
	}

	reqPost := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(formData.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(&http.Cookie{Name: "session_token", Value: unattachedToken})
	recPost := httptest.NewRecorder()
	router.ServeHTTP(recPost, reqPost)

	if recPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden, got %d (body: %s)", recPost.Code, recPost.Body.String())
	}
}

// TestIdentifierCheck_DoesNotExposeEntityData verifies that GET /api/v1/ui/identifier-check
// returns only {valid_format, luhn_ok, exists, status, pending_request} and no entity data.
func TestIdentifierCheck_DoesNotExposeEntityData(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, _, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// Unauthenticated call must fail with 401
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/v1/ui/identifier-check?country=FR&type=SIREN&value=000000018", nil)
	unauthRec := httptest.NewRecorder()
	router.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for unauthenticated call, got %d", unauthRec.Code)
	}

	// Seed WRP with secret details
	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Secret Bank SA",
		TradeName:  "Confidential Brand",
		Country:    "FR",
		Status:     model.WRPStatusRegistered,
		Version:    1,
		URL:        "https://secret.bank.example.com",
	}
	_ = repo.SaveWRP(wrp)

	authReq := httptest.NewRequest(http.MethodGet, "/api/v1/ui/identifier-check?country=FR&type=SIREN&value=000000018", nil)
	authReq.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	authRec := httptest.NewRecorder()
	router.ServeHTTP(authRec, authReq)

	if authRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", authRec.Code)
	}

	var rawMap map[string]any
	if err := json.Unmarshal(authRec.Body.Bytes(), &rawMap); err != nil {
		t.Fatalf("invalid json: %v", err)
	}

	// Exactly 5 expected fields
	allowedKeys := map[string]bool{
		"valid_format":    true,
		"luhn_ok":         true,
		"exists":          true,
		"status":          true,
		"pending_request": true,
	}
	for k := range rawMap {
		if !allowedKeys[k] {
			t.Errorf("unexpected field %q in identifier-check response", k)
		}
	}

	if rawMap["exists"] != true {
		t.Errorf("expected exists=true, got %v", rawMap["exists"])
	}
	if rawMap["status"] != "REGISTERED" {
		t.Errorf("expected status='REGISTERED', got %v", rawMap["status"])
	}
	if rawMap["valid_format"] != true || rawMap["luhn_ok"] != true {
		t.Errorf("expected valid_format=true and luhn_ok=true, got format=%v, luhn=%v", rawMap["valid_format"], rawMap["luhn_ok"])
	}

	// Verify no confidential data leaked in raw body
	bodyStr := authRec.Body.String()
	if strings.Contains(bodyStr, "Secret Bank") || strings.Contains(bodyStr, "Confidential Brand") || strings.Contains(bodyStr, "secret.bank") {
		t.Errorf("confidential entity data leaked in identifier-check: %s", bodyStr)
	}
}

// TestNewRequest_NoDefaultRequestedAttestation verifies that a new demand
// starts with 0 requested attestations.
func TestNewRequest_NoDefaultRequestedAttestation(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, _, _, sessionToken := setupTestEnvWithCatalog(t, catClient)

	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", recGet.Code)
	}

	body := recGet.Body.String()
	// Check that automatic addition of first option is removed from template script
	if strings.Contains(body, "const firstOpt = picker.options[0];") {
		t.Errorf("template still contains automatic addition of first catalog attestation")
	}
}

// TestIssuerWRPRCDisplay_WithoutIntendedUseID verifies that an issuer WRPRC
// (without IUseID) is displayed as 'Issuer WRPRC' without Intended Use ID.
func TestIssuerWRPRCDisplay_WithoutIntendedUseID(t *testing.T) {
	catServer, catClient := setupTestCatalogServer(t)
	defer catServer.Close()

	router, repo, _, sessionToken := setupTestEnvWithCatalog(t, catClient)

	// Seed registered WRP with an issuer WRPRC
	issuerWRP := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000083",
		LegalName:  "PID Issuer Authority",
		Country:    "FR",
		Status:     model.WRPStatusRegistered,
		Version:    1,
		Certificates: []model.CertificateHistoryEntry{
			{
				ID:        "wrprc-test-01",
				Type:      "WRPRC",
				Status:    "VALID",
				ServiceID: "srv-pid",
				IUseID:    "", // Pure issuer token!
				IssuedAt:  time.Now().UTC().Add(-time.Hour),
				ExpiresAt: time.Now().UTC().Add(365 * 24 * time.Hour),
			},
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-pid",
				ServiceTradeName:  "PID Provider Service",
				Status:            "ACTIVE",
				Entitlements:      []string{"PID_Provider"},
				ProvidesAttestations: []model.ProvidedAttestation{
					{
						Format: "mso_mdoc",
						Type:   "eu.europa.ec.eudi.pid.1",
					},
				},
			},
		},
	}
	_ = repo.SaveWRP(issuerWRP)

	// Associate user to this WRP
	user, _ := repo.GetUser("declarant_alice")
	if user != nil {
		user.WRPIdentifiers = append(user.WRPIdentifiers, "FR-SIREN-000000083")
		_ = repo.SaveUser(user)
	}

	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/certificates?id=FR-SIREN-000000083", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: sessionToken})
	recGet := httptest.NewRecorder()
	router.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", recGet.Code)
	}

	body := recGet.Body.String()
	if !strings.Contains(body, "Issuer WRPRC") {
		t.Errorf("expected 'Issuer WRPRC' badge in certificats view, body: %s", body)
	}
	if strings.Contains(body, "Intended Use ID :") {
		t.Errorf("expected issuer WRPRC not to display 'Intended Use ID :', but it was present")
	}
}

// The identifier check does not tell a declarant that another party has an application
// pending for an identifier; it reports the pending request of the caller or of their own
// organisation, and the registered state the public register shows.
func TestIdentifierCheck_DoesNotRevealAnotherPartysPendingRequest(t *testing.T) {
	e := setupGuardEnv(t, false)
	e.seedRequest("req-create-carol", "FR-SIREN-000000026", model.ReqTypeCreate, model.ReqStatusUnderReview, "carol")
	e.seedRequest("req-update-b", guardWRPB, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "bob")

	check := func(user, siren string) map[string]any {
		t.Helper()
		rec := e.do(http.MethodGet, "/api/v1/ui/identifier-check?country=FR&type=SIREN&value="+siren, user, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", user, rec.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	if got := check("carol", "000000026"); got["pending_request"] != true {
		t.Errorf("the author of a pending application is told about it: %v", got)
	}
	if got := check("dave", "000000026"); got["pending_request"] != false || got["exists"] != false {
		t.Errorf("another declarant learns about carol's pending application: %v", got)
	}
	// An organisation's own pending request is reported to its members and not to others.
	if got := check("bea", "000000042"); got["pending_request"] != true || got["exists"] != true || got["status"] != "REGISTERED" {
		t.Errorf("a member of the organisation: %v", got)
	}
	if got := check("dave", "000000042"); got["pending_request"] != false || got["exists"] != true || got["status"] != "REGISTERED" {
		t.Errorf("another declarant must see what the public register shows and no pending request: %v", got)
	}
}
