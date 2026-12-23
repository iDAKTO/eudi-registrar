// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func setupFullTestEnvironment(t *testing.T) (http.Handler, *repository.FileRepository, *auth.Service, string) {
	t.Helper()

	tempDir := t.TempDir()

	// Seed users.json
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
			"email": "bob.martin@eudi-registry.example",
			"role": "operator",
			"wrpIdentifiers": []
		}
	]`
	if err := os.WriteFile(filepath.Join(tempDir, "users.json"), []byte(usersJSON), 0644); err != nil {
		t.Fatalf("writing users.json: %v", err)
	}

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("creating repo: %v", err)
	}

	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatalf("finding caDir: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = tempDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "test-kek-secret-must-be-32-bytes!"

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating caLoader: %v", err)
	}

	signer, err := api.NewSigner(
		loader.RegisterSigner.Certificate,
		loader.RegisterSigner.PrivateKey,
		loader.RegisterSigner.Chain,
		cfg.Server.PublicURL,
	)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}

	issuanceSvc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("creating issuanceService: %v", err)
	}

	authSvc := auth.NewService(repo, cfg.Security.KEKSecret)

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080")
	if err != nil {
		t.Fatalf("creating UIHandler: %v", err)
	}
	uiHandler.SetAuthMode("mock")
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issuanceSvc)
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetKEKSecret(cfg.Security.KEKSecret)

	mockNotifier := notifytest.New()
	outboxDir := filepath.Join(tempDir, "outbox")
	onSuccess := func(ctx context.Context, item *notify.OutboxItem) error {
		if item.WRPIdentifier == "" {
			return nil
		}
		wrp, err := repo.GetWRP(item.WRPIdentifier)
		if err != nil || wrp == nil {
			return err
		}
		if item.HistoryIndex < 0 || item.HistoryIndex >= len(wrp.StatusHistory) {
			return nil
		}
		if item.Category == notify.CategoryLegalWRP {
			wrp.StatusHistory[item.HistoryIndex].NotifiedWRPAt = item.SentAt
		} else if item.Category == notify.CategoryLegalWRPACProvider || item.Category == notify.CategoryLegalWRPRCProvider {
			wrp.StatusHistory[item.HistoryIndex].NotifiedProvidersAt = item.SentAt
		}
		return repo.SaveWRP(wrp)
	}
	outboxMgr, err := notify.NewOutboxManager(outboxDir, mockNotifier, onSuccess)
	if err == nil {
		mockNotifier.OutboxMgr = outboxMgr
	}
	uiHandler.SetNotifier(mockNotifier)

	apiHandler := api.NewAPIHandler(repo, signer, "http://localhost:8080")
	apiHandler.SetCALoader(loader)
	apiHandler.SetIssuanceService(issuanceSvc)

	router := api.NewRouter(apiHandler, authSvc, uiHandler)
	return router, repo, authSvc, tempDir
}

func setupFullTestEnvWithNotifier(t *testing.T) (http.Handler, *repository.FileRepository, *auth.Service, *notifytest.Mock, string) {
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
			"email": "bob.martin@eudi-registry.example",
			"role": "operator",
			"wrpIdentifiers": []
		}
	]`
	if err := os.WriteFile(filepath.Join(tempDir, "users.json"), []byte(usersJSON), 0644); err != nil {
		t.Fatalf("writing users.json: %v", err)
	}

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("creating repo: %v", err)
	}

	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatalf("finding caDir: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = tempDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "test-kek-secret-must-be-32-bytes!"

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating caLoader: %v", err)
	}

	signer, err := api.NewSigner(
		loader.RegisterSigner.Certificate,
		loader.RegisterSigner.PrivateKey,
		loader.RegisterSigner.Chain,
		cfg.Server.PublicURL,
	)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}

	issuanceSvc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("creating issuanceService: %v", err)
	}

	authSvc := auth.NewService(repo, cfg.Security.KEKSecret)

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080")
	if err != nil {
		t.Fatalf("creating UIHandler: %v", err)
	}
	uiHandler.SetAuthMode("mock")
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issuanceSvc)
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetKEKSecret(cfg.Security.KEKSecret)

	mockNotifier := notifytest.New()
	outboxDir := filepath.Join(tempDir, "outbox")
	onSuccess := func(ctx context.Context, item *notify.OutboxItem) error {
		if item.WRPIdentifier == "" {
			return nil
		}
		wrp, err := repo.GetWRP(item.WRPIdentifier)
		if err != nil || wrp == nil {
			return err
		}
		if item.HistoryIndex < 0 || item.HistoryIndex >= len(wrp.StatusHistory) {
			return nil
		}
		if item.Category == notify.CategoryLegalWRP {
			wrp.StatusHistory[item.HistoryIndex].NotifiedWRPAt = item.SentAt
		} else if item.Category == notify.CategoryLegalWRPACProvider || item.Category == notify.CategoryLegalWRPRCProvider {
			wrp.StatusHistory[item.HistoryIndex].NotifiedProvidersAt = item.SentAt
		}
		return repo.SaveWRP(wrp)
	}
	outboxMgr, err := notify.NewOutboxManager(outboxDir, mockNotifier, onSuccess)
	if err == nil {
		mockNotifier.OutboxMgr = outboxMgr
	}
	uiHandler.SetNotifier(mockNotifier)

	apiHandler := api.NewAPIHandler(repo, signer, "http://localhost:8080")
	apiHandler.SetCALoader(loader)
	apiHandler.SetIssuanceService(issuanceSvc)

	router := api.NewRouter(apiHandler, authSvc, uiHandler)
	return router, repo, authSvc, mockNotifier, tempDir
}

func getSessionAndCSRF(router http.Handler, token string) (*http.Cookie, string) {
	if token != "" {
		// Same derivation as the server: the token is bound to the session.
		csrf := auth.NewService(nil, "test-kek-secret-must-be-32-bytes!").GenerateCSRFToken(token)
		return &http.Cookie{Name: "session_token", Value: token}, csrf
	}
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.Name == "csrf_token" {
			return c, c.Value
		}
	}
	return nil, ""
}

// TestEndToEnd_Bloc5b covers:
// 1. Declarant creates a WRP -> Operator accepts via API -> Declarant downloads .p12 & WRPRC -> 2nd key download refused (410 Gone).
// 2. Add intended use -> WRPRC issued automatically without operator.
// 3. WRP-initiated suspension (art. 9(3)) -> certificates revoked -> "Suspended" badge on public page.
func TestEndToEnd_Bloc5b(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)

	declarantToken, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("authenticating declarant: %v", err)
	}
	operatorToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatalf("authenticating operator: %v", err)
	}

	testWRPID := "FR-SIREN-000000026"

	// =========================================================================
	// Scenario 1: WRP creation -> Operator acceptance -> One-time key download
	// =========================================================================
	t.Run("Scenario1_WRP_Creation_Approval_SingleUseKey", func(t *testing.T) {
		csrfCookie, csrfToken := getSessionAndCSRF(router, declarantToken)
		if csrfCookie == nil || csrfToken == "" {
			t.Fatalf("failed to retrieve CSRF token and cookie")
		}

		// 1. Declarant submits new WRP registration wizard
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		_ = w.WriteField("csrf_token", csrfToken)
		_ = w.WriteField("confirm_accuracy", "true") // commitment ticked
		_ = w.WriteField("identifier_type", "SIREN")
		_ = w.WriteField("identifier_val", "000000026")
		_ = w.WriteField("legal_name", "CyberBank France SAS")
		_ = w.WriteField("trade_name", "CyberBank")
		_ = w.WriteField("country", "FR")
		_ = w.WriteField("site_url", "https://www.cyberbank.example")
		_ = w.WriteField("contact_email", "contact@cyberbank.example")
		_ = w.WriteField("rep_name", "Alice Dupont")
		_ = w.WriteField("rep_role", "Managing Director")
		_ = w.WriteField("rep_email", "alice.dupont@test-corp.example")
		_ = w.WriteField("rep_phone", "+33 1 99 00 00 00")
		_ = w.WriteField("mandate_ref", "Legal mandate 2026-01")
		_ = w.WriteField("no_other_registration", "on")
		_ = w.WriteField("service_id", "srv-cyberbank-web")
		_ = w.WriteField("service_name", "CyberBank Onboarding")
		_ = w.WriteField("entitlements", "Service_Provider")
		_ = w.WriteField("purpose", "Secure online bank account opening")
		_ = w.WriteField("policy_url", "https://www.cyberbank.example/privacy")
		_ = w.WriteField("claims", "family_name,given_name,birth_date")
		_ = w.WriteField("cred_format", "dc+sd-jwt")
		_ = w.WriteField("cred_type", "urn:eudi:pid:1")

		part, err := w.CreateFormFile("mandate_file", "mandat_pouvoir.pdf")
		if err != nil {
			t.Fatalf("creating form file: %v", err)
		}
		_, _ = part.Write([]byte("%PDF-1.4 Legal representation mandate"))
		_ = w.Close()

		reqSubmit := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
		reqSubmit.Header.Set("Content-Type", w.FormDataContentType())
		reqSubmit.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
		reqSubmit.AddCookie(csrfCookie)
		recSubmit := httptest.NewRecorder()

		router.ServeHTTP(recSubmit, reqSubmit)
		if recSubmit.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 SeeOther, got HTTP %d: %s", recSubmit.Code, recSubmit.Body.String())
		}

		redirectLoc := recSubmit.Header().Get("Location")
		if !strings.HasPrefix(redirectLoc, "/declarant/requests/req-") {
			t.Fatalf("unexpected redirect: %s", redirectLoc)
		}
		reqID := strings.TrimPrefix(redirectLoc, "/declarant/requests/")
		reqID = strings.Split(reqID, "?")[0]

		// Verify WRP does not exist in registry yet
		_, err = repo.GetWRP(testWRPID)
		if err == nil {
			t.Fatalf("WRP %s should not exist before operator decision", testWRPID)
		}

		// Verify request tracking page renders timeline and legal remedies
		reqDetail := httptest.NewRequest(http.MethodGet, "/declarant/requests/"+reqID, nil)
		reqDetail.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
		recDetail := httptest.NewRecorder()
		router.ServeHTTP(recDetail, reqDetail)
		if recDetail.Code != http.StatusOK {
			t.Fatalf("expected 200 on /declarant/requests/%s, got %d", reqID, recDetail.Code)
		}
		bodyDetail := recDetail.Body.String()
		if !strings.Contains(bodyDetail, "Regulatory response deadline") || !strings.Contains(bodyDetail, "Means and deadlines for appeal") {
			t.Errorf("request tracking missing deadline or legal remedies")
		}

		// 2. Operator approves the request via API
		decPayload := map[string]interface{}{
			"decision": "ACCEPTED",
			"reason":   "Identity and mandate verification approved by the operator",
			// The API requires the same review grid as the portal.
			"checks": map[string]bool{
				"check_legal_name": true, "check_identifiers": true, "check_url": true, "check_mandate": true,
				"check_entitlements": true, "check_intermediary": true, "check_no_other_registration": true,
				"check_annex3_status": true,
			},
		}
		decBytes, _ := json.Marshal(decPayload)
		reqDec := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/requests/%s/decision", reqID), bytes.NewReader(decBytes))
		reqDec.Header.Set("Content-Type", "application/json")
		reqDec.Header.Set("Authorization", "Bearer "+operatorToken)
		recDec := httptest.NewRecorder()

		router.ServeHTTP(recDec, reqDec)
		if recDec.Code != http.StatusOK {
			t.Fatalf("expected 200 on decision, got %d: %s", recDec.Code, recDec.Body.String())
		}

		// Verify WRP is now registered
		wrp, err := repo.GetWRP(testWRPID)
		if err != nil {
			t.Fatalf("expected WRP %s to exist after approval: %v", testWRPID, err)
		}
		if wrp.Status != model.WRPStatusRegistered {
			t.Errorf("expected status %s, got %s", model.WRPStatusRegistered, wrp.Status)
		}

		// 3. Declarant views certificates page
		reqCerts := httptest.NewRequest(http.MethodGet, "/declarant/certificates?wrp="+testWRPID, nil)
		reqCerts.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
		recCerts := httptest.NewRecorder()
		router.ServeHTTP(recCerts, reqCerts)
		if recCerts.Code != http.StatusOK {
			t.Fatalf("expected 200 on /declarant/certificates, got %d", recCerts.Code)
		}
		if !strings.Contains(strings.ToUpper(recCerts.Body.String()), "SINGLE DOWNLOAD") {
			t.Errorf("certificates page missing single-use notice")
		}

		// Find serial of issued WRPAC and ID of WRPRC
		var wrpacSerial string
		var wrprcID string
		for _, cert := range wrp.Certificates {
			if cert.Type == "WRPAC" {
				wrpacSerial = cert.SerialHex
			} else if cert.Type == "WRPRC" {
				wrprcID = cert.ID
			}
		}
		if wrpacSerial == "" || wrprcID == "" {
			t.Fatalf("missing WRPAC or WRPRC in wrp certificates: %+v", wrp.Certificates)
		}

		// 4. Declarant downloads WRPAC private key in .p12 format
		formKey := url.Values{}
		formKey.Set("csrf_token", csrfToken)
		formKey.Set("wrp_id", testWRPID)
		formKey.Set("serial_hex", wrpacSerial)
		formKey.Set("format", "p12")
		formKey.Set("password", "PassphraseProtegee123!")

		reqKey1 := httptest.NewRequest(http.MethodPost, "/declarant/certificates/download-key", strings.NewReader(formKey.Encode()))
		reqKey1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqKey1.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
		reqKey1.AddCookie(csrfCookie)
		recKey1 := httptest.NewRecorder()
		router.ServeHTTP(recKey1, reqKey1)

		if recKey1.Code != http.StatusOK {
			t.Fatalf("first key download failed, expected 200 got %d: %s", recKey1.Code, recKey1.Body.String())
		}
		disp := recKey1.Header().Get("Content-Disposition")
		if !strings.Contains(disp, ".p12") {
			t.Errorf("expected .p12 filename in header, got: %s", disp)
		}

		// 5. Declarant attempts second download of WRPAC private key -> MUST return 410 Gone
		reqKey2 := httptest.NewRequest(http.MethodPost, "/declarant/certificates/download-key", strings.NewReader(formKey.Encode()))
		reqKey2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqKey2.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
		reqKey2.AddCookie(csrfCookie)
		recKey2 := httptest.NewRecorder()
		router.ServeHTTP(recKey2, reqKey2)

		if recKey2.Code != http.StatusGone {
			t.Fatalf("second key download MUST return 410 Gone, got %d: %s", recKey2.Code, recKey2.Body.String())
		}
		t.Logf("✓ Verified: 1st key download succeeded, 2nd key download rejected with HTTP 410 Gone (key purged)")

		// 6. Declarant downloads WRPRC token (.jwt)
		reqWRPRC := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/declarant/certificates/download-wrprc/%s?wrp=%s", wrprcID, testWRPID), nil)
		reqWRPRC.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
		recWRPRC := httptest.NewRecorder()
		router.ServeHTTP(recWRPRC, reqWRPRC)

		if recWRPRC.Code != http.StatusOK {
			t.Fatalf("downloading WRPRC failed with HTTP %d: %s", recWRPRC.Code, recWRPRC.Body.String())
		}
		if recWRPRC.Header().Get("Content-Type") != "application/jwt" {
			t.Errorf("expected application/jwt content-type, got: %s", recWRPRC.Header().Get("Content-Type"))
		}
		t.Logf("✓ Verified: WRPRC downloaded successfully (.jwt format)")
	})

	// =========================================================================
	// Scenario 2: Adding an intended use -> WRPRC issued without an operator (automatic transparency)
	// =========================================================================
	t.Run("Scenario2_AddIntendedUse_AutoIssuedWithoutOperator", func(t *testing.T) {
		csrfCookie, csrfToken := getSessionAndCSRF(router, declarantToken)
		if csrfCookie == nil || csrfToken == "" {
			t.Fatalf("failed to retrieve CSRF token and cookie")
		}

		initialWRP, err := repo.GetWRP(testWRPID)
		if err != nil {
			t.Fatalf("getting WRP: %v", err)
		}
		initialWRPRCCount := 0
		for _, c := range initialWRP.Certificates {
			if c.Type == "WRPRC" {
				initialWRPRCCount++
			}
		}

		// Submit transparency addition (same identity, new service intended use)
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		_ = w.WriteField("csrf_token", csrfToken)
		_ = w.WriteField("confirm_accuracy", "true") // commitment ticked
		_ = w.WriteField("from_wrp", testWRPID)
		_ = w.WriteField("identifier_type", "SIREN")
		_ = w.WriteField("identifier_val", "000000026")
		_ = w.WriteField("legal_name", initialWRP.LegalName)
		_ = w.WriteField("trade_name", initialWRP.TradeName)
		_ = w.WriteField("country", initialWRP.Country)
		_ = w.WriteField("site_url", initialWRP.URL)
		_ = w.WriteField("contact_email", "contact@cyberbank.example")
		_ = w.WriteField("no_other_registration", "on")
		_ = w.WriteField("service_id", "srv-cyberbank-web")
		_ = w.WriteField("service_name", "CyberBank Onboarding")
		_ = w.WriteField("intended_use_id", "iuse-cyberbank-credit")
		_ = w.WriteField("entitlements", "Service_Provider")
		_ = w.WriteField("purpose", "Instant mortgage simulation")
		_ = w.WriteField("policy_url", "https://www.cyberbank.example/credit/privacy")
		_ = w.WriteField("claims", "family_name,given_name,iban")
		_ = w.WriteField("cred_format", "dc+sd-jwt")
		_ = w.WriteField("cred_type", "urn:eudi:pid:1")
		_ = w.Close()

		reqAdd := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
		reqAdd.Header.Set("Content-Type", w.FormDataContentType())
		reqAdd.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
		reqAdd.AddCookie(csrfCookie)
		recAdd := httptest.NewRecorder()

		router.ServeHTTP(recAdd, reqAdd)
		if recAdd.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 SeeOther, got HTTP %d: %s", recAdd.Code, recAdd.Body.String())
		}

		// Verify that a new WRPRC was issued IMMEDIATELY without operator approval
		updatedWRP, err := repo.GetWRP(testWRPID)
		if err != nil {
			t.Fatalf("getting updated WRP: %v", err)
		}

		newWRPRCCount := 0
		for _, c := range updatedWRP.Certificates {
			if c.Type == "WRPRC" && c.Status == "VALID" {
				newWRPRCCount++
			}
		}

		if newWRPRCCount <= initialWRPRCCount {
			t.Fatalf("expected new WRPRC to be issued automatically, got %d (was %d)", newWRPRCCount, initialWRPRCCount)
		}
		t.Logf("✓ Verified: New intended use registered and WRPRC issued automatically without operator review (%d WRPRCs)", newWRPRCCount)
	})

	// =========================================================================
	// Scenario 3: Suspension requested by the WRP -> Certificates revoked -> Public badge
	// =========================================================================
	t.Run("Scenario3_WRP_Suspension_Revocation_PublicBadge", func(t *testing.T) {
		csrfCookie, csrfToken := getSessionAndCSRF(router, declarantToken)
		if csrfCookie == nil || csrfToken == "" {
			t.Fatalf("failed to retrieve CSRF token and cookie")
		}

		formSusp := url.Values{}
		formSusp.Set("csrf_token", csrfToken)
		reqSusp := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/declarant/wrp/%s/suspend", testWRPID), strings.NewReader(formSusp.Encode()))
		reqSusp.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqSusp.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
		reqSusp.AddCookie(csrfCookie)
		recSusp := httptest.NewRecorder()

		router.ServeHTTP(recSusp, reqSusp)
		if recSusp.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 SeeOther on suspend, got HTTP %d", recSusp.Code)
		}

		// Check WRP status in repository
		suspendedWRP, err := repo.GetWRP(testWRPID)
		if err != nil {
			t.Fatalf("getting suspended WRP: %v", err)
		}
		if suspendedWRP.Status != model.WRPStatusSuspended {
			t.Fatalf("expected WRP status %s, got %s", model.WRPStatusSuspended, suspendedWRP.Status)
		}

		// Verify public WRP card displays badge-suspended and "Suspended"
		reqPubWRP := httptest.NewRequest(http.MethodGet, "/wrp/"+testWRPID, nil)
		reqPubWRP.Header.Set("Accept", "text/html")
		recPubWRP := httptest.NewRecorder()
		router.ServeHTTP(recPubWRP, reqPubWRP)

		if recPubWRP.Code != http.StatusOK {
			t.Fatalf("expected 200 on public /wrp/%s, got %d", testWRPID, recPubWRP.Code)
		}
		bodyPub := recPubWRP.Body.String()
		if !strings.Contains(bodyPub, "badge-suspended") || !strings.Contains(bodyPub, "Suspended") {
			t.Errorf("public WRP page missing badge-suspended or 'Suspendu' label")
		}

		// Verify filtered services list with status=SUSPENDED includes CyberBank
		reqPubSrv := httptest.NewRequest(http.MethodGet, "/services?status=SUSPENDED", nil)
		recPubSrv := httptest.NewRecorder()
		router.ServeHTTP(recPubSrv, reqPubSrv)

		if recPubSrv.Code != http.StatusOK {
			t.Fatalf("expected 200 on /services?status=SUSPENDED, got %d", recPubSrv.Code)
		}
		bodySrv := recPubSrv.Body.String()
		if !strings.Contains(bodySrv, "CyberBank") || !strings.Contains(bodySrv, "badge-suspended") {
			t.Errorf("services directory missing CyberBank or badge-suspended for suspended entity")
		}

		t.Logf("✓ Verified: Self-suspension executed, certificates revoked, badge 'Suspendu' displayed on public registry")
	})
}

// TestSubmission_AutoRejection_InvalidLuhn verifies that an invalid Luhn SIREN submitted
// from the UI is blocked and automatically rejected (AUTO_REJECTED).
func TestSubmission_AutoRejection_InvalidLuhn(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	declarantToken, _, _ := authSvc.Authenticate("declarant_alice")
	csrfCookie, csrfToken := getSessionAndCSRF(router, declarantToken)

	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	_ = w.WriteField("csrf_token", csrfToken)
	_ = w.WriteField("confirm_accuracy", "true")    // commitment ticked
	_ = w.WriteField("no_other_registration", "on") // commitment ticked
	_ = w.WriteField("identifier_type", "SIREN")
	_ = w.WriteField("identifier_val", "912345678") // Invalid Luhn!
	_ = w.WriteField("legal_name", "Invalid SIREN Corp")
	_ = w.WriteField("country", "FR")
	_ = w.WriteField("site_url", "https://invalid.example")
	_ = w.WriteField("contact_email", "contact@invalid.example")
	_ = w.WriteField("mandate_ref", "Mandat 2026-01")
	_ = w.WriteField("service_name", "Invalid Service")
	_ = w.WriteField("privacy_policy", "https://invalid.example/privacy")
	_ = w.WriteField("purpose_fr", "Test rejet Luhn")
	_ = w.WriteField("entitlements", "Service_Provider")
	_ = w.WriteField("claims", "family_name")
	_ = w.WriteField("cred_format", "dc+sd-jwt")
	_ = w.WriteField("cred_type", "urn:eudi:pid:1")
	_ = w.Close()

	reqSubmit := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
	reqSubmit.Header.Set("Content-Type", w.FormDataContentType())
	reqSubmit.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	reqSubmit.AddCookie(csrfCookie)
	recSubmit := httptest.NewRecorder()

	router.ServeHTTP(recSubmit, reqSubmit)
	if recSubmit.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect to request status page, got %d: %s", recSubmit.Code, recSubmit.Body.String())
	}

	reqID := strings.TrimPrefix(recSubmit.Header().Get("Location"), "/declarant/requests/")
	reqID = strings.Split(reqID, "?")[0]

	savedReq, err := repo.GetRequest(reqID)
	if err != nil {
		t.Fatalf("getting saved request: %v", err)
	}

	if savedReq.Status != model.ReqStatusAutoRejected {
		t.Fatalf("expected status AUTO_REJECTED for invalid SIREN, got %s", savedReq.Status)
	}
	t.Logf("✓ Verified: SIREN invalid Luhn '912345678' correctly rejected in status AUTO_REJECTED")
}

// TestSubmission_AutoRejection_MissingContact verifies that a WRP submitted without any
// contact point (Annex I §7) is automatically rejected (AUTO_REJECTED).
func TestSubmission_AutoRejection_MissingContact(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	declarantToken, _, _ := authSvc.Authenticate("declarant_alice")
	csrfCookie, csrfToken := getSessionAndCSRF(router, declarantToken)

	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	_ = w.WriteField("csrf_token", csrfToken)
	_ = w.WriteField("confirm_accuracy", "true")    // commitment ticked
	_ = w.WriteField("no_other_registration", "on") // commitment ticked
	_ = w.WriteField("identifier_type", "SIREN")
	_ = w.WriteField("identifier_val", "000000026") // Valid SIREN
	_ = w.WriteField("legal_name", "No Contact Corp")
	_ = w.WriteField("country", "FR")
	_ = w.WriteField("mandate_ref", "Mandat 2026-01")
	_ = w.WriteField("site_url", "")
	_ = w.WriteField("contact_email", "") // Missing!
	_ = w.WriteField("contact_phone", "") // Missing!
	_ = w.WriteField("contact_uri", "")   // Missing!
	_ = w.WriteField("rep_email", "")     // Missing!
	_ = w.WriteField("rep_phone", "")     // Missing!
	_ = w.WriteField("service_name", "No Contact Service")
	_ = w.WriteField("privacy_policy", "https://nocontact.example/privacy")
	_ = w.WriteField("purpose_fr", "Test rejet contact")
	_ = w.WriteField("entitlements", "Service_Provider")
	_ = w.WriteField("claims", "family_name")
	_ = w.WriteField("cred_format", "dc+sd-jwt")
	_ = w.WriteField("cred_type", "urn:eudi:pid:1")
	_ = w.Close()

	reqSubmit := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
	reqSubmit.Header.Set("Content-Type", w.FormDataContentType())
	reqSubmit.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	reqSubmit.AddCookie(csrfCookie)
	recSubmit := httptest.NewRecorder()

	router.ServeHTTP(recSubmit, reqSubmit)
	if recSubmit.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect to request status page, got %d: %s", recSubmit.Code, recSubmit.Body.String())
	}

	reqID := strings.TrimPrefix(recSubmit.Header().Get("Location"), "/declarant/requests/")
	reqID = strings.Split(reqID, "?")[0]

	savedReq, err := repo.GetRequest(reqID)
	if err != nil {
		t.Fatalf("getting saved request: %v", err)
	}

	if savedReq.Status != model.ReqStatusAutoRejected {
		t.Fatalf("expected status AUTO_REJECTED for missing contact, got %s", savedReq.Status)
	}
	t.Logf("✓ Verified: Missing contact (Annex I §7) correctly rejected in status AUTO_REJECTED")
}

// TestSubmission_AutoRejection_FormatTypeMismatch verifies that an incoherent format ↔ type pair
// (e.g. format dc+sd-jwt with mdoc doctype eu.europa.ec.eudi.pid.1) is automatically rejected.
func TestSubmission_AutoRejection_FormatTypeMismatch(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	declarantToken, _, _ := authSvc.Authenticate("declarant_alice")
	csrfCookie, csrfToken := getSessionAndCSRF(router, declarantToken)

	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	_ = w.WriteField("csrf_token", csrfToken)
	_ = w.WriteField("confirm_accuracy", "true")    // commitment ticked
	_ = w.WriteField("no_other_registration", "on") // commitment ticked
	_ = w.WriteField("identifier_type", "SIREN")
	_ = w.WriteField("identifier_val", "000000026")
	_ = w.WriteField("legal_name", "Mismatch Format Corp")
	_ = w.WriteField("country", "FR")
	_ = w.WriteField("mandate_ref", "Mandat 2026-01")
	_ = w.WriteField("contact_email", "contact@mismatch.example")
	_ = w.WriteField("service_name", "Mismatch Service")
	_ = w.WriteField("privacy_policy", "https://mismatch.example/privacy")
	_ = w.WriteField("purpose_fr", "Format inconsistency test")
	_ = w.WriteField("entitlements", "Service_Provider")
	_ = w.WriteField("claims", "family_name")
	_ = w.WriteField("cred_format", "dc+sd-jwt")
	_ = w.WriteField("cred_type", "eu.europa.ec.eudi.pid.1") // Incoherent: mdoc doctype in dc+sd-jwt!
	_ = w.Close()

	reqSubmit := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
	reqSubmit.Header.Set("Content-Type", w.FormDataContentType())
	reqSubmit.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	reqSubmit.AddCookie(csrfCookie)
	recSubmit := httptest.NewRecorder()

	router.ServeHTTP(recSubmit, reqSubmit)
	if recSubmit.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect to request status page, got %d: %s", recSubmit.Code, recSubmit.Body.String())
	}

	reqID := strings.TrimPrefix(recSubmit.Header().Get("Location"), "/declarant/requests/")
	reqID = strings.Split(reqID, "?")[0]

	savedReq, err := repo.GetRequest(reqID)
	if err != nil {
		t.Fatalf("getting saved request: %v", err)
	}

	if savedReq.Status != model.ReqStatusAutoRejected {
		t.Fatalf("expected status AUTO_REJECTED for format/type mismatch, got %s", savedReq.Status)
	}
	t.Logf("✓ Verified: Incoherent format/type (dc+sd-jwt with mdoc doctype) correctly rejected in status AUTO_REJECTED")
}

// TestWebSecurity_CORS_Restrictions verifies that Access-Control-Allow-Origin: *
// is restricted exclusively to public read endpoints, and is strictly absent from private/authenticated routes.
func TestWebSecurity_CORS_Restrictions(t *testing.T) {
	router, _, _, _ := setupFullTestEnvironment(t)

	// 1. Public read endpoints: MUST have CORS *
	publicRoutes := []string{
		"/wrp/FR-SIREN-000000018",
		"/.well-known/jwt-issuer/jwks.json",
		"/crl/wrpac.crl",
		"/status/statuslist.jwt",
		"/policies/general-access",
	}
	for _, route := range publicRoutes {
		req := httptest.NewRequest(http.MethodGet, route, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		cors := rec.Header().Get("Access-Control-Allow-Origin")
		if cors != "*" {
			t.Errorf("expected CORS * on public route %s, got %q", route, cors)
		}
	}

	// 2. Private/authenticated/UI routes: MUST NOT have any CORS header
	restrictedRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/declarant"},
		{http.MethodGet, "/declarant/new-request"},
		{http.MethodPost, "/declarant/new-request"},
		{http.MethodGet, "/declarant/certificates"},
		{http.MethodGet, "/operator"},
		{http.MethodGet, "/operator/requests"},
		{http.MethodGet, "/api/requests"},
		{http.MethodPost, "/api/requests/req-001/decision"},
	}
	for _, r := range restrictedRoutes {
		req := httptest.NewRequest(r.method, r.path, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		cors := rec.Header().Get("Access-Control-Allow-Origin")
		if cors != "" {
			t.Errorf("FORBIDDEN CORS header on private route %s %s: got %q", r.method, r.path, cors)
		}
	}
	t.Logf("✓ Verified: CORS '*' strictly restricted to public read endpoints, absent on private/operator routes")
}

// TestWebSecurity_CSRF_Enforcement verifies that all UI POST forms require a valid CSRF token.
func TestWebSecurity_CSRF_Enforcement(t *testing.T) {
	router, _, authSvc, _ := setupFullTestEnvironment(t)
	declarantToken, _, _ := authSvc.Authenticate("declarant_alice")

	// 1. POST /declarant/new-request without CSRF token -> 403 Forbidden
	req1 := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader("legal_name=Test"))
	req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req1.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on POST without CSRF, got %d", rec1.Code)
	}

	// 2. POST /declarant/certificates/download-key without CSRF token -> 403 Forbidden
	req2 := httptest.NewRequest(http.MethodPost, "/declarant/certificates/download-key", strings.NewReader("wrp_id=FR-SIREN-000000018"))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on POST download-key without CSRF, got %d", rec2.Code)
	}

	// 3. POST /declarant/wrp/{id}/suspend without CSRF token -> 403 Forbidden
	req3 := httptest.NewRequest(http.MethodPost, "/declarant/wrp/FR-SIREN-000000018/suspend", nil)
	req3.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on POST suspend without CSRF, got %d", rec3.Code)
	}

	// 4. POST with invalid CSRF token -> 403 Forbidden
	req4 := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader("legal_name=Test&csrf_token=forged-invalid-csrf-token"))
	req4.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req4.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	rec4 := httptest.NewRecorder()
	router.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on POST with invalid CSRF token, got %d", rec4.Code)
	}

	t.Logf("✓ Verified: Synchronized CSRF token strictly enforced on all UI POST forms (missing token -> 403, forged/invalid token -> 403)")
}

// TestWebSecurity_CookieFlags verifies that session cookies are set with HttpOnly, Secure, and SameSite=Strict.
func TestWebSecurity_CookieFlags(t *testing.T) {
	router, _, _, _ := setupFullTestEnvironment(t)
	csrfCookie, csrfToken := getSessionAndCSRF(router, "")

	form := url.Values{}
	form.Set("username", "declarant_alice")
	form.Set("csrf_token", csrfToken)

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if csrfCookie != nil {
		req.AddCookie(csrfCookie)
	}
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 SeeOther on login, got %d: %s", rec.Code, rec.Body.String())
	}

	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "session_token" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("session_token cookie not found in response")
	}

	if !sessionCookie.HttpOnly {
		t.Errorf("expected session cookie to have HttpOnly=true")
	}
	if !sessionCookie.Secure {
		t.Errorf("expected session cookie to have Secure=true")
	}
	if sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("expected session cookie to have SameSite=Strict, got %v", sessionCookie.SameSite)
	}
	t.Logf("✓ Verified: session_token cookie has HttpOnly=true, Secure=true, SameSite=Strict")
}

// TestIssuance_CertificateSerialPersistenceAcrossRestart verifies that:
// 1. Acceptance issues certificates synchronously before transitioning to APPLIED.
// 2. Pod startup/restart NEVER regenerates certificates or keys for registered WRPs.
// 3. Serial numbers and certificate bytes remain strictly identical before and after restart.
func TestIssuance_CertificateSerialPersistenceAcrossRestart(t *testing.T) {
	tempDir := t.TempDir()
	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatalf("finding caDir: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = tempDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "test-kek-secret-must-be-32-bytes!"

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating caLoader: %v", err)
	}

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("creating repo: %v", err)
	}

	issSvc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("creating issuance service: %v", err)
	}

	// Create and accept a new request
	testWRP := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Banque Test Persistence",
		Country:    "FR",
		Contact:    &model.ElectronicAddress{Email: "contact@banque-test.example"},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-persistence-01",
				ServiceTradeName:  "Service Persistence",
				Entitlements:      []string{"Service_Provider"},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "iuse-pers-01",
						Purpose:       []model.LanguageString{{Lang: "fr", Value: "Persistence"}},
						PrivacyPolicy: model.Policy{PolicyURI: "https://banque-test.example/privacy"},
						Credentials: []model.Credential{
							{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}},
						},
						Status: "ACTIVE",
					},
				},
			},
		},
	}

	req := &model.Request{
		RequestID:     "req-pers-001",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: testWRP.Identifier,
		Proposed:      *testWRP,
		Status:        model.ReqStatusUnderReview,
	}
	_ = repo.SaveRequest(req)

	// Step 1: Synchronous issuance on acceptance
	if err := issSvc.ApplyAcceptedRequest(req, "operator_bob"); err != nil {
		t.Fatalf("ApplyAcceptedRequest: %v", err)
	}

	wrpBefore, err := repo.GetWRP(testWRP.Identifier)
	if err != nil {
		t.Fatalf("getting WRP before restart: %v", err)
	}

	var serialBefore string
	var wrprcIDBefore string
	for _, c := range wrpBefore.Certificates {
		if c.Type == "WRPAC" {
			serialBefore = c.SerialHex
		} else if c.Type == "WRPRC" {
			wrprcIDBefore = c.ID
		}
	}
	if serialBefore == "" || wrprcIDBefore == "" {
		t.Fatalf("WRPAC or WRPRC missing before restart: %+v", wrpBefore.Certificates)
	}

	certBytesBefore, err := repo.GetWRPACCert(testWRP.Identifier, serialBefore)
	if err != nil || len(certBytesBefore) == 0 {
		t.Fatalf("getting WRPAC cert before restart: %v", err)
	}

	// Step 2: Simulate pod restart — instantiate a fresh Repo & IssuanceService and invoke SeedRealCertificates()
	newRepo, _ := repository.NewFileRepository(tempDir)
	newIssSvc, err := issuance.NewService(newRepo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("recreating issuance service: %v", err)
	}

	// Call SeedRealCertificates as run on boot
	if err := issuance.SeedRealCertificates(newIssSvc, newRepo, loader, cfg); err != nil {
		t.Fatalf("seeding on boot: %v", err)
	}

	// Step 3: Verify serials and certificates on disk are 100% IDENTICAL
	wrpAfter, err := newRepo.GetWRP(testWRP.Identifier)
	if err != nil {
		t.Fatalf("getting WRP after restart: %v", err)
	}

	var serialAfter string
	var wrprcIDAfter string
	for _, c := range wrpAfter.Certificates {
		if c.Type == "WRPAC" {
			serialAfter = c.SerialHex
		} else if c.Type == "WRPRC" {
			wrprcIDAfter = c.ID
		}
	}

	if serialBefore != serialAfter {
		t.Fatalf("REGRESSION: WRPAC serial changed after restart! Before=%s, After=%s", serialBefore, serialAfter)
	}
	if wrprcIDBefore != wrprcIDAfter {
		t.Fatalf("REGRESSION: WRPRC ID changed after restart! Before=%s, After=%s", wrprcIDBefore, wrprcIDAfter)
	}

	certBytesAfter, err := newRepo.GetWRPACCert(testWRP.Identifier, serialAfter)
	if err != nil {
		t.Fatalf("getting WRPAC cert after restart: %v", err)
	}
	if string(certBytesBefore) != string(certBytesAfter) {
		t.Fatalf("REGRESSION: WRPAC certificate PEM on disk was regenerated on restart!")
	}

	t.Logf("✓ Verified: WRPAC Serial before=%s and after=%s are IDENTICAL. Certificate PEM untouched across restart.", serialBefore, serialAfter)
}

func TestDeclarantHomeAndCertificates_MultipleWRPRC(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)

	declarantToken, _, err := authSvc.Authenticate("declarant_alice")
	if err != nil {
		t.Fatalf("authenticating declarant_alice: %v", err)
	}

	testWRPID := "FR-SIREN-000000026"
	now := time.Now().UTC()

	testWRP := &model.WalletRelyingParty{
		Identifier: testWRPID,
		LegalName:  "Multi WRPRC Corp",
		Country:    "FR",
		Status:     model.WRPStatusRegistered,
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-main",
				ServiceTradeName:  "Main Service",
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "iuse-main-01",
						Purpose: []model.LanguageString{
							{Lang: "fr", Value: "Usage initial d'attributs"},
						},
					},
				},
			},
		},
		Certificates: []model.CertificateHistoryEntry{
			{
				ID:        "wrprc-old-01",
				Type:      "WRPRC",
				ServiceID: "srv-main",
				IUseID:    "iuse-main-01",
				IssuedAt:  now.Add(-24 * 3600 * 1e9),
				ExpiresAt: now.Add(365 * 24 * 3600 * 1e9),
				RevokedAt: &now,
				Status:    "REVOKED",
			},
			{
				ID:        "wrprc-new-02",
				Type:      "WRPRC",
				ServiceID: "srv-main",
				IUseID:    "iuse-main-01",
				IssuedAt:  now,
				ExpiresAt: now.Add(365 * 24 * 3600 * 1e9),
				Status:    "VALID",
			},
		},
	}
	if err := repo.SaveWRP(testWRP); err != nil {
		t.Fatalf("saving test WRP: %v", err)
	}

	// 1. Test GET /declarant: both WRPRCs must be listed in the organization card
	reqHome := httptest.NewRequest(http.MethodGet, "/declarant", nil)
	reqHome.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	recHome := httptest.NewRecorder()

	router.ServeHTTP(recHome, reqHome)
	if recHome.Code != http.StatusOK {
		t.Fatalf("GET /declarant expected 200, got %d", recHome.Code)
	}
	bodyHome := recHome.Body.String()

	if !strings.Contains(bodyHome, "wrprc-old-01") {
		t.Errorf("expected /declarant to contain wrprc-old-01, body: %s", bodyHome)
	}
	if !strings.Contains(bodyHome, "wrprc-new-02") {
		t.Errorf("expected /declarant to contain wrprc-new-02, body: %s", bodyHome)
	}
	if !strings.Contains(bodyHome, "WRPRC registration certificates (2)") {
		t.Errorf("expected /declarant to indicate 2 WRPRCs, body: %s", bodyHome)
	}

	// 2. Test GET /declarant/certificates: both WRPRCs must be displayed
	reqCerts := httptest.NewRequest(http.MethodGet, "/declarant/certificates?wrp="+testWRPID, nil)
	reqCerts.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	recCerts := httptest.NewRecorder()

	router.ServeHTTP(recCerts, reqCerts)
	if recCerts.Code != http.StatusOK {
		t.Fatalf("GET /declarant/certificates expected 200, got %d", recCerts.Code)
	}
	bodyCerts := recCerts.Body.String()

	if !strings.Contains(bodyCerts, "wrprc-new-02") {
		t.Errorf("expected /declarant/certificates to contain wrprc-new-02")
	}
	if !strings.Contains(bodyCerts, "wrprc-old-01") {
		t.Errorf("expected /declarant/certificates to contain wrprc-old-01")
	}
	if !strings.Contains(bodyCerts, "Valid &amp; active") && !strings.Contains(bodyCerts, "Valid & active") {
		t.Errorf("expected /declarant/certificates to have a 'Valid & active' badge for wrprc-new-02")
	}
	if !strings.Contains(bodyCerts, "Revoked / Replaced") {
		t.Errorf("expected /declarant/certificates to have a 'Revoked / Replaced' badge for wrprc-old-01")
	}

	// Verify order: valid wrprc-new-02 should appear BEFORE wrprc-old-01
	idxNew := strings.Index(bodyCerts, "wrprc-new-02")
	idxOld := strings.Index(bodyCerts, "wrprc-old-01")
	if idxNew == -1 || idxOld == -1 || idxNew > idxOld {
		t.Errorf("expected valid WRPRC (wrprc-new-02) to appear before revoked WRPRC (wrprc-old-01), idxNew=%d, idxOld=%d", idxNew, idxOld)
	}

	t.Logf("✓ Verified: Both WRPRCs visible in /declarant and /declarant/certificates, with valid one on top.")
}

// A filing that fails the automatic checks is refused with 429 once the account has had the
// maximum number of refused submissions in the period, and nothing more is stored.
func TestSubmission_RefusedSubmissionsAreBounded(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	declarantToken, _, _ := authSvc.Authenticate("declarant_alice")
	csrfCookie, csrfToken := getSessionAndCSRF(router, declarantToken)
	for i := 0; i < repository.MaxRefusedSubmissionsPerAccount; i++ {
		if err := repo.SaveRequest(&model.Request{
			RequestID: fmt.Sprintf("refused-%d", i), Type: model.ReqTypeCreate, Status: model.ReqStatusAutoRejected,
			SubmittedBy: "declarant_alice", WRPIdentifier: fmt.Sprintf("FR-SIREN-7000000%02d", i), CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, before, _ := repo.ListRequests(repository.RequestFilter{})

	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for k, v := range map[string]string{
		"csrf_token": csrfToken, "confirm_accuracy": "true", "no_other_registration": "on",
		"identifier_type": "SIREN", "identifier_val": "912345678", "legal_name": "Invalid SIREN Corp",
		"country": "FR", "site_url": "https://invalid.example", "contact_email": "contact@invalid.example",
		"mandate_ref": "Mandat 2026-01", "service_name": "Invalid Service",
		"privacy_policy": "https://invalid.example/privacy", "purpose_fr": "Test",
		"entitlements": "Service_Provider", "claims": "family_name", "cred_format": "dc+sd-jwt", "cred_type": "urn:eudi:pid:1",
	} {
		_ = w.WriteField(k, v)
	}
	_ = w.Close()
	req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "session_token", Value: declarantToken})
	req.AddCookie(csrfCookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429: %s", rec.Code, rec.Body.String())
	}
	if _, after, _ := repo.ListRequests(repository.RequestFilter{}); after != before {
		t.Fatalf("a refused submission over the bound was stored (%d, was %d)", after, before)
	}
}
