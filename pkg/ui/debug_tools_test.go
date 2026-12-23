// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestDebugPage_FlagDisabled_404(t *testing.T) {
	t.Setenv("REGISTRAR_ENV", "") // the package default is a test environment; this test sets its own
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	uiHandler, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}

	// 1. When flag is false (default)
	uiHandler.SetDebug(false, "development")

	req := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
	ctx := context.WithValue(req.Context(), auth.UserContextKey, admin)
	req = req.WithContext(ctx)
	w := httptest.NewRecorder()
	uiHandler.HandleAdminDebug(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when debug is disabled, got %d", w.Code)
	}

	// 2. When flag is true but env is production
	uiHandler.SetDebug(true, "production")
	w2 := httptest.NewRecorder()
	uiHandler.HandleAdminDebug(w2, req)
	if w2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 in production even with flag true, got %d", w2.Code)
	}

	// 3. When flag is true but OS env ENV=prod
	uiHandler.SetDebug(true, "dev")
	_ = os.Setenv("ENV", "prod")
	defer os.Unsetenv("ENV")
	w3 := httptest.NewRecorder()
	uiHandler.HandleAdminDebug(w3, req)
	if w3.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when ENV=prod, got %d", w3.Code)
	}
}

// Debug tools need the flag AND an explicit local, dev, development or test
// environment: an empty or unknown environment counts as production.
func TestDebugEnabled_OnlyInExplicitNonProductionEnvironment(t *testing.T) {
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "")
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	h, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	for env, want := range map[string]bool{
		"local": true, "dev": true, "development": true, "test": true, "Dev": true,
		"": false, "prod": false, "production": false, "staging": false, "prd": false, "developer": false,
	} {
		h.SetDebug(true, env)
		if got := h.DebugEnabled(); got != want {
			t.Errorf("env %q with the flag set: DebugEnabled = %v, want %v", env, got, want)
		}
		h.SetDebug(false, env)
		if h.DebugEnabled() {
			t.Errorf("env %q without the flag: DebugEnabled must be false", env)
		}
	}
	// ENV and REGISTRAR_ENV take priority over the configured value.
	h.SetDebug(true, "dev")
	t.Setenv("REGISTRAR_ENV", "staging")
	if h.DebugEnabled() {
		t.Error("REGISTRAR_ENV=staging must disable the debug tools")
	}
}

func TestDebugPage_AccessControl(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	uiHandler, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetDebug(true, "dev")

	declarant := &model.User{
		ID:       "usr-declarant",
		Username: "declarant1",
		Role:     model.RoleDeclarant,
		Status:   model.UserStatusActive,
	}
	operator := &model.User{
		ID:       "usr-operator",
		Username: "operator1",
		Role:     model.RoleOperator,
		Status:   model.UserStatusActive,
	}
	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}

	// Unauthenticated -> 303 Redirect to login
	reqUnauth := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
	wUnauth := httptest.NewRecorder()
	uiHandler.HandleAdminDebug(wUnauth, reqUnauth)
	if wUnauth.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 for unauthenticated, got %d", wUnauth.Code)
	}

	// Declarant -> 403 Forbidden
	reqDec := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
	reqDec = reqDec.WithContext(context.WithValue(reqDec.Context(), auth.UserContextKey, declarant))
	wDec := httptest.NewRecorder()
	uiHandler.HandleAdminDebug(wDec, reqDec)
	if wDec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for declarant, got %d", wDec.Code)
	}

	// Operator -> 403 Forbidden
	reqOp := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
	reqOp = reqOp.WithContext(context.WithValue(reqOp.Context(), auth.UserContextKey, operator))
	wOp := httptest.NewRecorder()
	uiHandler.HandleAdminDebug(wOp, reqOp)
	if wOp.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator, got %d", wOp.Code)
	}

	// Admin -> 200 OK
	reqAdmin := httptest.NewRequest(http.MethodGet, "/admin/debug", nil)
	reqAdmin = reqAdmin.WithContext(context.WithValue(reqAdmin.Context(), auth.UserContextKey, admin))
	wAdmin := httptest.NewRecorder()
	uiHandler.HandleAdminDebug(wAdmin, reqAdmin)
	if wAdmin.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin, got %d", wAdmin.Code)
	}
	if !strings.Contains(wAdmin.Body.String(), "Demo environment — destructive tools") {
		t.Fatalf("expected warning banner in body")
	}
}

func TestDebugDeleteEntity_MismatchedConfirmID(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}

	uiHandler, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetDebug(true, "dev")

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}

	// Seed entity
	wrp := &model.WalletRelyingParty{
		Identifier: "org-test-entity-1",
		LegalName:  "Test Entity 1",
		Status:     "REGISTERED",
		Version:    1,
	}
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("SaveWRP: %v", err)
	}

	// Form with mismatched confirm_id
	form := url.Values{}
	form.Set("confirm_id", "wrong-entity-id")

	req := httptest.NewRequest(http.MethodPost, "/admin/debug/entities/org-test-entity-1/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("id", "org-test-entity-1")
	req = req.WithContext(context.WithValue(req.Context(), auth.UserContextKey, admin))
	req.Header.Set("Cookie", "csrf_token="+authSvc.GetOrSetCSRFToken(httptest.NewRecorder(), req))
	form.Set("csrf_token", authSvc.GetOrSetCSRFToken(httptest.NewRecorder(), req))

	// Re-encode request with valid CSRF
	req = httptest.NewRequest(http.MethodPost, "/admin/debug/entities/org-test-entity-1/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("id", "org-test-entity-1")
	req = req.WithContext(context.WithValue(req.Context(), auth.UserContextKey, admin))
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: form.Get("csrf_token")})

	w := httptest.NewRecorder()
	uiHandler.HandleAdminDebugDeleteEntity(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect on mismatch, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "error=") {
		t.Fatalf("expected error in redirect location, got %s", loc)
	}

	// Verify entity is STILL PRESENT
	saved, err := repo.GetWRP("org-test-entity-1")
	if err != nil || saved == nil {
		t.Fatalf("entity should not have been deleted on mismatched confirm_id")
	}
}

func TestDebugDeleteEntity_CascadeSuccess(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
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
	issSvc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("creating issuanceService: %v", err)
	}

	uiHandler, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issSvc)
	uiHandler.SetDebug(true, "dev")

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}

	// Seed entity with certificate
	now := time.Now().UTC()
	wrp := &model.WalletRelyingParty{
		Identifier: "org-to-purge-123",
		LegalName:  "Purge Corp",
		Status:     "REGISTERED",
		Version:    1,
		Certificates: []model.CertificateHistoryEntry{
			{
				ID:        "cert-wrpac-001",
				SerialHex: "01020304",
				Type:      "WRPAC",
				Status:    "VALID",
				IssuedAt:  now,
				ExpiresAt: now.Add(365 * 24 * time.Hour),
			},
		},
	}
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatalf("SaveWRP: %v", err)
	}
	_ = repo.SaveWRPACCert("org-to-purge-123", "01020304", []byte("CERT_PEM"), []byte("CHAIN_PEM"))

	// Seed request for this entity
	reqEntity := &model.Request{
		RequestID:     "req-purge-001",
		Type:          "CREATE",
		WRPIdentifier: "org-to-purge-123",
		Status:        "ACCEPTED",
		SubmittedBy:   "declarant1",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := repo.SaveRequest(reqEntity); err != nil {
		t.Fatalf("SaveRequest: %v", err)
	}

	// Prepare exact confirm_id form
	csrfToken := "valid-csrf-token-123"
	form := url.Values{}
	form.Set("confirm_id", "org-to-purge-123")
	form.Set("csrf_token", csrfToken)

	req := httptest.NewRequest(http.MethodPost, "/admin/debug/entities/org-to-purge-123/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("id", "org-to-purge-123")
	req = req.WithContext(context.WithValue(req.Context(), auth.UserContextKey, admin))
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})

	w := httptest.NewRecorder()
	uiHandler.HandleAdminDebugDeleteEntity(w, req)

	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect on success, got %d", w.Code)
	}
	t.Logf("Redirect location: %s", w.Header().Get("Location"))

	// 1. Verify entity is deleted
	_, err = repo.GetWRP("org-to-purge-123")
	if err == nil {
		t.Fatalf("expected entity to be deleted")
	}

	// 2. Verify request is deleted
	_, err = repo.GetRequest("req-purge-001")
	if err == nil {
		t.Fatalf("expected request to be deleted in cascade")
	}

	// 3. Verify audit log contains DEBUG_PURGE_ENTITY
	entries, err := repo.ListAudit(repository.AuditFilter{Action: "DEBUG_PURGE_ENTITY"})
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected DEBUG_PURGE_ENTITY audit log entry, got err=%v len=%d", err, len(entries))
	}
	if entries[0].TargetID != "org-to-purge-123" {
		t.Fatalf("expected audit target ID org-to-purge-123, got %s", entries[0].TargetID)
	}
}

func TestDebugDeleteCertificateAndRequest(t *testing.T) {
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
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
	issSvc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("creating issuanceService: %v", err)
	}

	uiHandler, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	authSvc := auth.NewService(repo, "test-secret-32-bytes-long-key!!")
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issSvc)
	uiHandler.SetDebug(true, "dev")

	admin := &model.User{
		ID:       "usr-admin",
		Username: "admin1",
		Role:     model.RoleAdmin,
		Status:   model.UserStatusActive,
	}

	csrfToken := "csrf-token-abc"

	// 1. Test Delete Request
	reqObj := &model.Request{
		RequestID:     "req-standalone-001",
		Type:          "CREATE",
		WRPIdentifier: "org-abc",
		Status:        "DRAFT",
		CreatedAt:     time.Now().UTC(),
	}
	_ = repo.SaveRequest(reqObj)

	delReqForm := url.Values{"csrf_token": {csrfToken}}
	httpReq := httptest.NewRequest(http.MethodPost, "/admin/debug/requests/req-standalone-001/delete", strings.NewReader(delReqForm.Encode()))
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.SetPathValue("id", "req-standalone-001")
	httpReq = httpReq.WithContext(context.WithValue(httpReq.Context(), auth.UserContextKey, admin))
	httpReq.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})

	w := httptest.NewRecorder()
	uiHandler.HandleAdminDebugDeleteRequest(w, httpReq)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 for delete request, got %d", w.Code)
	}
	if _, err := repo.GetRequest("req-standalone-001"); err == nil {
		t.Fatalf("expected request req-standalone-001 to be deleted")
	}

	// 2. Test Delete Certificate
	now := time.Now().UTC()
	wrpObj := &model.WalletRelyingParty{
		Identifier: "org-abc",
		LegalName:  "ABC Corp",
		Status:     "REGISTERED",
		Certificates: []model.CertificateHistoryEntry{
			{
				ID:        "cert-99887766",
				SerialHex: "99887766",
				Type:      "WRPAC",
				Status:    "VALID",
				IssuedAt:  now,
				ExpiresAt: now.Add(365 * 24 * time.Hour),
			},
		},
	}
	_ = repo.SaveWRP(wrpObj)
	_ = repo.SaveWRPACCert("org-abc", "99887766", []byte("CERT"), []byte("CHAIN"))
	delCertForm := url.Values{"csrf_token": {csrfToken}, "entity_id": {"org-abc"}}
	httpCert := httptest.NewRequest(http.MethodPost, "/admin/debug/certificates/WRPAC/99887766/delete", strings.NewReader(delCertForm.Encode()))
	httpCert.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpCert.SetPathValue("type", "WRPAC")
	httpCert.SetPathValue("serial", "99887766")
	httpCert = httpCert.WithContext(context.WithValue(httpCert.Context(), auth.UserContextKey, admin))
	httpCert.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})

	wCert := httptest.NewRecorder()
	uiHandler.HandleAdminDebugDeleteCertificate(wCert, httpCert)
	if wCert.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 for delete cert, got %d", wCert.Code)
	}
	if _, err := repo.GetWRPACCert("org-abc", "99887766"); err == nil {
		t.Fatalf("expected certificate 99887766 to be deleted")
	}
}
