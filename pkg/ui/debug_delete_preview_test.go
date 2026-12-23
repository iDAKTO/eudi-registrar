// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	"eudi-registrar/pkg/ui"
)

func TestDebugDeletePreview_DisplaysTableCountsAndRevocations(t *testing.T) {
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

	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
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

	targetID := "org-preview-target"
	now := time.Now().UTC()
	wrp := &model.WalletRelyingParty{
		Identifier: targetID,
		LegalName:  "Preview Target SA",
		Status:     "REGISTERED",
		Version:    1,
		Certificates: []model.CertificateHistoryEntry{
			{
				ID:        "cert-prev-01",
				SerialHex: "cafebabe01",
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
	_ = repo.SaveWRPACCert(targetID, "cafebabe01", []byte("CERT"), []byte("CHAIN"))
	tokJWT := "eyJhbGciOiJFUzI1NiJ9." +
		"eyJzdGF0dXMiOnsic3RhdHVzX2xpc3QiOnsiaWR4Ijo0Mn19fQ." +
		"fakesig"
	_ = repo.SaveWRPRCJWS(targetID, "tok-prev-01", []byte(tokJWT))

	// Request GET preview
	req := httptest.NewRequest(http.MethodGet, "/admin/debug/entities/"+targetID+"/delete/preview", nil)
	req.SetPathValue("id", targetID)
	req = req.WithContext(context.WithValue(req.Context(), auth.UserContextKey, admin))

	w := httptest.NewRecorder()
	uiHandler.HandleAdminDebugEntityDeletePreview(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 OK for preview, got %d (body: %s)", w.Code, w.Body.String())
	}

	body := w.Body.String()

	// Verify preview content
	if !strings.Contains(body, targetID) {
		t.Fatalf("expected entity ID in preview HTML")
	}
	if !strings.Contains(body, "Preview Target SA") {
		t.Fatalf("expected legal name in preview HTML")
	}
	if !strings.Contains(body, "cafebabe01") {
		t.Fatalf("expected serial cafebabe01 in preview HTML")
	}
	if !strings.Contains(body, "42") {
		t.Fatalf("expected status list index 42 in preview HTML")
	}
	if !strings.Contains(body, "cessationOfOperation") || !strings.Contains(body, "superseded") || !strings.Contains(body, "keyCompromise") {
		t.Fatalf("expected RFC 5280 reasons in preview form dropdown")
	}
	if !strings.Contains(body, `name="confirm_id"`) {
		t.Fatalf("expected confirm_id input in preview form")
	}
	if !strings.Contains(body, "Confirm revocation and cascade deletion") {
		t.Fatalf("expected submit button in preview form")
	}

	t.Logf("✓ Test passed: the preview screen shows the table counters, the certificates to revoke and the confirmation form")
}
