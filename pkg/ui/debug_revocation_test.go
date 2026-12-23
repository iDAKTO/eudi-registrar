// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// publicationPendingService is an issuance service whose withdrawals are recorded but whose lists
// cannot be published at once.
type publicationPendingService struct{ IssuanceService }

func (publicationPendingService) RevokeSingleCertificate(string, string, string, string) error {
	return fmt.Errorf("%w: test", issuance.ErrPublicationPending)
}

func (publicationPendingService) RevokeCertificateWithReasonAs(_, _, _, _, _, _ string) error {
	return fmt.Errorf("%w: test", issuance.ErrPublicationPending)
}

// debugRevocationEnv is a debug-enabled portal handler with an administrator, an organisation with
// one valid access certificate, and the real issuance service.
func debugRevocationEnv(t *testing.T, wrap func(IssuanceService) IssuanceService) (*UIHandler, repository.Repository, *model.User) {
	t.Helper()
	tempDir := t.TempDir()
	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("NewFileRepository: %v", err)
	}
	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatalf("locating caDir: %v", err)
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
	h, err := NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	h.SetAuthService(auth.NewService(repo, "test-secret-32-bytes-long-key!!"))
	h.SetCALoader(loader)
	var svc IssuanceService = issSvc
	if wrap != nil {
		svc = wrap(svc)
	}
	h.SetIssuanceService(svc)
	h.SetDebug(true, "dev")

	now := time.Now().UTC()
	if err := repo.SaveWRP(&model.WalletRelyingParty{
		Identifier: "org-abc", LegalName: "ABC Corp", Status: "REGISTERED",
		Certificates: []model.CertificateHistoryEntry{{
			ID: "cert-99887766", SerialHex: "99887766", Type: "WRPAC", Status: "VALID",
			IssuedAt: now, ExpiresAt: now.Add(365 * 24 * time.Hour),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	_ = repo.SaveWRPACCert("org-abc", "99887766", []byte("CERT"), []byte("CHAIN"))
	return h, repo, &model.User{ID: "usr-admin", Username: "admin1", Role: model.RoleAdmin, Status: model.UserStatusActive}
}

func deleteCertificateAsAdmin(t *testing.T, h *UIHandler, admin *model.User) *httptest.ResponseRecorder {
	t.Helper()
	const csrf = "csrf-token-abc"
	form := url.Values{"csrf_token": {csrf}, "entity_id": {"org-abc"}}
	r := httptest.NewRequest(http.MethodPost, "/admin/debug/certificates/WRPAC/99887766/delete", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("type", "WRPAC")
	r.SetPathValue("serial", "99887766")
	r = r.WithContext(context.WithValue(r.Context(), auth.UserContextKey, admin))
	r.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	w := httptest.NewRecorder()
	h.HandleAdminDebugDeleteCertificate(w, r)
	return w
}

// A withdrawal made from the debug tools of an administrator is recorded with the role of the
// administrator, not with the role of an operator.
func TestDebugDeleteCertificate_TheWithdrawalIsRecordedWithTheRoleOfTheAdministrator(t *testing.T) {
	h, repo, admin := debugRevocationEnv(t, nil)
	if w := deleteCertificateAsAdmin(t, h, admin); w.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d, want 303", w.Code)
	}
	rows, err := repo.ListAudit(repository.AuditFilter{Action: "REVOKE_SINGLE_CERTIFICATE"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("%d withdrawal rows, want 1", len(rows))
	}
	if rows[0].Actor != "admin1" || rows[0].Role != model.RoleAdmin {
		t.Errorf("the withdrawal is recorded for %s as %q, want admin1 as %q", rows[0].Actor, rows[0].Role, model.RoleAdmin)
	}
}

// When the withdrawal is recorded and the published lists cannot be updated at once, the tool says
// so, as the operator's route does, instead of showing an error, and deletes nothing.
func TestDebugDeleteCertificate_APublicationPendingIsNotAnError(t *testing.T) {
	h, repo, admin := debugRevocationEnv(t, func(s IssuanceService) IssuanceService { return publicationPendingService{s} })
	w := deleteCertificateAsAdmin(t, h, admin)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d, want 303", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Query().Get("error"); got != "" {
		t.Errorf("the withdrawal is recorded, and the page shows the error %q", got)
	}
	if got := loc.Query().Get("success"); got != "admin.debug.flash.cert_revoked_publication_pending" {
		t.Errorf("banner %q, want the publication-pending one", got)
	}
	if _, err := repo.GetWRPACCert("org-abc", "99887766"); err != nil {
		t.Errorf("the certificate was deleted although its publication is pending: %v", err)
	}
}

func (publicationPendingService) RevokeAllForWRP(string, string, string) error {
	return fmt.Errorf("%w: test", issuance.ErrPublicationPending)
}

func debugAsAdmin(t *testing.T, h *UIHandler, admin *model.User, serve func(http.ResponseWriter, *http.Request), target string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	const csrf = "csrf-token-abc"
	form.Set("csrf_token", csrf)
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("id", "org-abc")
	r = r.WithContext(context.WithValue(r.Context(), auth.UserContextKey, admin))
	r.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrf})
	w := httptest.NewRecorder()
	serve(w, r)
	return w
}

// A suspension from the debug tools whose lists cannot be published at once is a success with a
// pending publication, as for the operator's route: the status is recorded, so the page does not show
// an error that would invite a second try.
func TestDebugStatus_APublicationPendingIsNotAnError(t *testing.T) {
	h, repo, admin := debugRevocationEnv(t, func(s IssuanceService) IssuanceService { return publicationPendingService{s} })
	w := debugAsAdmin(t, h, admin, h.HandleAdminDebugEntityStatus, "/admin/debug/entities/org-abc/status", url.Values{"status": {model.WRPStatusSuspended}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d, want 303", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Query().Get("error"); got != "" {
		t.Errorf("the status is recorded, and the page shows the error %q", got)
	}
	if got := loc.Query().Get("success"); got != "admin.debug.flash.status_changed_publication_pending" {
		t.Errorf("banner %q, want the publication-pending one", got)
	}
	wrp, err := repo.GetWRP("org-abc")
	if err != nil {
		t.Fatal(err)
	}
	if wrp.Status != model.WRPStatusSuspended {
		t.Errorf("status %s, want SUSPENDED", wrp.Status)
	}
	rows, _ := repo.ListAudit(repository.AuditFilter{Action: "DEBUG_STATUS_CHANGE"})
	if len(rows) != 1 || rows[0].Result != "SUCCESS" {
		t.Errorf("the audit row of the change must say SUCCESS: %+v", rows)
	}
}

// The deletion of an entity from the debug tools stops, and deletes nothing, when the revocation of
// its certificates is recorded and not yet published: the deletion would take the revoked rows with it.
func TestDebugDeleteEntity_APublicationPendingDeletesNothing(t *testing.T) {
	h, repo, admin := debugRevocationEnv(t, func(s IssuanceService) IssuanceService { return publicationPendingService{s} })
	w := debugAsAdmin(t, h, admin, h.HandleAdminDebugDeleteEntity, "/admin/debug/entities/org-abc/delete", url.Values{"confirm_id": {"org-abc"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d, want 303", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := loc.Query().Get("error"); got != "" {
		t.Errorf("the revocation is recorded, and the page shows the error %q", got)
	}
	if got := loc.Query().Get("success"); got != "admin.debug.flash.revocation_publication_pending" {
		t.Errorf("banner %q, want the publication-pending one", got)
	}
	if _, err := repo.GetWRP("org-abc"); err != nil {
		t.Errorf("the entity was deleted although the publication is pending: %v", err)
	}
}
