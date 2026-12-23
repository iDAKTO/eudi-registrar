// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
)

// file posts the form of a change of the organisation with a file, replacing some fields.
func (e *appliedChangeEnv) file(account string, override map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	token, _, err := e.authSvc.Authenticate(account)
	if err != nil {
		e.t.Fatal(err)
	}
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	recGet := httptest.NewRecorder()
	e.router.ServeHTTP(recGet, reqGet)
	csrf := e.authSvc.GetOrSetCSRFToken(recGet, reqGet)

	e.n++
	fields := map[string]string{
		"csrf_token": csrf, "confirm_accuracy": "true", "from_wrp": boundOrgID, "wrp_identifier": boundOrgID,
		"legal_name": "Acme Transparence SAS", "trade_name": "Acme Transparence", "id_type": "SIREN", "id_value": "000000026",
		"country": "FR", "org_url": "https://acme.example", "org_email": "contact@acme.example",
		"rep_name": "Alice Dupont", "rep_role": "Managing Director", "rep_email": "alice.dupont@test-corp.example",
		"dpa_name": "Example Office", "dpa_country": "FR", "dpa_url": "https://dpo.example.net",
		"service_id": "srv-acme-login", "service_name": "Acme Login", "intended_use_id": "use-login",
		"purpose_fr": "Authentification", "cred_format": "dc+sd-jwt",
		"policy_url": fmt.Sprintf("https://acme.example/privacy-%d", e.n),
	}
	for k, v := range override {
		fields[k] = v
	}
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for k, v := range fields {
		_ = w.WriteField(k, v)
	}
	_ = w.WriteField("entitlements", "Service_Provider")
	_ = w.WriteField("claims", "family_name")
	part, err := w.CreateFormFile("mandate_file", "mandate.pdf")
	if err != nil {
		e.t.Fatal(err)
	}
	_, _ = part.Write(append([]byte("%PDF-1.4 "), bytes.Repeat([]byte("x"), 2000)...))
	_ = w.Close()
	req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

// abandon posts the declarant's abandonment of a request.
func (e *appliedChangeEnv) abandon(account, requestID string) *httptest.ResponseRecorder {
	e.t.Helper()
	token, _, err := e.authSvc.Authenticate(account)
	if err != nil {
		e.t.Fatal(err)
	}
	reqGet := httptest.NewRequest(http.MethodGet, "/declarant/new-request", nil)
	reqGet.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	recGet := httptest.NewRecorder()
	e.router.ServeHTTP(recGet, reqGet)
	csrf := e.authSvc.GetOrSetCSRFToken(recGet, reqGet)
	req := httptest.NewRequest(http.MethodPost, "/declarant/requests/"+requestID+"/delete", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *appliedChangeEnv) heldRequest() *model.Request {
	e.t.Helper()
	for _, r := range e.requests() {
		if r.Status == model.ReqStatusUnderReview && r.HeldReason != "" {
			return r
		}
	}
	e.t.Fatal("no held request")
	return nil
}

// A change that the declarant abandons does not keep its file: the content goes, the trace stays.
func TestAbandonedHeldChange_DoesNotKeepItsFile(t *testing.T) {
	e := newAppliedChangeEnv(t, config.PolicyConfig{ResponseDays: 10}, 1)
	for i := 0; i < 2; i++ {
		if rec := e.file("declarant_alice", nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("change %d: HTTP %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	held := e.heldRequest()
	if att, err := e.repo.GetAttachmentByRequest(held.RequestID); err != nil || len(att.Data) == 0 {
		t.Fatalf("a held change keeps its file while it waits: %v", err)
	}
	if e.storedFiles() != 1 {
		t.Fatalf("%d files on disk, want 1", e.storedFiles())
	}
	if rec := e.abandon("declarant_alice", held.RequestID); rec.Code != http.StatusSeeOther {
		t.Fatalf("abandon: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	att, err := e.repo.GetAttachmentByRequest(held.RequestID)
	if err != nil || len(att.Data) != 0 || att.Filename == "" {
		t.Fatalf("the content must be gone and the row kept: %+v %v", att, err)
	}
	if e.storedFiles() != 0 {
		t.Errorf("%d files left on disk", e.storedFiles())
	}
}

// A submission split in two (an identity change and a held change) stores the upload once; the
// file stays while one of the two requests is alive.
func TestSplitSubmission_StoresTheUploadOnce(t *testing.T) {
	e := newAppliedChangeEnv(t, config.PolicyConfig{ResponseDays: 10}, 1)
	if rec := e.file("declarant_alice", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("first change: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	// A change of the sub-entitlements (identity, reviewed) and a new privacy policy address (held:
	// the budget is used).
	if rec := e.file("declarant_alice", map[string]string{"sub_entitlements_text": "sub-entitlement-test"}); rec.Code != http.StatusSeeOther {
		t.Fatalf("mixed submission: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	held := e.heldRequest()
	var identity *model.Request
	for _, r := range e.requests() {
		if r.RequestID != held.RequestID && r.Status == model.ReqStatusUnderReview {
			identity = r
		}
	}
	if identity == nil {
		for _, r := range e.requests() {
			t.Logf("request %s type %s status %s held %q", r.RequestID, r.Type, r.Status, r.HeldReason)
		}
		t.Fatal("the identity part was not filed")
	}
	if identity.AttachmentRequestID() != held.RequestID {
		t.Fatalf("the identity part must refer to the upload of the held part: %q", identity.AttachmentRequestID())
	}
	if e.storedFiles() != 1 {
		t.Errorf("%d files stored for one upload", e.storedFiles())
	}
	if _, err := e.repo.GetAttachmentByRequest(identity.RequestID); err == nil {
		t.Errorf("the identity part stored a second copy")
	}

	// Abandoning the held part keeps the file: the identity part is still under review.
	if rec := e.abandon("declarant_alice", held.RequestID); rec.Code != http.StatusSeeOther {
		t.Fatalf("abandon: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if att, err := e.repo.GetAttachmentByRequest(held.RequestID); err != nil || len(att.Data) == 0 {
		t.Errorf("the shared file must stay while the other request is alive: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dataDir, "mandates", held.RequestID, "mandate.bin")); err != nil {
		t.Errorf("the file on disk must stay: %v", err)
	}
}
