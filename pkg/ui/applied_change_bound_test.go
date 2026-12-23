// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	"eudi-registrar/pkg/ui"
)

const boundOrgID = "FR-SIREN-000000026"

// appliedChangeEnv is a registrar with one registered organisation and two declarants who manage it.
type appliedChangeEnv struct {
	t       *testing.T
	dataDir string
	repo    repository.Repository
	authSvc *auth.Service
	router  http.Handler
	n       int
}

func newAppliedChangeEnv(t *testing.T, policy config.PolicyConfig, reissueBudget int) *appliedChangeEnv {
	t.Helper()
	dataDir := t.TempDir()
	users := `[
		{"username": "declarant_alice", "displayName": "Alice", "email": "alice@test-corp.example", "role": "declarant", "wrpIdentifiers": ["` + boundOrgID + `"]},
		{"username": "declarant_bob", "displayName": "Bob", "email": "bob@test-corp.example", "role": "declarant", "wrpIdentifiers": ["` + boundOrgID + `"]}
	]`
	_ = os.WriteFile(filepath.Join(dataDir, "users.json"), []byte(users), 0o644)
	_ = os.MkdirAll(filepath.Join(dataDir, "wrp"), 0o755)
	_ = os.MkdirAll(filepath.Join(dataDir, "requests"), 0o755)
	repo, err := repository.NewFileRepository(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	authSvc := auth.NewService(repo, "test-kek-secret-must-be-32-bytes!")
	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatal(err)
	}
	uiHandler.SetAuthService(authSvc)
	uiHandler.SetPolicyConfig(policy)

	caDir, err := filepath.Abs(testpki.Dir(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Paths:    config.PathsConfig{DataDir: dataDir, CADir: caDir},
		Server:   config.ServerConfig{PublicURL: "http://localhost:8080"},
		Security: config.SecurityConfig{KEKSecret: "test-kek-passphrase-32bytes-secret!", KeyRetentionDays: 7},
		PKI: config.PKIConfig{
			RegisterSignerName: "registrar-signer-v1", WRPACCAName: "ca-wrpac-v1",
			WRPRCSignerName: "wrprc-signer-v2", StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
		WRPRC: config.WRPRCConfig{ReissueBudget: reissueBudget},
	}
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	issSvc, err := issuance.NewService(repo, loader, cfg, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	uiHandler.SetIssuanceService(issSvc)

	now := time.Now().UTC()
	mandateFuture := now.AddDate(1, 0, 0)
	if err := repo.SaveWRP(&model.WalletRelyingParty{
		Identifier: boundOrgID, LegalName: "Acme Transparence SAS", TradeName: "Acme Transparence", Country: "FR",
		URL: "https://acme.example", Contact: &model.ElectronicAddress{Email: "contact@acme.example"},
		Status: model.WRPStatusRegistered, Version: 1,
		Identifiers:          []model.Identifier{{Type: "SIREN", Value: "000000026"}},
		LegalRepresentative:  &model.LegalRepresentative{Name: "Alice Dupont", Role: "Managing Director", Email: "alice.dupont@test-corp.example", MandateExpiresAt: &mandateFuture},
		SupervisoryAuthority: model.SupervisoryAuthority{Name: "Example Office", Country: "FR", URI: "https://dpo.example.net"},
		RegisteredAt:         now.AddDate(0, -1, 0), UpdatedAt: now.AddDate(0, -1, 0),
		Services: []model.WalletRelyingPartyService{{
			ServiceIdentifier: "srv-acme-login", ServiceTradeName: "Acme Login", Entitlements: []string{"Service_Provider"},
			IntendedUses: []model.IntendedUse{{
				IntendedUseID: "use-login", Purpose: []model.LanguageString{{Lang: "fr", Value: "Authentification"}},
				PrivacyPolicy: model.Policy{PolicyURI: "https://acme.example/privacy"},
				Credentials:   []model.Credential{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}}},
			}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	router := api.NewRouter(api.NewAPIHandler(repo, nil, "http://localhost:8080"), authSvc, uiHandler)
	return &appliedChangeEnv{t: t, dataDir: dataDir, repo: repo, authSvc: authSvc, router: router}
}

// changePrivacyPolicy files, as the account, a change of the privacy policy address with a file
// of fileSize bytes, and returns the response.
func (e *appliedChangeEnv) changePrivacyPolicy(account string, fileSize int) *httptest.ResponseRecorder {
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
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for k, v := range map[string]string{
		"csrf_token": csrf, "confirm_accuracy": "true", "from_wrp": boundOrgID, "wrp_identifier": boundOrgID,
		"legal_name": "Acme Transparence SAS", "trade_name": "Acme Transparence", "id_type": "SIREN", "id_value": "000000026",
		"country": "FR", "org_url": "https://acme.example", "org_email": "contact@acme.example",
		"rep_name": "Alice Dupont", "rep_role": "Managing Director", "rep_email": "alice.dupont@test-corp.example",
		"dpa_name": "Example Office", "dpa_country": "FR", "dpa_url": "https://dpo.example.net",
		"service_id": "srv-acme-login", "service_name": "Acme Login", "intended_use_id": "use-login",
		"purpose_fr": "Authentification", "cred_format": "dc+sd-jwt",
		"policy_url": fmt.Sprintf("https://acme.example/privacy-%d", e.n),
	} {
		_ = w.WriteField(k, v)
	}
	_ = w.WriteField("entitlements", "Service_Provider")
	_ = w.WriteField("claims", "family_name")
	if fileSize > 0 {
		part, err := w.CreateFormFile("mandate_file", "mandate.pdf")
		if err != nil {
			e.t.Fatal(err)
		}
		_, _ = part.Write(append([]byte("%PDF-1.4 "), bytes.Repeat([]byte("x"), fileSize)...))
	}
	_ = w.Close()
	req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

// storedFiles counts the uploaded files kept in the data directory.
func (e *appliedChangeEnv) storedFiles() int {
	n := 0
	_ = filepath.WalkDir(filepath.Join(e.dataDir, "mandates"), func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

func (e *appliedChangeEnv) requests() []*model.Request {
	e.t.Helper()
	reqs, _, err := e.repo.ListRequests(repository.RequestFilter{WRPIdentifier: boundOrgID})
	if err != nil {
		e.t.Fatal(err)
	}
	return reqs
}

// A change that is applied at once is not reviewed, so the file that came with it is not kept.
func TestAppliedChange_DoesNotKeepTheUploadedFile(t *testing.T) {
	e := newAppliedChangeEnv(t, config.PolicyConfig{ResponseDays: 10}, 0)
	for i := 0; i < 3; i++ {
		if rec := e.changePrivacyPolicy("declarant_alice", 3000); rec.Code != http.StatusSeeOther {
			t.Fatalf("change %d: HTTP %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	applied := 0
	for _, r := range e.requests() {
		if r.Status == model.ReqStatusApplied {
			applied++
		}
		if att, err := e.repo.GetAttachmentByRequest(r.RequestID); err == nil && att != nil {
			t.Errorf("request %s (%s) kept an uploaded file", r.RequestID, r.Status)
		}
	}
	if applied != 3 {
		t.Fatalf("%d changes applied, want 3", applied)
	}
	if n := e.storedFiles(); n != 0 {
		t.Fatalf("%d uploaded files on disk for changes that nobody reviews", n)
	}
}

// The changes applied at once by one account are bounded over 24 hours: beyond the bound the
// answer is 429 and nothing is stored (no request, no file).
func TestAppliedChange_IsBoundedPerAccount(t *testing.T) {
	e := newAppliedChangeEnv(t, config.PolicyConfig{ResponseDays: 10, MaxAppliedChangesPerAccount: 3, MaxAppliedChangesPerOrganisation: 50}, 0)
	for i := 0; i < 3; i++ {
		if rec := e.changePrivacyPolicy("declarant_alice", 2000); rec.Code != http.StatusSeeOther {
			t.Fatalf("change %d: HTTP %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	before := len(e.requests())
	rec := e.changePrivacyPolicy("declarant_alice", 2000)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("beyond the bound: HTTP %d, want 429: %s", rec.Code, rec.Body.String())
	}
	if after := len(e.requests()); after != before {
		t.Errorf("a refused change stored a request: %d -> %d", before, after)
	}
	if n := e.storedFiles(); n != 0 {
		t.Errorf("%d files stored", n)
	}
	// Another account is not affected by the first one's bound.
	if rec := e.changePrivacyPolicy("declarant_bob", 0); rec.Code != http.StatusSeeOther {
		t.Fatalf("another account: HTTP %d: %s", rec.Code, rec.Body.String())
	}
}

// The changes applied on one organisation are bounded whoever files them.
func TestAppliedChange_IsBoundedPerOrganisation(t *testing.T) {
	e := newAppliedChangeEnv(t, config.PolicyConfig{ResponseDays: 10, MaxAppliedChangesPerAccount: 50, MaxAppliedChangesPerOrganisation: 3}, 0)
	for i, acct := range []string{"declarant_alice", "declarant_bob", "declarant_alice"} {
		if rec := e.changePrivacyPolicy(acct, 0); rec.Code != http.StatusSeeOther {
			t.Fatalf("change %d by %s: HTTP %d: %s", i, acct, rec.Code, rec.Body.String())
		}
	}
	for _, acct := range []string{"declarant_bob", "declarant_alice"} {
		rec := e.changePrivacyPolicy(acct, 0)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s beyond the organisation bound: HTTP %d, want 429: %s", acct, rec.Code, rec.Body.String())
		}
	}
}

// A change that cannot be applied without review is held for an operator, and keeps its file; the
// organisation holds one such request, and a second one is refused without its file being stored.
func TestHeldChange_KeepsItsFileAndTheOrganisationHoldsOne(t *testing.T) {
	e := newAppliedChangeEnv(t, config.PolicyConfig{ResponseDays: 10}, 1)
	var heldID string
	first := e.changePrivacyPolicy("declarant_alice", 2000)
	if first.Code != http.StatusSeeOther {
		t.Fatalf("first change: HTTP %d: %s", first.Code, first.Body.String())
	}
	// The re-issue budget of one is used by the first change; the next ones are held or refused.
	second := e.changePrivacyPolicy("declarant_alice", 2000)
	for _, r := range e.requests() {
		if r.Status == model.ReqStatusUnderReview && r.HeldReason != "" {
			heldID = r.RequestID
		}
	}
	if heldID == "" {
		t.Fatalf("the second change was not held (HTTP %d)", second.Code)
	}
	if att, err := e.repo.GetAttachmentByRequest(heldID); err != nil || att == nil {
		t.Errorf("a held change is reviewed: its file must be kept (%v)", err)
	}
	files, requests := e.storedFiles(), len(e.requests())
	third := e.changePrivacyPolicy("declarant_alice", 2000)
	if third.Code == http.StatusSeeOther {
		t.Fatalf("a second held change on the same organisation was accepted")
	}
	if e.storedFiles() != files {
		t.Errorf("a refused change stored a file: %d -> %d", files, e.storedFiles())
	}
	// The refusal is stored as a refused submission (counted by its own bound), without the file.
	if n := len(e.requests()); n != requests+1 {
		t.Errorf("requests %d -> %d, want the refused one stored", requests, n)
	}
	for _, r := range e.requests() {
		if r.Status == model.ReqStatusAutoRejected {
			if att, err := e.repo.GetAttachmentByRequest(r.RequestID); err == nil && att != nil {
				t.Errorf("a refused change kept its file")
			}
		}
	}
}
