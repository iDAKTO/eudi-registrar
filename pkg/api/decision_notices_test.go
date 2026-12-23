// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// recordingNotifier records the notices that a decision queues.
type recordingNotifier struct {
	mu       sync.Mutex
	statuses []string
	ready    []string
	comments []string
}

func (n *recordingNotifier) NotifyRequestStatus(_ context.Context, _ *model.RegistrationRequest, prev, next model.RequestStatus, comment, to string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.statuses = append(n.statuses, string(prev)+">"+string(next)+" to "+to)
	n.comments = append(n.comments, comment)
	return nil
}

func (n *recordingNotifier) NotifyCertificatesReady(_ context.Context, wrp *model.WRP, to string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.ready = append(n.ready, wrp.Identifier+" to "+to)
	return nil
}

func newNoticeEnv(t *testing.T) (*hardeningEnv, *recordingNotifier) {
	t.Helper()
	repo, baseDir := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, hardeningSecret)
	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = baseDir
	cfg.Paths.CADir, _ = filepath.Abs(testpki.Dir(t))
	cfg.Security.KEKSecret = "super-secret-kek-key-for-test-32b"
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating CALoader: %v", err)
	}
	signer, _ := api.NewSigner(loader.RegisterSigner.Certificate, loader.RegisterSigner.PrivateKey, loader.RegisterSigner.Chain, cfg.Server.PublicURL)
	issuanceSvc, err := issuance.NewService(repo, loader, cfg, baseDir)
	if err != nil {
		t.Fatalf("issuance service: %v", err)
	}
	handler := api.NewAPIHandler(repo, signer, cfg.Server.PublicURL)
	handler.SetCALoader(loader)
	handler.SetIssuanceService(issuanceSvc)
	notifier := &recordingNotifier{}
	handler.SetDecisionNotices(notifier, "", "en")
	return &hardeningEnv{repo, authSvc, api.NewRouter(handler, authSvc)}, notifier
}

func (e *hardeningEnv) fileCreation(t *testing.T, id string) string {
	t.Helper()
	req := &model.Request{
		RequestID: id, Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
		WRPIdentifier: "FR-SIREN-000000125",
		Proposed: model.WalletRelyingParty{
			Identifier: "FR-SIREN-000000125", LegalName: "Notice SAS", Country: "FR",
			Contact:  &model.ElectronicAddress{Email: "contact@notice.example"},
			Services: []model.WalletRelyingPartyService{{ServiceIdentifier: "srv-1", ServiceTradeName: "Notice", Entitlements: []string{"Service_Provider"}}},
		},
	}
	if err := e.repo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *hardeningEnv) decideAs(t *testing.T, token, id string, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	req := jsonRequest(http.MethodPost, "/api/requests/"+id+"/decision", body)
	req.Header.Set("Authorization", "Bearer "+token)
	return e.do(req)
}

// A refusal through the JSON route has the effects of one in the portal: the appeal routes are
// stored with the decision and added to the reason, and the declarant is told.
func TestAPI_Decision_RefusalStoresAppealsAndNotifiesTheDeclarant(t *testing.T) {
	env, notifier := newNoticeEnv(t)
	id := env.fileCreation(t, "r-notice-refuse")
	rec := env.decideAs(t, env.bearer(t, "claire"), id, map[string]any{"decision": "REFUSED", "reason": "mandate unreadable"})
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
	got, _ := env.repo.GetRequest(id)
	if got.Decision == nil || got.Decision.Appeals == "" {
		t.Fatalf("the appeal routes must be stored with the decision: %+v", got.Decision)
	}
	if !strings.Contains(got.Decision.Reason, "mandate unreadable") || !strings.Contains(got.Decision.Reason, got.Decision.Appeals) {
		t.Errorf("the reason must carry the operator's text and the appeal routes: %q", got.Decision.Reason)
	}
	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	if len(notifier.statuses) != 1 || !strings.HasPrefix(notifier.statuses[0], "UNDER_REVIEW>REFUSED to ") {
		t.Fatalf("the declarant must get one refusal notice: %v", notifier.statuses)
	}
	if !strings.Contains(notifier.comments[0], got.Decision.Appeals) {
		t.Errorf("the notice must carry the appeal routes: %q", notifier.comments[0])
	}
	if len(notifier.ready) != 0 {
		t.Errorf("no certificate notice for a refusal: %v", notifier.ready)
	}
}

// An acceptance through the JSON route tells the declarant that the request is accepted and that
// the certificates are ready, and stores the appeal routes, as the portal does.
func TestAPI_Decision_AcceptanceNotifiesTheDeclarant(t *testing.T) {
	env, notifier := newNoticeEnv(t)
	id := env.fileCreation(t, "r-notice-accept")
	rec := env.decideAs(t, env.bearer(t, "claire"), id, map[string]any{"decision": "ACCEPTED", "reason": "ok", "checks": allChecks})
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
	got, _ := env.repo.GetRequest(id)
	if got.Decision == nil || got.Decision.Appeals == "" {
		t.Fatalf("the appeal routes must be stored with the decision: %+v", got.Decision)
	}
	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	if len(notifier.statuses) != 1 || !strings.HasPrefix(notifier.statuses[0], "UNDER_REVIEW>APPLIED to ") {
		t.Fatalf("the declarant must get one status notice: %v", notifier.statuses)
	}
	if len(notifier.ready) != 1 || !strings.HasPrefix(notifier.ready[0], "FR-SIREN-000000125 to ") {
		t.Fatalf("the declarant must be told that the certificates are ready: %v", notifier.ready)
	}
}

// A request refused for a reason of the request itself sends no notice.
func TestAPI_Decision_NoNoticeWhenTheDecisionFails(t *testing.T) {
	env, notifier := newNoticeEnv(t)
	id := env.fileCreation(t, "r-notice-none")
	rec := env.decideAs(t, env.bearer(t, "claire"), id, map[string]any{"decision": "ACCEPTED", "reason": "ok"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
	if len(notifier.statuses)+len(notifier.ready) != 0 {
		t.Fatalf("no notice expected: %v %v", notifier.statuses, notifier.ready)
	}
}

// Only declarants file requests through the JSON route, as in the portal.
func TestAPI_POST_WRP_RefusesOperatorsAndAdministrators(t *testing.T) {
	env := newHardeningEnv(t, false)
	body := map[string]any{
		"identifier": "FR-SIREN-000000125", "legalName": "Staff SAS", "country": "FR",
		"contact":  map[string]string{"email": "contact@staff.example"},
		"services": []map[string]any{{"serviceIdentifier": "srv-1", "serviceTradeName": "S", "entitlements": []string{"Service_Provider"}}},
	}
	for _, user := range []string{"claire", "admin"} {
		req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", body)
		req.Header.Set("Authorization", "Bearer "+env.bearer(t, user))
		rec := env.do(req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403: %s", user, rec.Code, rec.Body.String())
		}
	}
	reqs, _, _ := env.repo.ListRequests(repository.RequestFilter{WRPIdentifier: "FR-SIREN-000000125"})
	if len(reqs) != 0 {
		t.Errorf("no request must be stored: %d", len(reqs))
	}
}

// The address that answers with a signed token or an HTML page according to Accept says so to the
// caches, whichever branch answers. (The general access policy answers one text to every client:
// it does not vary on Accept.)
func TestAPI_SignedAndHTMLAnswersVaryOnAccept(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	router := publicPagesRouter(t, repo, 0)
	for _, target := range []string{"/wrp/FR-SIREN-000000018"} {
		for _, accept := range []string{"application/jwt", "text/html", "*/*"} {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.Header.Set("Accept", accept)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("GET %s (%s): %d", target, accept, rec.Code)
			}
			if !strings.Contains(rec.Header().Get("Vary"), "Accept") {
				t.Errorf("GET %s (%s): Vary = %q, want Accept", target, accept, rec.Header().Get("Vary"))
			}
		}
	}
}
