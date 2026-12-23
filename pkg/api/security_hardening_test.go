// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

const hardeningSecret = "ZGV2LWtlay1zZWNyZXQta2V5LTMyLWJ5dGVzLWxvbmchIQ=="

// hardeningEnv is a router over a seeded file repository. With issuing, the handler has an
// issuance service (certificates are really issued with the test PKI).
type hardeningEnv struct {
	repo    *repository.FileRepository
	authSvc *auth.Service
	router  http.Handler
}

func newHardeningEnv(t *testing.T, issuing bool) *hardeningEnv {
	t.Helper()
	repo, baseDir := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, hardeningSecret)
	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = baseDir
	cfg.Paths.CADir, _ = filepath.Abs(testpki.Dir(t))
	cfg.Security.KEKSecret = "super-secret-kek-key-for-test-32b"

	if !issuing {
		return &hardeningEnv{repo, authSvc, api.NewRouter(api.NewAPIHandler(repo, nil, "http://localhost:8080"), authSvc)}
	}
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating CALoader: %v", err)
	}
	signer, _ := api.NewSigner(loader.RegisterSigner.Certificate, loader.RegisterSigner.PrivateKey, loader.RegisterSigner.Chain, cfg.Server.PublicURL)
	issuanceSvc, err := issuance.NewService(repo, loader, cfg, baseDir)
	if err != nil {
		t.Fatalf("issuance service: %v", err)
	}
	if err := issuance.SeedRealCertificates(issuanceSvc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates: %v", err)
	}
	handler := api.NewAPIHandler(repo, signer, cfg.Server.PublicURL)
	handler.SetCALoader(loader)
	handler.SetIssuanceService(issuanceSvc)
	return &hardeningEnv{repo, authSvc, api.NewRouter(handler, authSvc)}
}

func (e *hardeningEnv) bearer(t *testing.T, user string) string {
	t.Helper()
	tok, _, err := e.authSvc.Authenticate(user)
	if err != nil {
		t.Fatalf("authenticate %s: %v", user, err)
	}
	return tok
}

func (e *hardeningEnv) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func jsonRequest(method, target string, body any) *http.Request {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, target, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	return req
}

var allChecks = map[string]bool{
	"check_legal_name": true, "check_identifiers": true, "check_url": true, "check_mandate": true,
	"check_entitlements": true, "check_intermediary": true, "check_no_other_registration": true,
}

// A JSON endpoint requires the JSON content type, and a request authenticated by a session cookie
// also needs the CSRF token of that session in X-CSRF-Token; keys and bearer tokens are not browser sessions.
func TestAPI_JSONEndpoints_RequireContentTypeAndCSRFForCookieSessions(t *testing.T) {
	env := newHardeningEnv(t, false)
	token := env.bearer(t, "claire")
	reqID := "req-json-guard"
	_ = env.repo.SaveRequest(&model.Request{
		RequestID: reqID, Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
		WRPIdentifier: "FR-SIREN-000000125", Proposed: model.WalletRelyingParty{Identifier: "FR-SIREN-000000125", LegalName: "X"},
	})
	decisionURL := "/api/requests/" + reqID + "/decision"
	refusal := map[string]string{"decision": "REFUSED", "reason": "incomplete file"}

	withCookie := func(req *http.Request, csrf string) *http.Request {
		req.AddCookie(&http.Cookie{Name: "session_token", Value: token})
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		return req
	}
	good := env.authSvc.GenerateCSRFToken(token)

	t.Run("cookie without CSRF token is refused", func(t *testing.T) {
		if rec := env.do(withCookie(jsonRequest(http.MethodPost, decisionURL, refusal), "")); rec.Code != http.StatusForbidden {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		if got, _ := env.repo.GetRequest(reqID); got.Status != model.ReqStatusUnderReview {
			t.Fatal("the request must not change")
		}
	})
	t.Run("cookie with a token of another session is refused", func(t *testing.T) {
		if rec := env.do(withCookie(jsonRequest(http.MethodPost, decisionURL, refusal), env.authSvc.GenerateCSRFToken("another-session"))); rec.Code != http.StatusForbidden {
			t.Fatalf("got %d", rec.Code)
		}
	})
	t.Run("cookie with a token derived from a planted cookie is refused", func(t *testing.T) {
		req := withCookie(jsonRequest(http.MethodPost, decisionURL, refusal), env.authSvc.GenerateCSRFToken("planted"))
		req.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: "planted"})
		if rec := env.do(req); rec.Code != http.StatusForbidden {
			t.Fatalf("got %d", rec.Code)
		}
	})
	t.Run("a non-JSON content type is refused whatever the credential", func(t *testing.T) {
		for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", ""} {
			req := httptest.NewRequest(http.MethodPost, decisionURL, strings.NewReader(`{"decision":"REFUSED","reason":"x"}`))
			if ct != "" {
				req.Header.Set("Content-Type", ct)
			}
			if rec := env.do(withCookie(req, good)); rec.Code != http.StatusUnsupportedMediaType {
				t.Errorf("cookie, content type %q: got %d", ct, rec.Code)
			}
			req = httptest.NewRequest(http.MethodPost, "/wrp?mandateRef=x", strings.NewReader(`{}`))
			if ct != "" {
				req.Header.Set("Content-Type", ct)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			if rec := env.do(req); rec.Code != http.StatusUnsupportedMediaType {
				t.Errorf("bearer, content type %q on POST /wrp: got %d", ct, rec.Code)
			}
		}
		if got, _ := env.repo.GetRequest(reqID); got.Status != model.ReqStatusUnderReview {
			t.Fatal("the request must not change")
		}
	})
	t.Run("a charset parameter is fine, and a bearer token needs no CSRF token", func(t *testing.T) {
		req := jsonRequest(http.MethodPost, decisionURL, map[string]string{"decision": "REFUSED"})
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("Authorization", "Bearer "+token)
		if rec := env.do(req); rec.Code != http.StatusBadRequest { // reason missing: the handler was reached
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("cookie with the right token reaches the handler", func(t *testing.T) {
		rec := env.do(withCookie(jsonRequest(http.MethodPost, decisionURL, refusal), good))
		if rec.Code != http.StatusOK {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		if got, _ := env.repo.GetRequest(reqID); got.Status != model.ReqStatusRefused {
			t.Fatalf("status %s, want REFUSED", got.Status)
		}
	})
	t.Run("POST /wrp with a cookie needs the token too", func(t *testing.T) {
		body := map[string]any{"identifier": "FR-SIREN-000000133", "legalName": "X", "country": "FR"}
		aliceTok := env.bearer(t, "alice")
		req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS", body)
		req.AddCookie(&http.Cookie{Name: "session_token", Value: aliceTok})
		if rec := env.do(req); rec.Code != http.StatusForbidden {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("an API key needs no CSRF token", func(t *testing.T) {
		secret, _, err := auth.CreateAPIKey(env.repo, "alice", "ci", "admin", 30)
		if err != nil {
			t.Fatal(err)
		}
		req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS", map[string]any{"identifier": "FR-SIREN-000000133", "legalName": "X", "country": "FR"})
		req.Header.Set("Authorization", "Bearer "+secret)
		if rec := env.do(req); rec.Code == http.StatusForbidden || rec.Code == http.StatusUnsupportedMediaType || rec.Code == http.StatusUnauthorized {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
	})
}

// The decision endpoint applies the preconditions of the portal.
func TestAPI_Decision_PreconditionsOfThePortal(t *testing.T) {
	env := newHardeningEnv(t, false)
	op := env.bearer(t, "claire")
	registered, err := env.repo.GetWRP("FR-SIREN-000000018")
	if err != nil || registered == nil {
		t.Fatalf("seed WRP: %v", err)
	}

	newReq := func(id string, mutate func(*model.Request)) *model.Request {
		req := &model.Request{
			RequestID: id, Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
			WRPIdentifier: "FR-SIREN-000000125",
			Proposed: model.WalletRelyingParty{
				Identifier: "FR-SIREN-000000125", LegalName: "Fresh SAS",
				Services: []model.WalletRelyingPartyService{{ServiceIdentifier: "srv-1", Entitlements: []string{"Service_Provider"}}},
			},
		}
		if mutate != nil {
			mutate(req)
		}
		if err := env.repo.SaveRequest(req); err != nil {
			t.Fatal(err)
		}
		return req
	}
	decide := func(id string, body map[string]any) *httptest.ResponseRecorder {
		req := jsonRequest(http.MethodPost, "/api/requests/"+id+"/decision", body)
		req.Header.Set("Authorization", "Bearer "+op)
		return env.do(req)
	}
	accept := func(checks map[string]bool) map[string]any {
		return map[string]any{"decision": "ACCEPTED", "reason": "ok", "checks": checks}
	}
	unchanged := func(t *testing.T, id string, status model.RequestStatus) {
		t.Helper()
		got, _ := env.repo.GetRequest(id)
		if got.Status != status || got.Decision != nil {
			t.Fatalf("the request must not change: status %s, decision %+v", got.Status, got.Decision)
		}
	}

	t.Run("no review grid", func(t *testing.T) {
		newReq("r-nogrid", nil)
		if rec := decide("r-nogrid", map[string]any{"decision": "ACCEPTED", "reason": "ok"}); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		unchanged(t, "r-nogrid", model.ReqStatusUnderReview)
	})
	t.Run("one criterion missing", func(t *testing.T) {
		newReq("r-partial", nil)
		partial := map[string]bool{}
		for k, v := range allChecks {
			partial[k] = v
		}
		delete(partial, "check_mandate")
		rec := decide("r-partial", accept(partial))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "check_mandate") {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("Annex III entitlement without the status check", func(t *testing.T) {
		newReq("r-annex", func(r *model.Request) { r.Proposed.Services[0].Entitlements = []string{"PID_Provider"} })
		rec := decide("r-annex", accept(allChecks))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "check_annex3_status") {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("domain validations never initialised", func(t *testing.T) {
		newReq("r-domains", func(r *model.Request) {
			r.Proposed.Services[0].DNSNames = []string{"never-validated.example.org"}
			r.DomainValidations = nil
		})
		rec := decide("r-domains", accept(allChecks))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "never-validated.example.org") {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		unchanged(t, "r-domains", model.ReqStatusUnderReview)
	})
	t.Run("older request than the registered version", func(t *testing.T) {
		newReq("r-stale", func(r *model.Request) {
			r.Type = model.ReqTypeUpdateIdentity
			r.WRPIdentifier = registered.Identifier
			r.Proposed = *registered
			r.Proposed.LegalName = "Reverting Name"
			r.BaseVersion = registered.Version - 1
		})
		if registered.Version < 2 {
			t.Skip("the seed record is at version 1")
		}
		if rec := decide("r-stale", accept(allChecks)); rec.Code != http.StatusConflict {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		unchanged(t, "r-stale", model.ReqStatusUnderReview)
	})
	t.Run("creation for an organisation registered since", func(t *testing.T) {
		newReq("r-dup", func(r *model.Request) {
			r.WRPIdentifier = registered.Identifier
			r.Proposed = *registered
		})
		if rec := decide("r-dup", accept(allChecks)); rec.Code != http.StatusConflict {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		unchanged(t, "r-dup", model.ReqStatusUnderReview)
	})
	t.Run("without the issuance service the request is left as it is", func(t *testing.T) {
		newReq("r-503", nil)
		if rec := decide("r-503", accept(allChecks)); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		unchanged(t, "r-503", model.ReqStatusUnderReview)
	})
	t.Run("already processed is a conflict, not a server error", func(t *testing.T) {
		for _, st := range []model.RequestStatus{model.ReqStatusApplied, model.ReqStatusRefused} {
			id := "r-done-" + string(st)
			newReq(id, func(r *model.Request) { r.Status = st })
			if rec := decide(id, accept(allChecks)); rec.Code != http.StatusConflict {
				t.Errorf("accept in status %s: got %d: %s", st, rec.Code, rec.Body.String())
			}
			if rec := decide(id, map[string]any{"decision": "REFUSED", "reason": "late"}); rec.Code != http.StatusConflict {
				t.Errorf("refuse in status %s: got %d: %s", st, rec.Code, rec.Body.String())
			}
			if got, _ := env.repo.GetRequest(id); got.Status != st {
				t.Errorf("status %s changed to %s", st, got.Status)
			}
		}
	})
	t.Run("a refusal needs a reason", func(t *testing.T) {
		newReq("r-noreason", nil)
		if rec := decide("r-noreason", map[string]any{"decision": "REFUSED"}); rec.Code != http.StatusBadRequest {
			t.Fatalf("got %d", rec.Code)
		}
		unchanged(t, "r-noreason", model.ReqStatusUnderReview)
	})
	t.Run("a refusal is recorded with its audit row", func(t *testing.T) {
		newReq("r-refuse", nil)
		if rec := decide("r-refuse", map[string]any{"decision": "REFUSED", "reason": "not compliant"}); rec.Code != http.StatusOK {
			t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
		}
		got, _ := env.repo.GetRequest("r-refuse")
		if got.Status != model.ReqStatusRefused || got.Decision == nil || got.Decision.Outcome != "REFUSED" {
			t.Fatalf("unexpected request: %+v", got)
		}
		entries, _ := env.repo.ListAudit(repository.AuditFilter{Action: "REQUEST_REFUSED", TargetID: "r-refuse"})
		if len(entries) != 1 {
			t.Fatalf("expected one audit row, got %d", len(entries))
		}
	})
}

// A refusal cannot overwrite an application running at the same time: of the two decisions
// exactly one wins, and the request, the register and the audit log tell the same story.
func TestAPI_Decision_RefusalAndAcceptanceCannotBothWin(t *testing.T) {
	env := newHardeningEnv(t, true)
	alice := env.bearer(t, "alice")
	op := env.bearer(t, "claire")
	admin := env.bearer(t, "admin")

	post := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-2026-0002", map[string]any{
		"identifier": "FR-SIREN-000000125", "legalName": "Race Test SAS", "country": "FR",
		"contact":  map[string]string{"email": "contact@race.example", "phone": "+33199001234"},
		"services": []map[string]any{{"serviceIdentifier": "srv-race", "serviceTradeName": "Race", "entitlements": []string{"Service_Provider"}}},
	})
	post.Header.Set("Authorization", "Bearer "+alice)
	rec := env.do(post)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("creation: %d %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	reqID := resp["requestId"].(string)

	results := make([]int, 2)
	var wg sync.WaitGroup
	for i, c := range []struct {
		token string
		body  map[string]any
	}{
		{op, map[string]any{"decision": "ACCEPTED", "reason": "ok", "checks": allChecks}},
		{admin, map[string]any{"decision": "REFUSED", "reason": "no"}},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := jsonRequest(http.MethodPost, "/api/requests/"+reqID+"/decision", c.body)
			req.Header.Set("Authorization", "Bearer "+c.token)
			results[i] = env.do(req).Code
		}()
	}
	wg.Wait()

	got, _ := env.repo.GetRequest(reqID)
	wrp, _ := env.repo.GetWRP("FR-SIREN-000000125")
	switch {
	case results[0] == http.StatusOK && results[1] == http.StatusConflict:
		if got.Status != model.ReqStatusApplied || wrp == nil {
			t.Fatalf("accepted: request %s, registered %v", got.Status, wrp != nil)
		}
	case results[0] == http.StatusConflict && results[1] == http.StatusOK:
		if got.Status != model.ReqStatusRefused || wrp != nil {
			t.Fatalf("refused: request %s, registered %v", got.Status, wrp != nil)
		}
	default:
		t.Fatalf("exactly one decision must win: accept=%d refuse=%d (request %s, registered %v)", results[0], results[1], got.Status, wrp != nil)
	}
}

// POST /wrp applies the preconditions of the portal's registration form.
func TestAPI_POST_WRP_PreconditionsOfThePortal(t *testing.T) {
	env := newHardeningEnv(t, false)
	alice := env.bearer(t, "alice")
	body := map[string]any{
		"identifier": "FR-SIREN-000000125", "legalName": "Fresh SAS", "country": "FR",
		"contact":  map[string]string{"email": "contact@fresh.example"},
		"services": []map[string]any{{"serviceIdentifier": "srv-1", "serviceTradeName": "Fresh", "entitlements": []string{"Service_Provider"}, "dnsNames": []string{"fresh.example.org"}}},
	}
	post := func(target string, body any) *httptest.ResponseRecorder {
		req := jsonRequest(http.MethodPost, target, body)
		req.Header.Set("Authorization", "Bearer "+alice)
		req.RemoteAddr = "198.51.100.7:4242"
		req.Header.Set("User-Agent", strings.Repeat("A", 1000)+"\r\nForged: line")
		return env.do(req)
	}

	if rec := post("/wrp", body); rec.Code != http.StatusBadRequest {
		t.Fatalf("no mandate reference: got %d: %s", rec.Code, rec.Body.String())
	}
	rec := post("/wrp?mandateRef=KBIS-2026-0003", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	stored, _ := env.repo.GetRequest(resp["requestId"].(string))
	if len(stored.Evidence) != 1 || stored.Evidence[0].Kind != "power_of_attorney" || stored.Evidence[0].Ref != "KBIS-2026-0003" {
		t.Errorf("the mandate reference must be recorded as evidence: %+v", stored.Evidence)
	}
	if entry := stored.DomainValidations["fresh.example.org"]; entry == nil || entry.Status != "pending" {
		t.Errorf("the declared domain name must start pending validation: %+v", stored.DomainValidations)
	}

	if rec := post("/wrp?mandateRef=KBIS-2026-0003", body); rec.Code != http.StatusConflict {
		t.Fatalf("a second creation while one is open: got %d: %s", rec.Code, rec.Body.String())
	}

	// A registered organisation cannot be created again.
	registered, _ := env.repo.GetWRP("FR-SIREN-000000018")
	body["identifier"] = registered.Identifier
	if rec := post("/wrp?mandateRef=KBIS", body); rec.Code != http.StatusConflict {
		t.Fatalf("registered identifier: got %d: %s", rec.Code, rec.Body.String())
	}

	// The audit row carries the real client address and a bounded, clean user agent.
	entries, _ := env.repo.ListAudit(repository.AuditFilter{Action: "CREATE_WRP_REQUEST_SUBMITTED"})
	if len(entries) != 1 {
		t.Fatalf("expected one audit row, got %d", len(entries))
	}
	if entries[0].IP != "198.51.100.7" {
		t.Errorf("audit address %q, want the client's", entries[0].IP)
	}
	if ua := entries[0].UserAgent; len(ua) > 256 || strings.ContainsAny(ua, "\r\n") {
		t.Errorf("user agent not bounded or clean: %d characters", len(ua))
	}
}

// A declaration that fails a blocking check is not announced as sent for review: the answer is
// 422 with the failed checks, and nothing is registered. Here a claim path carries markup, and a
// service that is not a verifier declares an intended use.
func TestAPI_POST_WRP_RejectedDeclarationIsAnsweredAsRejected(t *testing.T) {
	env := newHardeningEnv(t, false)
	alice := env.bearer(t, "alice")
	use := func(path string) map[string]any {
		return map[string]any{
			"intendedUseIdentifier": "account-opening",
			"purpose":               []map[string]string{{"lang": "en", "value": "Identity check to open an account"}},
			"privacyPolicy":         map[string]string{"policyURI": "https://fresh.example.org/privacy"},
			"credentials": []map[string]any{{"format": "dc+sd-jwt", "type": "urn:eudi:pid:1",
				"claims": []map[string]any{{"path": []string{path}}}}},
		}
	}
	declaration := func(identifier, entitlement, path string) map[string]any {
		return map[string]any{
			"identifier": identifier, "legalName": "Fresh SAS", "country": "FR",
			"contact": map[string]string{"email": "contact@fresh.example"},
			"services": []map[string]any{{"serviceIdentifier": "srv-1", "serviceTradeName": "Fresh",
				"entitlements": []string{entitlement}, "dnsNames": []string{"fresh.example.org"},
				"intendedUses": []map[string]any{use(path)}}},
		}
	}
	for name, body := range map[string]map[string]any{
		"claim path with markup":                   declaration("FR-SIREN-000000133", "Service_Provider", "<img src=x onerror=alert(1)>"),
		"intended use on a service not a verifier": declaration("FR-SIREN-000000141", "PID_Provider", "family_name"),
	} {
		t.Run(name, func(t *testing.T) {
			req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-2026-0004", body)
			req.Header.Set("Authorization", "Bearer "+alice)
			rec := env.do(req)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("got %d, want 422: %s", rec.Code, rec.Body.String())
			}
			var resp struct {
				Status        string              `json:"status"`
				RequestStatus string              `json:"requestStatus"`
				FailedChecks  []map[string]string `json:"failedChecks"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Status != "rejected" || resp.RequestStatus != model.ReqStatusAutoRejected || len(resp.FailedChecks) == 0 {
				t.Errorf("the answer must say the request is rejected and why: %s", rec.Body.String())
			}
			if wrp, _ := env.repo.GetWRP(body["identifier"].(string)); wrp != nil {
				t.Errorf("a rejected declaration was registered")
			}
		})
	}
}

// An action taken with an API key is audited with the identifier of the key, never the key.
func TestAPI_AuditRowOfAnAPIKeyCall(t *testing.T) {
	env := newHardeningEnv(t, false)
	secret, key, err := auth.CreateAPIKey(env.repo, "alice", "ci", "admin", 30)
	if err != nil {
		t.Fatal(err)
	}
	req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS", map[string]any{
		"identifier": "FR-SIREN-000000125", "legalName": "Fresh SAS", "country": "FR",
		"contact":  map[string]string{"email": "contact@fresh.example"},
		"services": []map[string]any{{"serviceIdentifier": "srv-1", "serviceTradeName": "Fresh", "entitlements": []string{"Service_Provider"}}},
	})
	req.Header.Set("Authorization", "Bearer "+secret)
	req.RemoteAddr = "198.51.100.9:1"
	if rec := env.do(req); rec.Code != http.StatusAccepted {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
	entries, _ := env.repo.ListAudit(repository.AuditFilter{Action: "CREATE_WRP_REQUEST_SUBMITTED"})
	if len(entries) != 1 {
		t.Fatalf("expected one audit row, got %d", len(entries))
	}
	raw, _ := json.Marshal(entries[0])
	if strings.Contains(string(raw), secret) {
		t.Fatal("the audit row contains the API key")
	}
	if entries[0].Details["apiKeyId"] != key.ID || entries[0].ActorProvider != "api_key" || entries[0].IP != "198.51.100.9" {
		t.Errorf("unexpected audit row: %+v", entries[0])
	}
}

// The decision of a request fails when its audit row cannot be written.
func TestAPI_Decision_FailsWhenTheAuditRowCannotBeWritten(t *testing.T) {
	env := newHardeningEnv(t, false)
	failing := auditFailingRepo{env.repo}
	router := api.NewRouter(api.NewAPIHandler(failing, nil, "http://localhost:8080"), env.authSvc)
	_ = env.repo.SaveRequest(&model.Request{
		RequestID: "r-audit", Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
		WRPIdentifier: "FR-SIREN-000000125", Proposed: model.WalletRelyingParty{Identifier: "FR-SIREN-000000125"},
	})
	req := jsonRequest(http.MethodPost, "/api/requests/r-audit/decision", map[string]string{"decision": "REFUSED", "reason": "no"})
	req.Header.Set("Authorization", "Bearer "+env.bearer(t, "claire"))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
}

type auditFailingRepo struct{ *repository.FileRepository }

func (auditFailingRepo) LogAudit(*model.AuditEntry) error { return fmt.Errorf("audit storage down") }

func (f auditFailingRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	return f.FileRepository.WithTx(ctx, func(repository.Repository) error { return fn(f) })
}
