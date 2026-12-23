// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// The anonymous public routes are limited per client address; 429 with Retry-After.
func TestAPI_PublicRoutesAreRateLimitedPerClientAddress(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, hardeningSecret)
	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	handler.SetPublicRateLimit(3)
	router := api.NewRouter(handler, authSvc)

	get := func(remote, xff, bearer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/wrp/NO-SUCH-ORGANISATION", nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	for i := 0; i < 3; i++ {
		if rec := get("203.0.113.9:1111", "", ""); rec.Code != http.StatusNotFound {
			t.Fatalf("request %d: got %d", i, rec.Code)
		}
	}
	rec := get("203.0.113.9:2222", "", "")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("beyond the limit: got %d", rec.Code)
	}
	if n, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || n < 1 || n > 61 {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	// Another address is not affected.
	if rec := get("203.0.113.10:1111", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("another client: got %d", rec.Code)
	}
	// A forged X-Forwarded-For from a public address does not change the client.
	if rec := get("203.0.113.9:3333", "198.51.100.1", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("forged forwarding header: got %d", rec.Code)
	}
	// Behind a reverse proxy (private peer) the last forwarded value is the client.
	for i := 0; i < 3; i++ {
		if rec := get("10.0.0.5:1", "198.51.100.77", ""); rec.Code != http.StatusNotFound {
			t.Fatalf("proxied client, request %d: got %d", i, rec.Code)
		}
	}
	if rec := get("10.0.0.5:1", "198.51.100.77", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("proxied client beyond the limit: got %d", rec.Code)
	}
	if rec := get("10.0.0.5:1", "198.51.100.78", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("another proxied client: got %d", rec.Code)
	}
	// A request with a credential is not counted by the anonymous limit.
	tok, _, _ := authSvc.Authenticate("alice")
	for i := 0; i < 5; i++ {
		if rec := get("203.0.113.9:4444", "", tok); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("an authenticated request was limited")
		}
	}

	// 0 disables the limit.
	handler.SetPublicRateLimit(0)
	open := api.NewRouter(handler, authSvc)
	for i := 0; i < 20; i++ {
		req := httptest.NewRequest(http.MethodGet, "/wrp/NO-SUCH-ORGANISATION", nil)
		req.RemoteAddr = "203.0.113.9:1"
		rec := httptest.NewRecorder()
		open.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatal("the limit is not disabled by 0")
		}
	}
}

type failingListRepo struct{ repository.Repository }

func (failingListRepo) ListWRPs(repository.WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	return nil, "", fmt.Errorf("pq: connection to 10.1.2.3:5432 refused (password authentication failed for user registrar_app)")
}

// A storage error is not echoed to an anonymous caller.
func TestAPI_PublicRoutesAnswerAGenericErrorOnStorageFailure(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	_, signer, _ := setupTestServer(t)
	handler := api.NewAPIHandler(failingListRepo{repo}, signer, "http://localhost:8080")
	router := api.NewRouter(handler, auth.NewService(repo, hardeningSecret))
	for _, target := range []string{"/wrp", "/wrp/FR-SIREN-000000018", "/wrp/check-intended-use?identifier=FR-SIREN-000000018"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		body := rec.Body.String()
		if strings.Contains(body, "10.1.2.3") || strings.Contains(body, "password") || strings.Contains(body, "pq:") {
			t.Errorf("%s leaks the storage error: %q", target, body)
		}
	}
}

type listCountingRepo struct {
	repository.Repository
	mu    sync.Mutex
	lists int
}

func (r *listCountingRepo) ListWRPs(f repository.WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	r.mu.Lock()
	r.lists++
	r.mu.Unlock()
	return r.Repository.ListWRPs(f)
}

// Many anonymous calls of the list load the register once, not once per call.
func TestAPI_PublicListReusesTheRegisterForAFewSeconds(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	_, signer, _ := setupTestServer(t)
	counting := &listCountingRepo{Repository: repo}
	handler := api.NewAPIHandler(counting, signer, "http://localhost:8080")
	handler.SetPublicRateLimit(0)
	router := api.NewRouter(handler, auth.NewService(repo, hardeningSecret))
	for i := 0; i < 25; i++ {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/wrp?legalname=bank", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("call %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	counting.mu.Lock()
	defer counting.mu.Unlock()
	if counting.lists != 1 {
		t.Fatalf("the register was loaded %d times for 25 calls, want 1", counting.lists)
	}
}

// The signed answer carries the question it answers.
func TestAPI_IntendedUseAnswerCarriesTheQuestion(t *testing.T) {
	router, _, _ := setupTestServer(t)
	ask := func(q url.Values) map[string]any {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/wrp/check-intended-use?"+q.Encode(), nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		parsed, err := api.VerifyJWS(rec.Body.String())
		if err != nil {
			t.Fatal(err)
		}
		return parsed.PayloadRaw["data"].(map[string]any)
	}
	q1 := url.Values{"identifier": {"FR-SIREN-000000018"}, "serviceidentifier": {"srv-acme-onboarding"}, "intendeduseidentifier": {"ouverture-compte"}, "claimpath": {"family_name"}}
	d1 := ask(q1)
	want := map[string]string{"identifier": "FR-SIREN-000000018", "serviceidentifier": "srv-acme-onboarding",
		"intendeduseidentifier": "ouverture-compte", "credentialformat": "", "claimpath": "family_name", "credentialmeta": "", "policyurl": ""}
	got, _ := d1["query"].(map[string]any)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("query.%s = %v, want %q", k, got[k], v)
		}
	}
	if d1["isRegistered"] != true {
		t.Errorf("isRegistered = %v", d1["isRegistered"])
	}
	// The answer to another question names that question.
	q2 := url.Values{"identifier": {"FR-SIREN-000000018"}, "serviceidentifier": {"srv-other"}}
	d2 := ask(q2)
	if g, _ := d2["query"].(map[string]any); g["serviceidentifier"] != "srv-other" || g["intendeduseidentifier"] != "" {
		t.Errorf("second answer does not carry its own question: %v", d2["query"])
	}
}

// An open request of another account does not block the declarant; the same account is
// still refused a duplicate, and the number of open requests of one account is bounded.
func TestAPI_POST_WRP_OpenRequestOfAnotherAccountDoesNotBlock(t *testing.T) {
	env := newHardeningEnv(t, false)
	body := func(id string) map[string]any {
		return map[string]any{
			"identifier": id, "legalName": "Fresh SAS", "country": "FR",
			"contact":  map[string]string{"email": "contact@fresh.example"},
			"services": []map[string]any{{"serviceIdentifier": "srv-1", "serviceTradeName": "Fresh", "entitlements": []string{"Service_Provider"}, "dnsNames": []string{"fresh.example.org"}}},
		}
	}
	post := func(user, id string) *httptest.ResponseRecorder {
		req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", body(id))
		req.Header.Set("Authorization", "Bearer "+env.bearer(t, user))
		return env.do(req)
	}
	const id = "FR-SIREN-000000125"
	if rec := post("alice", id); rec.Code != http.StatusAccepted {
		t.Fatalf("alice: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post("alice", id); rec.Code != http.StatusConflict {
		t.Fatalf("alice again: %d", rec.Code)
	}
	if rec := post("bob", id); rec.Code != http.StatusAccepted {
		t.Fatalf("bob must not be blocked by the open request of alice: %d %s", rec.Code, rec.Body.String())
	}
	entries, _ := env.repo.ListAudit(repository.AuditFilter{Action: "CREATE_WRP_REQUEST_SUBMITTED"})
	if len(entries) != 2 || entries[0].Details["otherOpenRequests"] != "1" {
		t.Errorf("the duplicate must be recorded for the operators: %+v", entries)
	}
}

func TestAPI_POST_WRP_OpenRequestsPerAccountAreBounded(t *testing.T) {
	env := newHardeningEnv(t, false)
	for i := 0; i < 25; i++ {
		_ = env.repo.SaveRequest(&model.Request{
			RequestID: fmt.Sprintf("r-%d", i), Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
			WRPIdentifier: fmt.Sprintf("FR-SIREN-9000000%02d", i),
		})
	}
	req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", map[string]any{
		"identifier": "FR-SIREN-000000125", "legalName": "Fresh SAS", "country": "FR",
	})
	req.Header.Set("Authorization", "Bearer "+env.bearer(t, "alice"))
	if rec := env.do(req); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
}

// The download of a mandate is audited, and without its audit row nothing is sent.
func TestAPI_MandateDownloadIsAudited(t *testing.T) {
	env := newHardeningEnv(t, false)
	const reqID = "r-mandate"
	dir := filepath.Join(env.repo.BaseDir(), "mandates", reqID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "poa.pdf"), []byte("%PDF-1.4 test"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = env.repo.SaveRequest(&model.Request{
		RequestID: reqID, Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
		WRPIdentifier: "FR-SIREN-000000125",
		Evidence:      []model.EvidenceEntry{{Kind: "power_of_attorney", File: "poa.pdf"}},
	})
	get := func(router http.Handler) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/requests/"+reqID+"/mandate", nil)
		req.Header.Set("Authorization", "Bearer "+env.bearer(t, "claire"))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	if rec := get(env.router); rec.Code != http.StatusOK {
		t.Fatalf("download: %d", rec.Code)
	}
	entries, _ := env.repo.ListAudit(repository.AuditFilter{Action: "REQUEST_MANDATE_DOWNLOADED"})
	if len(entries) != 1 || entries[0].TargetID != reqID || entries[0].Actor != "claire" {
		t.Fatalf("audit rows: %+v", entries)
	}
	failing := api.NewRouter(api.NewAPIHandler(auditFailingRepo{env.repo}, nil, "http://localhost:8080"), env.authSvc)
	rec := get(failing)
	if rec.Code != http.StatusInternalServerError || bytes.Contains(rec.Body.Bytes(), []byte("%PDF")) {
		t.Fatalf("without its audit row the document must not be sent: %d", rec.Code)
	}
}

// ?serial= is checked against the certificate history of the organisation in the path.
func TestTestAPI_SerialMustBelongToTheEntity(t *testing.T) {
	env := newTestAPIEnv(t, true)
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "serial", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	idA, idB := freshSIRENID(t, env.repo), ""
	if rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(idA)}); rec.Code != http.StatusCreated {
		t.Fatalf("create A: %d %s", rec.Code, rec.Body.String())
	}
	idB = freshSIRENID(t, env.repo)
	recB := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(idB)})
	if recB.Code != http.StatusCreated {
		t.Fatalf("create B: %d %s", recB.Code, recB.Body.String())
	}
	serialB := decodeSummary(t, recB).WRPACSerial
	serialA := decodeSummary(t, env.do(t, http.MethodGet, "/api/v1/test/entities/"+idA, key, nil)).WRPACSerial
	if serialA == "" || serialB == "" || serialA == serialB {
		t.Fatalf("serials: %q %q", serialA, serialB)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/test/entities/" + idA + "/wrpac?serial=" + serialB},
		{http.MethodPost, "/api/v1/test/entities/" + idA + "/wrpac/key?serial=" + serialB},
		{http.MethodGet, "/api/v1/test/entities/" + idA + "/wrpac?serial=..%2F..%2Fusers"},
	} {
		if rec := env.do(t, tc.method, tc.path, key, nil); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: got %d, want 404", tc.method, tc.path, rec.Code)
		}
	}
	if rec := env.do(t, http.MethodGet, "/api/v1/test/entities/"+idA+"/wrpac?serial="+serialA, key, nil); rec.Code != http.StatusOK {
		t.Errorf("own serial: %d", rec.Code)
	}
}

// Server-managed fields of the body are cleared; the test API answers with a modern PKCS#12.
func TestTestAPI_ClearsServerManagedFieldsAndUsesModernPKCS12(t *testing.T) {
	env := newTestAPIEnv(t, true)
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "managed", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	id := freshSIRENID(t, env.repo)
	ent := testEntity(id)
	ent.Status = model.WRPStatusSuspended
	ent.Version = 99
	ent.Certificates = []model.CertificateHistoryEntry{{ID: "forged", Type: "WRPAC", Status: "VALID", SerialHex: "deadbeef"}}
	rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": ent})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	stored, err := env.repo.GetWRP(id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Status != model.WRPStatusRegistered || stored.Version == 99 {
		t.Errorf("status or version of the body was kept: %q %d", stored.Status, stored.Version)
	}
	for _, c := range stored.Certificates {
		if c.SerialHex == "deadbeef" || c.ID == "forged" {
			t.Errorf("a forged certificate entry was kept: %+v", c)
		}
	}

	p12 := env.do(t, http.MethodPost, "/api/v1/test/entities/"+id+"/wrpac/key?format=p12&password=a-test-password", key, nil)
	if p12.Code != http.StatusOK {
		t.Fatalf("p12: %d", p12.Code)
	}
	der := p12.Body.Bytes()
	rc2 := []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06}
	des3 := []byte{0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03}
	pbes2 := []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d}
	if bytes.Contains(der, rc2) || bytes.Contains(der, des3) || !bytes.Contains(der, pbes2) {
		t.Errorf("the PKCS#12 container does not use the modern (PBES2) encoding")
	}
}
