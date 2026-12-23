// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

func publicPagesRouter(t *testing.T, repo repository.Repository, limit int) http.Handler {
	t.Helper()
	_, signer, _ := setupTestServer(t)
	authSvc := auth.NewService(repo, hardeningSecret)
	handler := api.NewAPIHandler(repo, signer, "http://localhost:8080")
	handler.SetPublicRateLimit(limit)
	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	uiHandler.SetAuthService(authSvc)
	return api.NewRouter(handler, authSvc, uiHandler)
}

// The home page and the service list read the register through the cache of the public list:
// many visits inside the cache period read the storage once.
func TestPublicPagesShareTheRegisterCache(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	counting := &listCountingRepo{Repository: repo}
	router := publicPagesRouter(t, counting, 0)
	for i := 0; i < 30; i++ {
		for _, target := range []string{"/", "/services", "/wrp"} {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: %d", target, rec.Code)
			}
		}
	}
	counting.mu.Lock()
	defer counting.mu.Unlock()
	if counting.lists != 1 {
		t.Fatalf("the register was read %d times for 90 calls, want 1", counting.lists)
	}
}

// The home page and the service list are public routes of the limiter: the 121st call in a
// minute from one address is refused.
func TestPublicPagesAreRateLimited(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	router := publicPagesRouter(t, repo, 120)
	for _, target := range []string{"/", "/services"} {
		addr := map[string]string{"/": "203.0.113.20:1", "/services": "203.0.113.21:1"}[target]
		for i := 1; i <= 121; i++ {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.RemoteAddr = addr
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			want := http.StatusOK
			if i == 121 {
				want = http.StatusTooManyRequests
			}
			if rec.Code != want {
				t.Fatalf("GET %s call %d: %d, want %d", target, i, rec.Code, want)
			}
		}
	}
}

// A storage error is an error page, not an empty register.
func TestPublicPagesAnswer503WhenTheRegisterCannotBeRead(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	router := publicPagesRouter(t, failingListRepo{repo}, 0)
	for _, target := range []string{"/", "/services"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s: %d, want 503", target, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "10.1.2.3") || strings.Contains(rec.Body.String(), "password") {
			t.Errorf("GET %s leaks the storage error", target)
		}
	}
}

// A cursor that this list did not issue is refused; one whose organisation left the filtered
// list (or the register) still resumes after its identifier. Same in both storages.
func TestAPI_PublicListCursors(t *testing.T) {
	for name, repo := range publicListRepos(t) {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 5; i++ {
				country := "FR"
				if i%2 == 1 {
					country = "DE"
				}
				err := repo.SaveWRP(&model.WalletRelyingParty{
					Identifier: fmt.Sprintf("X-ID-%03d", i), LegalName: fmt.Sprintf("Cursor %d", i),
					Country: country, Status: model.WRPStatusRegistered,
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			_, signer, _ := setupTestServer(t)
			handler := api.NewAPIHandler(repo, signer, "http://localhost:8080")
			handler.SetPublicRateLimit(0)
			router := api.NewRouter(handler, auth.NewService(repo, hardeningSecret))
			get := func(target string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
				return rec
			}
			ids := func(rec *httptest.ResponseRecorder) []string {
				t.Helper()
				if rec.Code != http.StatusOK {
					t.Fatalf("%d %s", rec.Code, rec.Body.String())
				}
				parsed, err := api.VerifyJWS(rec.Body.String())
				if err != nil {
					t.Fatal(err)
				}
				var out []string
				for _, it := range parsed.PayloadRaw["data"].([]any) {
					out = append(out, it.(map[string]any)["identifier"].(string))
				}
				return out
			}

			for _, bad := range []string{"not base64 !!", "X-ID-001"} {
				rec := get("/wrp?cursor=" + url.QueryEscape(bad))
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_cursor") {
					t.Errorf("cursor %q: %d %s, want 400 invalid_cursor", bad, rec.Code, rec.Body.String())
				}
			}

			// A cursor issued by the list, then used with a filter that excludes its organisation.
			first := get("/wrp?limit=2&country=FR")
			parsed, _ := api.VerifyJWS(first.Body.String())
			next, _ := parsed.PayloadRaw["pagination"].(map[string]any)["next_cursor"].(string)
			if next == "" {
				t.Fatal("no next cursor")
			}
			got := ids(get("/wrp?country=DE&cursor=" + next))
			if len(got) != 1 || got[0] != "X-ID-003" {
				// the cursor is X-ID-002 (FR): the DE organisations after it
				t.Errorf("DE organisations after the cursor: %v, want [X-ID-003]", got)
			}
			// A cursor whose organisation is gone from the register resumes after it.
			if err := repo.DeleteWRP("X-ID-002"); err != nil {
				t.Skipf("deleting an organisation is not supported here: %v", err)
			}
			time.Sleep(5100 * time.Millisecond) // the list is cached for five seconds
			got = ids(get("/wrp?cursor=" + next))
			if len(got) != 2 || got[0] != "X-ID-003" || got[1] != "X-ID-004" {
				t.Errorf("after the organisation of the cursor left: %v, want [X-ID-003 X-ID-004]", got)
			}
		})
	}
}

// A filing route is limited per signed-in account.
func TestAPI_FilingRoutesAreLimitedPerAccount(t *testing.T) {
	env := newHardeningEnv(t, false)
	alice := env.bearer(t, "alice")
	post := func(token string) int {
		req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", map[string]any{})
		req.Header.Set("Authorization", "Bearer "+token)
		return env.do(req).Code
	}
	for i := 1; i <= 10; i++ {
		if code := post(alice); code == http.StatusTooManyRequests {
			t.Fatalf("call %d refused", i)
		}
	}
	if code := post(alice); code != http.StatusTooManyRequests {
		t.Fatalf("the 11th filing in a minute: %d, want 429", code)
	}
	if code := post(env.bearer(t, "bob")); code == http.StatusTooManyRequests {
		t.Fatal("another account must not share the counter")
	}
}

// Submissions that fail the automatic checks are stored up to a bound per account and period;
// beyond it the call is answered 429 and nothing is stored.
func TestAPI_POST_WRP_RefusedSubmissionsAreBounded(t *testing.T) {
	env := newHardeningEnv(t, false)
	for i := 0; i < repository.MaxRefusedSubmissionsPerAccount; i++ {
		r := &model.Request{
			RequestID: fmt.Sprintf("old-%d", i), Type: model.ReqTypeCreate, Status: model.ReqStatusAutoRejected,
			SubmittedBy: "alice", WRPIdentifier: fmt.Sprintf("FR-SIREN-8000000%02d", i), CreatedAt: time.Now().UTC(),
		}
		if err := env.repo.SaveRequest(r); err != nil {
			t.Fatal(err)
		}
	}
	before, total, _ := env.repo.ListRequests(repository.RequestFilter{})
	_ = before
	body := map[string]any{
		"identifier": "FR-SIREN-000000141", "legalName": "Fresh SAS", "country": "FR",
		"contact": map[string]string{"email": "contact@fresh.example"},
		"services": []map[string]any{{"serviceIdentifier": "srv-1", "serviceTradeName": "Fresh",
			"entitlements": []string{"PID_Provider"}, "dnsNames": []string{"fresh.example.org"},
			"intendedUses": []map[string]any{{
				"intendedUseIdentifier": "x",
				"purpose":               []map[string]string{{"lang": "en", "value": "Identity check to open an account"}},
				"privacyPolicy":         map[string]string{"policyURI": "https://fresh.example.org/privacy"},
				"credentials":           []map[string]any{{"format": "dc+sd-jwt", "type": "urn:eudi:pid:1", "claims": []map[string]any{{"path": []string{"family_name"}}}}},
			}}}},
	}
	req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", body)
	req.Header.Set("Authorization", "Bearer "+env.bearer(t, "alice"))
	rec := env.do(req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429: %s", rec.Code, rec.Body.String())
	}
	_, after, _ := env.repo.ListRequests(repository.RequestFilter{})
	if after != total {
		t.Fatalf("a refused submission over the bound was stored (%d requests, was %d)", after, total)
	}
	// A valid declaration is not affected by the bound on refusals.
	req = jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", freshOrganisationBody("FR-SIREN-000000125"))
	req.Header.Set("Authorization", "Bearer "+env.bearer(t, "alice"))
	if rec := env.do(req); rec.Code != http.StatusAccepted {
		t.Fatalf("a valid declaration: %d %s", rec.Code, rec.Body.String())
	}
}
