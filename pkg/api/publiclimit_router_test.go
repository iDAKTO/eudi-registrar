// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// A request that carries a credential that is not valid counts against the client like an
// anonymous one: a junk Authorization header or a junk session cookie is no way around the limit.
func TestAPI_PublicRateLimitCountsJunkCredentials(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, hardeningSecret)
	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	handler.SetPublicRateLimit(3)
	router := api.NewRouter(handler, authSvc)

	get := func(remote string, decorate func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/wrp/NO-SUCH-ORGANISATION", nil)
		req.RemoteAddr = remote
		if decorate != nil {
			decorate(req)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	for i := 0; i < 3; i++ {
		if rec := get("203.0.113.9:1", nil); rec.Code != http.StatusNotFound {
			t.Fatalf("anonymous request %d: %d", i, rec.Code)
		}
	}
	junk := map[string]func(*http.Request){
		"authorization header": func(r *http.Request) { r.Header.Set("Authorization", "x") },
		"bearer token":         func(r *http.Request) { r.Header.Set("Authorization", "Bearer not-a-token") },
		"session cookie":       func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "session_token", Value: "junk"}) },
	}
	for name, decorate := range junk {
		if rec := get("203.0.113.9:2", decorate); rec.Code != http.StatusTooManyRequests {
			t.Errorf("%s: a junk credential must not skip the limit, got %d", name, rec.Code)
		}
	}
	// A validated session is not counted, even from an address that is over the limit.
	tok, _, _ := authSvc.Authenticate("alice")
	for i := 0; i < 5; i++ {
		rec := get("203.0.113.9:3", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) })
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("a validated credential was limited (request %d)", i)
		}
	}
}

// Junk credentials alone (never anonymous) use up the limit of their address too.
func TestAPI_PublicRateLimitCountsRequestsThatOnlyCarryJunk(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	handler.SetPublicRateLimit(3)
	router := api.NewRouter(handler, auth.NewService(repo, hardeningSecret))
	codes := []int{}
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "/wrp/NO-SUCH-ORGANISATION", nil)
		req.RemoteAddr = "203.0.113.50:1"
		req.Header.Set("Authorization", "x")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}
	if codes[2] == http.StatusTooManyRequests || codes[3] != http.StatusTooManyRequests || codes[5] != http.StatusTooManyRequests {
		t.Fatalf("answers = %v, want the 4th and later to be 429", codes)
	}
}

// Behind two proxies (a load balancer, then an ingress) the clients are told apart by the
// second value from the right of X-Forwarded-For, not all counted as the load balancer.
func TestAPI_PublicRateLimitWithTwoTrustedProxyHops(t *testing.T) {
	auth.SetTrustedProxyHops(2)
	t.Cleanup(func() { auth.SetTrustedProxyHops(1) })
	repo, _ := seedTempDataDir(t, false)
	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	handler.SetPublicRateLimit(2)
	router := api.NewRouter(handler, auth.NewService(repo, hardeningSecret))
	get := func(xff string) int {
		req := httptest.NewRequest(http.MethodGet, "/wrp/NO-SUCH-ORGANISATION", nil)
		req.RemoteAddr = "10.0.0.5:1"
		req.Header.Set("X-Forwarded-For", xff)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}
	// Two clients behind the same load balancer (the last value): each has its own counter.
	for i := 0; i < 2; i++ {
		if c := get("203.0.113.1, 198.51.100.7"); c != http.StatusNotFound {
			t.Fatalf("client 1, request %d: %d", i, c)
		}
		if c := get("203.0.113.2, 198.51.100.7"); c != http.StatusNotFound {
			t.Fatalf("client 2, request %d: %d", i, c)
		}
	}
	if c := get("203.0.113.1, 198.51.100.7"); c != http.StatusTooManyRequests {
		t.Fatalf("client 1 beyond the limit: %d", c)
	}
	// A value forged to the left of the trusted ones does not give a new counter.
	if c := get("6.6.6.6, 203.0.113.1, 198.51.100.7"); c != http.StatusTooManyRequests {
		t.Fatalf("forged leading value: %d", c)
	}
}

// lookupCountingRepo counts the reads of API keys.
type lookupCountingRepo struct {
	repository.Repository
	lookups atomic.Int32
}

func (r *lookupCountingRepo) GetAPIKeyByHash(hash string) (*model.APIKey, error) {
	r.lookups.Add(1)
	return r.Repository.GetAPIKeyByHash(hash)
}

// A junk API key counts against the limit like any request: past the limit it is answered 429
// and costs no key lookup.
func TestAPI_PublicRateLimitStopsJunkAPIKeysBeforeTheLookup(t *testing.T) {
	base, _ := seedTempDataDir(t, false)
	repo := &lookupCountingRepo{Repository: base}
	handler := api.NewAPIHandler(repo, nil, "http://localhost:8080")
	handler.SetPublicRateLimit(3)
	router := api.NewRouter(handler, auth.NewService(base, hardeningSecret))
	var codes []int
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "/wrp/NO-SUCH-ORGANISATION", nil)
		req.RemoteAddr = "203.0.113.60:1"
		req.Header.Set("Authorization", "Bearer rk_junk")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}
	for i, want := range []int{401, 401, 401, 429, 429, 429} {
		if codes[i] != want {
			t.Fatalf("answers = %v, want the junk keys past the limit to be 429", codes)
		}
	}
	if n := repo.lookups.Load(); n != 3 {
		t.Fatalf("key lookups = %d, want 3 (none past the limit)", n)
	}
}
