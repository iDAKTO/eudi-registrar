// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/ui"
)

// Junk API keys on a route that is not public are counted per client address: past the bound the
// address is answered 429 before any key is looked up, another address is not affected, and a
// request without credential is not concerned.
func TestCredentialLimiter_JunkAPIKeysAreBounded(t *testing.T) {
	inner, _ := seedTempDataDir(t, false)
	repo := &lookupCountingRepo{Repository: inner}
	authSvc := auth.NewService(repo, hardeningSecret)
	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatal(err)
	}
	uiHandler.SetAuthService(authSvc)
	router := api.NewRouter(api.NewAPIHandler(repo, nil, "http://localhost:8080"), authSvc, uiHandler)

	do := func(remote, path, authorization, cookie string) int {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.RemoteAddr = remote
		req.Header.Set("Content-Type", "application/json")
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: cookie})
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 30; i++ {
		if code := do("203.0.113.20:1", "/wrp", "Bearer rk_junk", ""); code != http.StatusUnauthorized {
			t.Fatalf("junk key %d: HTTP %d, want 401", i, code)
		}
	}
	lookups := repo.lookups.Load()
	for _, path := range []string{"/wrp", "/api/requests/x/decision", "/declarant"} {
		if code := do("203.0.113.20:2", path, "Bearer rk_junk", ""); code != http.StatusTooManyRequests {
			t.Errorf("%s past the bound: HTTP %d, want 429", path, code)
		}
	}
	if code := do("203.0.113.20:3", "/declarant", "", "junk-session"); code != http.StatusTooManyRequests {
		t.Errorf("a junk session cookie past the bound: HTTP %d, want 429", code)
	}
	if got := repo.lookups.Load(); got != lookups {
		t.Errorf("%d key lookups past the bound", got-lookups)
	}
	if code := do("203.0.113.20:4", "/wrp", "", ""); code == http.StatusTooManyRequests {
		t.Errorf("a request without credential is not limited by the failed credentials")
	}
	if code := do("203.0.113.21:1", "/wrp", "Bearer rk_junk", ""); code != http.StatusUnauthorized {
		t.Errorf("another address: HTTP %d, want 401", code)
	}
}

// A valid credential is never counted as a failure.
func TestCredentialLimiter_ValidCredentialsAreNotCounted(t *testing.T) {
	repo, _ := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, hardeningSecret)
	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatal(err)
	}
	uiHandler.SetAuthService(authSvc)
	router := api.NewRouter(api.NewAPIHandler(repo, nil, "http://localhost:8080"), authSvc, uiHandler)
	tok, _, _ := authSvc.Authenticate("alice")
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, "/declarant", nil)
		req.RemoteAddr = "203.0.113.30:1"
		req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("a valid session was limited at request %d", i)
		}
	}
}
