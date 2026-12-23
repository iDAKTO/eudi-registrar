// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"testing"
)

// In OIDC mode (the only mode a production registrar accepts) the credentials of the mock
// sign-in, as a bearer token or as the cookie "session_token", are not credentials at all: on
// every route of the table the request is answered exactly as an anonymous one.
func groupOIDCRefusesMockCredentialsOnEveryRoute(t *testing.T, reg *signInRegister) {
	for _, row := range routeTable {
		if row.special {
			continue
		}
		anon := reg.Serve(reg.RowRequest(row, "anonymous"))
		for _, role := range []string{"mock-bearer", "mock-cookie"} {
			got := reg.Serve(reg.RowRequest(row, role))
			if got.Code != anon.Code || got.Header().Get("Location") != anon.Header().Get("Location") {
				t.Errorf("%s as %s in OIDC mode: HTTP %d (-> %q), an anonymous caller gets %d (-> %q): the mock credential must be ignored in this mode",
					row.pattern, role, got.Code, got.Header().Get("Location"), anon.Code, anon.Header().Get("Location"))
			}
		}
	}
}

// Even for the operator whose token it is, the mock token opens nothing in OIDC mode: the routes
// that only a signed-in operator reaches refuse it.
func groupOIDCMockTokenOpensNothingForStaff(t *testing.T, reg *signInRegister) {
	for _, role := range []string{"mock-bearer", "mock-cookie"} {
		for _, path := range []string{"/operator", "/api/requests/" + reg.IDs.OwnRequest + "/mandate", "/declarant"} {
			rec := reg.Do(role, http.MethodGet, path, nil)
			if !deniedStatus(rec.Code, rec.Header().Get("Location")) {
				t.Errorf("GET %s with %s in OIDC mode: HTTP %d, want a refusal", path, role, rec.Code)
			}
		}
	}
}

// In mock mode the OIDC registrar service is still part of the router: the cookie of a stored
// session authenticates as well. Documented behaviour (the session middleware sits outside the
// mock one): on every route the stored-session cookie of the operator gets the same answer as the
// mock cookie of the same operator.
func groupMockModeAlsoAcceptsAStoredSessionCookie(t *testing.T, reg *signInRegister) {
	for _, row := range routeTable {
		if row.special {
			continue
		}
		mockCookie := reg.Serve(reg.RowRequest(row, "mock-cookie"))
		stored := reg.Serve(reg.RowRequest(row, "oidc-cookie"))
		if stored.Code != mockCookie.Code || stored.Header().Get("Location") != mockCookie.Header().Get("Location") {
			t.Errorf("%s in mock mode: the stored-session cookie of the operator gets HTTP %d (-> %q), the mock cookie of the operator gets %d (-> %q): both sign the same operator in",
				row.pattern, stored.Code, stored.Header().Get("Location"), mockCookie.Code, mockCookie.Header().Get("Location"))
		}
	}
}

// The mock sign-in form exists in mock mode only: in OIDC mode POST /login is not a route (404 for
// every caller, with or without a token); in mock mode it refuses a post without the CSRF token.
func groupLoginForm(t *testing.T, reg *signInRegister) {
	for _, role := range []string{"anonymous", "declarant", "operator", "junk-cookie"} {
		rec := reg.Serve(reg.NewRequest(role, http.MethodPost, "/login", nil))
		if reg.Mode == "oidc" && rec.Code != http.StatusNotFound {
			t.Errorf("POST /login as %s in OIDC mode: HTTP %d, want 404: the mock sign-in form must not exist in this mode", role, rec.Code)
		}
	}
	if reg.Mode == "mock" {
		if rec := reg.Serve(reg.NewRequest("anonymous", http.MethodPost, "/login", nil)); rec.Code != http.StatusForbidden {
			t.Errorf("POST /login without the CSRF token in mock mode: HTTP %d, want 403", rec.Code)
		}
	}
}
