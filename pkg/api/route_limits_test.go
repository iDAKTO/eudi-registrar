// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"eudi-registrar/pkg/auth"
)

// registeredRoutes lists the patterns passed to mux.Handle and mux.HandleFunc in the router, so
// that a route added later is seen by the tests that follow.
func registeredRoutes(t *testing.T) []string {
	t.Helper()
	var patterns []string
	fset := token.NewFileSet()
	for _, file := range []string{"router.go", "testapi.go"} {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "mux" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if p, err := strconv.Unquote(lit.Value); err == nil {
				patterns = append(patterns, p)
			}
			return true
		})
	}
	if len(patterns) < 50 {
		t.Fatalf("only %d routes found in the router: the scan is broken", len(patterns))
	}
	return patterns
}

// anonymousRoutesWithoutLimit are the routes that an anonymous caller reaches and that are not
// under the public limit, each with the reason.
var anonymousRoutesWithoutLimit = map[string]string{
	"GET /healthz":                  "probe of the platform, no storage access",
	"GET /readyz":                   "probe of the platform",
	"GET /static/":                  "embedded files of the pages, no storage access",
	"GET /logo-idakto.png":          "embedded file",
	"GET /favicon.ico":              "embedded file",
	"POST /login":                   "answers 404 unless the mock sign-in is on (development only)",
	"POST /wrp":                     "the filing limit counts it per signed-in account and the handler refuses anonymous calls",
	"GET /api/v1/test/openapi.json": "test API, registered in debug builds only",
}

// Every route that an anonymous caller can reach is under a rate limit, or is listed above with
// its reason: a route added to the router without a limit fails here.
func TestRouter_EveryAnonymousRouteIsLimited(t *testing.T) {
	seen := map[string]bool{}
	for _, pattern := range registeredRoutes(t) {
		method, path, _ := strings.Cut(pattern, " ")
		if _, listed := anonymousRoutesWithoutLimit[pattern]; listed {
			seen[pattern] = true
			continue
		}
		path = strings.NewReplacer("{$}", "").Replace(path)
		for strings.Contains(path, "{") {
			i := strings.Index(path, "{")
			j := strings.Index(path[i:], "}")
			path = path[:i] + "x" + path[i+j+1:]
		}
		switch {
		case inAuthenticatedArea(path), strings.HasPrefix(path, "/api/v1/test/"):
			// The handlers refuse an anonymous caller (or need an API key).
		case isOIDCRoute(path):
			// Sign-in routes have their own limit.
		case (method == "GET" || method == "HEAD") && isPublicRoute(path):
		default:
			t.Errorf("%s is reachable without signing in and is outside every rate limit: add it to isPublicRoute, or to anonymousRoutesWithoutLimit with the reason", pattern)
		}
	}
	for pattern := range anonymousRoutesWithoutLimit {
		if !seen[pattern] {
			t.Errorf("%s is listed as an exception but is not registered any more", pattern)
		}
	}
}

func TestPublicLimiter_CoversThePortalPagesAndTheSignInRoutes(t *testing.T) {
	outer, inner := publicLimiter(3)
	reached := 0
	h := outer(inner(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached++ })))
	do := func(method, path, remote string, cookie bool) int {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = remote
		if cookie {
			req.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: "junk"})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for n, path := range []string{"/services/wrp-1/service-1", "/trust", "/login", "/registration-policy", "/cookies"} {
		remote := "203.0.113." + strconv.Itoa(n+1) + ":1"
		for i := 0; i < 3; i++ {
			if code := do("GET", path, remote, false); code != http.StatusOK {
				t.Fatalf("%s request %d: %d", path, i, code)
			}
		}
		if code := do("GET", path, remote, false); code != http.StatusTooManyRequests {
			t.Errorf("%s: the 4th request got %d, want 429", path, code)
		}
	}

	// The sign-in routes have a limit of their own: past it, the callback never runs.
	before := reached
	codes := []int{}
	for i := 0; i < 5; i++ {
		codes = append(codes, do("POST", "/oidc/keycloak/callback", "198.51.100.8:1", false))
	}
	if codes[2] != http.StatusOK || codes[3] != http.StatusTooManyRequests || codes[4] != http.StatusTooManyRequests {
		t.Errorf("callback answers = %v", codes)
	}
	if reached-before != 3 {
		t.Errorf("the callback ran %d times, want 3", reached-before)
	}
	for i := 0; i < 3; i++ {
		do("GET", "/oidc/keycloak/login", "198.51.100.9:1", false)
	}
	if code := do("GET", "/oidc/keycloak/login", "198.51.100.9:1", false); code != http.StatusTooManyRequests {
		t.Errorf("login: the 4th request got %d, want 429", code)
	}
}

// Past the limit a session cookie is not looked up: the request carries the mark that the session
// middleware reads, and it is answered 429.
func TestPublicLimiter_NoSessionLookupPastTheLimit(t *testing.T) {
	outer, inner := publicLimiter(2)
	marked := []bool{}
	// The recorder stands for the session middleware, which sits between the two halves.
	mid := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			marked = append(marked, auth.SessionLookupRefused(r.Context()))
			next.ServeHTTP(w, r)
		})
	}
	h := outer(mid(inner(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))))
	var codes []int
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest("GET", "/wrp", nil)
		req.RemoteAddr = "203.0.113.77:1"
		req.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: "junk"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		codes = append(codes, rec.Code)
	}
	if codes[0] != 200 || codes[1] != 200 || codes[2] != 429 || codes[3] != 429 {
		t.Fatalf("answers = %v", codes)
	}
	if len(marked) != 4 || marked[0] || marked[1] || !marked[2] || !marked[3] {
		t.Fatalf("lookup refused for requests 1..4 = %v, want false false true true", marked)
	}
}
