// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// requestCarriesCredential mirrors what the router counts as made on behalf of a user: a session
// cookie, an Authorization header, or a request to one of the signed-in areas.
func requestCarriesCredential(req *http.Request, row routeRow) bool {
	if req.Header.Get("Authorization") != "" {
		return true
	}
	for _, c := range req.Cookies() {
		if c.Name == "session_token" || c.Name == "eudi_registrar_session" {
			return true
		}
	}
	return row.area
}

// cacheExceptions lists the routes whose handler chooses its own Cache-Control on purpose (they
// are served to a credential-bearing request without "no-store"): pattern -> what the value must
// contain. Everything else answered to a request that carries a credential is "no-store".
var cacheExceptions = map[string]string{
	"GET /.well-known/jwks.json": "public", // keys of the signer: public, cached for an hour
	"GET /certs/ca-wrpac.crt":    "public", // certificate of the authority
	"GET /crl/ca-wrpac.crl":      "public", // revocation list, cached for a few minutes
	"GET /status/wrprc.jwt":      "public", // status list, cached for a minute
	"GET /status/wrprc":          "public",
	"GET /wrp":                   "public", // the public register, cached for a minute (it varies on Accept)
	"GET /wrp/{identifier}":      "public",
	"GET /logo-idakto.png":       "public", // embedded files of the pages
	"GET /favicon.ico":           "public",
}

func groupResponseHeaders_EveryRouteEveryCaller(t *testing.T, reg *signInRegister) {
	for _, row := range routeTable {
		if row.special {
			continue
		}
		for _, role := range everyone {
			req := reg.RowRequest(row, role)
			carries := requestCarriesCredential(req, row)
			rec := reg.Serve(req)
			h := rec.Header()
			who := row.pattern + " as " + role
			if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("%s: X-Content-Type-Options = %q, want nosniff (the browser must not guess the type of an answer)", who, got)
			}
			csp := h.Get("Content-Security-Policy")
			// The script policy is script-src, or default-src when there is none (the sandboxed
			// mandate viewer has default-src 'none').
			script := cspDirective(csp, "script-src")
			if script == "" {
				script = cspDirective(csp, "default-src")
			}
			if script == "" || strings.Contains(script, "unsafe-inline") || strings.Contains(script, "unsafe-eval") || strings.Contains(script, "*") {
				t.Errorf("%s: script policy = %q in %q, want one without unsafe-inline, unsafe-eval or wildcard (no inline script may run)", who, script, csp)
			}
			if got := h.Get("X-Frame-Options"); got == "" {
				t.Errorf("%s: X-Frame-Options is missing (the page could be framed by another site)", who)
			}
			if rec.Body.Len() > 0 && h.Get("Content-Type") == "" {
				t.Errorf("%s: an answer with a body has no Content-Type (HTTP %d)", who, rec.Code)
			}
			if carries && rec.Code != http.StatusTooManyRequests {
				cc := h.Get("Cache-Control")
				if want, ok := cacheExceptions[row.pattern]; ok {
					if !strings.Contains(cc, want) {
						t.Errorf("%s: Cache-Control = %q, want it to contain %q", who, cc, want)
					}
				} else if !strings.Contains(cc, "no-store") {
					t.Errorf("%s: Cache-Control = %q, want no-store: an answer to a request that carries a credential must not be kept by a cache (add the route to cacheExceptions if the handler caches it on purpose)", who, cc)
				}
			}
			// The form of an error answer outside /api depends on the Accept header (the themed
			// page for a browser, plain text for the rest): a cache must key it on Accept.
			if errorFormDependsOnAccept(req, rec.Code) {
				for _, accept := range []string{"", "text/html"} {
					again := reg.RowRequest(row, role)
					if accept != "" {
						again.Header.Set("Accept", accept)
					}
					answer := reg.Serve(again)
					if answer.Code >= 400 && errorFormDependsOnAccept(again, answer.Code) && !varyHasAccept(answer.Header()) {
						t.Errorf("%s (Accept %q): HTTP %d without Vary: Accept, but the form of the answer depends on it", who, accept, answer.Code)
					}
				}
			}
			for _, c := range rec.Result().Cookies() {
				if (c.Name == "session_token" || c.Name == "eudi_registrar_session" || c.Name == "csrf_token") && !c.HttpOnly {
					t.Errorf("%s: the cookie %s is set without HttpOnly (a script of the page could read it)", who, c.Name)
				}
			}
		}
	}
}

// cspDirective returns the value of one directive of a Content-Security-Policy.
func cspDirective(csp, name string) string {
	for _, part := range strings.Split(csp, ";") {
		part = strings.TrimSpace(part)
		if rest, ok := strings.CutPrefix(part, name+" "); ok {
			return rest
		}
		if part == name {
			return ""
		}
	}
	return ""
}

// A HEAD request is answered like the GET request of the same route (same status and headers), for
// every GET route and every caller of the table. The body of a HEAD answer is dropped by the HTTP
// server, not by the handlers, and a recorder keeps it: that part cannot be tested without a
// listening server.
func groupResponseHeaders_HeadAnswersLikeGet(t *testing.T, reg *signInRegister) {
	compared := 0
	for _, row := range routeTable {
		if row.method() != http.MethodGet {
			continue
		}
		for _, role := range everyone {
			get := reg.Serve(reg.RowRequest(row, role))
			headReq := reg.RowRequest(row, role)
			headReq.Method = http.MethodHead
			head := reg.Serve(headReq)
			compared++
			who := row.pattern + " as " + role
			if head.Code != get.Code {
				t.Errorf("%s: HEAD answers HTTP %d, GET answers %d: HEAD must answer like GET", who, head.Code, get.Code)
				continue
			}
			for _, name := range []string{"Content-Type", "Cache-Control", "Location", "Content-Security-Policy", "X-Content-Type-Options"} {
				if head.Header().Get(name) != get.Header().Get(name) {
					t.Errorf("%s: header %s is %q for HEAD and %q for GET: they must match", who, name, head.Header().Get(name), get.Header().Get(name))
				}
			}
		}
	}
	if compared < 200 {
		t.Errorf("only %d HEAD/GET pairs compared: the table walk is broken", compared)
	}
}

// errorFormDependsOnAccept reports whether an error answer to the request is written by a handler
// that the themed error pages wrap: every error outside /api, except the limiter's 429 and the
// refusal of a bearer credential on a portal path, which are written before them.
func errorFormDependsOnAccept(req *http.Request, status int) bool {
	if status < 400 || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable {
		return false
	}
	if req.URL.Path == "/api" || strings.HasPrefix(req.URL.Path, "/api/") {
		return false
	}
	return !strings.HasPrefix(req.Header.Get("Authorization"), "Bearer ")
}

// varyHasAccept reports whether a Vary header lists Accept (or *).
func varyHasAccept(h http.Header) bool {
	for _, v := range h.Values("Vary") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f == "*" || strings.EqualFold(f, "Accept") {
				return true
			}
		}
	}
	return false
}
