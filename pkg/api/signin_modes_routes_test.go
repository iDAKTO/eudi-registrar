// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------------------------
// The route table of the HTTP surface: one row per route of pkg/api/router.go, with who may use
// it. The tests of this lot (authorisation matrix, body gate, headers, mode separation, error
// pages) all walk this table, in both sign-in modes. To add a row, copy one of the same area.
//
// Completeness is checked by TestRouteTable_CoversEveryRouteOfTheRouter: it reads router.go with
// go/ast (mux.Handle / mux.HandleFunc with a literal "METHOD /path" pattern; any other use of the
// mux fails) and fails when a pattern is missing from the table, or when a row names a pattern the
// router no longer registers. No product change is needed for that.
// ---------------------------------------------------------------------------------------------

// Callers, as groups (see the harness for what each role is).
var (
	everyone       = []string{"anonymous", "declarant", "other-declarant", "operator", "admin", "junk-cookie", "api-key", "mock-bearer"}
	signedInPeople = []string{"declarant", "other-declarant", "operator", "admin"}
	declarantsOnly = []string{"declarant", "other-declarant"}
	staff          = []string{"operator", "admin"}
	nobody         = []string{}
)

// routeRow is one route of the router.
type routeRow struct {
	pattern string // exactly as registered in router.go, "METHOD /path"
	// path is the concrete request path. {own-wrp}, {other-wrp}, {own-request}, {wrpac}, {wrprc},
	// {unknown-account} and {unknown} are replaced by the identifiers of the seeded register.
	path string
	// body is what a POST carries: "form" (urlencoded with the CSRF token of the session, plus
	// form), "json" (a JSON object, plus the CSRF header of the session cookie). Empty for a GET.
	body string
	form url.Values
	// allow lists the callers that get past the authorisation in both modes; allowMock and
	// allowOIDC add callers that do so in one mode only.
	allow, allowMock, allowOIDC []string
	// pass lists the status codes a caller who is let through may get (never the business result
	// the row is not about: the page, the validation error, the redirect or the conflict).
	pass []int
	// area says the route belongs to the signed-in areas: an anonymous caller is sent to the
	// sign-in page or refused, and the body of a state-changing request is not read.
	area bool
	// special marks a row that the matrix leaves to a test of its own (named in note).
	special bool
	// note explains a row that is not obvious.
	note string
}

func (r routeRow) method() string { m, _, _ := strings.Cut(r.pattern, " "); return m }

func (r routeRow) allowed(mode, role string) bool {
	for _, group := range [][]string{r.allow, map[string][]string{"mock": r.allowMock, "oidc": r.allowOIDC}[mode]} {
		for _, name := range group {
			if name == role {
				return true
			}
		}
	}
	return false
}

func (r routeRow) isPost() bool { return r.method() == http.MethodPost }

func concatRoles(groups ...[]string) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

func only(roles ...string) []string { return roles }

var (
	page       = []int{http.StatusOK}
	redirected = []int{http.StatusSeeOther}
	// handled: the handler ran and refused the (empty or deliberately invalid) fields or the state.
	handled = []int{http.StatusBadRequest, http.StatusConflict, http.StatusSeeOther, http.StatusNotFound}
)

// routeTable is the table. Rows of "api-key": the key is the one of the operator.
var routeTable = []routeRow{
	// ----- TS5 core endpoints and the JSON API -----
	{pattern: "GET /wrp/check-intended-use", path: "/wrp/check-intended-use", allow: everyone, pass: []int{400}},
	{pattern: "GET /wrp/{identifier}/services/{serviceidentifier}", path: "/wrp/{own-wrp}/services/{unknown}", allow: everyone, pass: []int{404}},
	{pattern: "GET /wrp/{identifier}", path: "/wrp/{own-wrp}", allow: everyone, pass: page},
	{pattern: "GET /wrp", path: "/wrp", allow: everyone, pass: page},
	{pattern: "POST /wrp", path: "/wrp", body: "json", allow: concatRoles(declarantsOnly), pass: []int{400},
		note: "only declarants file; an empty object is refused as invalid"},
	{pattern: "POST /api/requests/{id}/decision", path: "/api/requests/{own-request}/decision", body: "json", allow: concatRoles(staff, only("api-key")), allowMock: only("mock-bearer"), pass: []int{400, 409}, area: true},
	{pattern: "GET /api/requests/{id}/mandate", path: "/api/requests/{own-request}/mandate", allow: concatRoles(staff, only("api-key")), allowMock: only("mock-bearer"), pass: []int{200}, area: true,
		note: "the seeded request has a mandate file: staff and an API key of staff read it, everybody else is refused"},

	// ----- public pages -----
	{pattern: "GET /{$}", path: "/", allow: everyone, pass: page},
	{pattern: "GET /services", path: "/services", allow: everyone, pass: page},
	{pattern: "GET /services/{wrp}/{service}", path: "/services/{own-wrp}/{unknown}", allow: everyone, pass: []int{404}},
	{pattern: "GET /trust", path: "/trust", allow: everyone, pass: page},
	{pattern: "GET /registration-policy", path: "/registration-policy", allow: everyone, pass: page},
	{pattern: "GET /accessibility", path: "/accessibility", allow: everyone, pass: page},
	{pattern: "GET /legal-notice", path: "/legal-notice", allow: everyone, pass: page},
	{pattern: "GET /personal-data", path: "/personal-data", allow: everyone, pass: page},
	{pattern: "GET /cookies", path: "/cookies", allow: everyone, pass: page},

	// ----- sign-in -----
	{pattern: "GET /login", path: "/login", allow: everyone, pass: page},
	// POST /login is the mock sign-in form. It is covered by TestSignInModes_LoginForm (404 in OIDC mode).
	{pattern: "POST /login", path: "/login", body: "form", allow: nobody, pass: []int{403, 404}, special: true, note: "the mock sign-in form: see TestSignInModes_LoginForm"},
	{pattern: "GET /oidc/{provider}/login", path: "/oidc/{unknown}/login", allow: everyone, pass: []int{400}},
	{pattern: "GET /oidc/{provider}/callback", path: "/oidc/{unknown}/callback", allow: everyone, pass: []int{400}},
	{pattern: "POST /oidc/{provider}/callback", path: "/oidc/{unknown}/callback", body: "form", allow: everyone, pass: []int{400}},
	{pattern: "POST /logout", path: "/logout", body: "form", allow: signedInPeople, pass: redirected, area: true,
		note: "needs the CSRF token of a session; every caller with a session cookie is let through, a junk cookie has no token that fits"},
	{pattern: "GET /logout", path: "/logout", allow: concatRoles(signedInPeople, only("anonymous", "junk-cookie")), allowOIDC: only("mock-bearer"), pass: redirected, area: true,
		note: "only sends the browser to the home page; a bearer credential is refused on the portal"},

	// ----- helper routes of the pages -----
	{pattern: "GET /api/catalog/attestations", path: "/api/catalog/attestations", allow: signedInPeople, pass: []int{200, 503}, area: true,
		note: "503: no catalogue is configured in the test register"},
	{pattern: "GET /api/catalog/attestations/{doctype}/claims", path: "/api/catalog/attestations/{unknown}/claims", allow: signedInPeople, pass: []int{200, 404, 503}, area: true},
	{pattern: "POST /api/catalog/validate", path: "/api/catalog/validate", body: "json", allow: signedInPeople, pass: []int{400, 415, 503}, area: true},
	{pattern: "GET /api/v1/ui/identifier-check", path: "/api/v1/ui/identifier-check", allow: declarantsOnly, pass: []int{200, 400}, area: true},

	// ----- declarant area -----
	{pattern: "GET /declarant", path: "/declarant", allow: signedInPeople, pass: page, area: true},
	{pattern: "GET /declarant/new-request", path: "/declarant/new-request", allow: declarantsOnly, pass: page, area: true},
	{pattern: "POST /declarant/new-request", path: "/declarant/new-request", body: "form", allow: declarantsOnly, pass: []int{400}, area: true},
	{pattern: "GET /declarant/domains", path: "/declarant/domains", allow: declarantsOnly, pass: page, area: true},
	{pattern: "POST /declarant/domains", path: "/declarant/domains", body: "form", allow: declarantsOnly, pass: handled, area: true},
	{pattern: "GET /declarant/requests/{id}", path: "/declarant/requests/{own-request}", allow: concatRoles(only("declarant"), staff), pass: page, area: true,
		note: "the declarant of another organisation gets 404, staff read it"},
	{pattern: "POST /declarant/requests/{id}/delete", path: "/declarant/requests/{own-request}/delete", body: "form", allow: only("declarant"), pass: []int{409}, area: true,
		note: "a request under review cannot be deleted (409); only its own declarant gets that far"},
	{pattern: "POST /declarant/requests/{id}/respond", path: "/declarant/requests/{own-request}/respond", body: "form", allow: only("declarant"), pass: []int{400, 409}, area: true},
	{pattern: "GET /declarant/certificates", path: "/declarant/certificates", allow: signedInPeople, pass: page, area: true},
	{pattern: "POST /declarant/certificates/download-key", path: "/declarant/certificates/download-key", body: "form", form: url.Values{"wrp_id": {"{own-wrp}"}, "serial_hex": {"{wrpac}"}, "format": {"p12"}, "password": {"x"}}, allow: only("declarant"), pass: []int{400, 410}, area: true,
		note: "a password too short is refused before the key is touched: nothing is consumed"},
	{pattern: "GET /declarant/certificates/download-wrprc/{id}", path: "/declarant/certificates/download-wrprc/{wrprc}?wrp={own-wrp}", allow: concatRoles(only("declarant"), staff), pass: []int{200, 404}, area: true},
	{pattern: "GET /declarant/certificates/download-wrpac/{serial}", path: "/declarant/certificates/download-wrpac/{wrpac}?wrp={own-wrp}", allow: concatRoles(only("declarant"), staff), pass: []int{200, 404}, area: true},
	{pattern: "GET /declarant/certificates/download-wrpac-chain/{serial}", path: "/declarant/certificates/download-wrpac-chain/{wrpac}?wrp={own-wrp}", allow: concatRoles(only("declarant"), staff), pass: []int{200, 404}, area: true},
	{pattern: "POST /declarant/wrp/{id}/suspend", path: "/declarant/wrp/{own-cancelled-wrp}/suspend", body: "form", allow: only("declarant"), pass: []int{409}, area: true,
		note: "the organisation of this row is already cancelled (terminal): its declarant gets 409 and nothing changes"},
	{pattern: "POST /declarant/wrp/{id}/cancel", path: "/declarant/wrp/{own-cancelled-wrp}/cancel", body: "form", allow: only("declarant"), pass: []int{409}, area: true},

	// ----- declarant area: the resources of another organisation (several rows may share a pattern) -----
	{pattern: "GET /declarant/requests/{id}", path: "/declarant/requests/{other-request}", allow: concatRoles(only("other-declarant"), staff), pass: page, area: true,
		note: "a request of another organisation: its declarant and staff read it, the declarant of the first organisation gets 404"},
	{pattern: "POST /declarant/requests/{id}/delete", path: "/declarant/requests/{other-request}/delete", body: "form", allow: only("other-declarant"), pass: []int{409}, area: true},
	{pattern: "POST /declarant/requests/{id}/respond", path: "/declarant/requests/{other-request}/respond", body: "form", allow: only("other-declarant"), pass: []int{400, 409}, area: true},
	{pattern: "GET /declarant/certificates/download-wrpac/{serial}", path: "/declarant/certificates/download-wrpac/{other-wrpac}?wrp={other-wrp}", allow: concatRoles(only("other-declarant"), staff), pass: []int{200}, area: true},
	{pattern: "GET /declarant/certificates/download-wrpac-chain/{serial}", path: "/declarant/certificates/download-wrpac-chain/{other-wrpac}?wrp={other-wrp}", allow: concatRoles(only("other-declarant"), staff), pass: []int{200}, area: true},
	{pattern: "POST /declarant/certificates/download-key", path: "/declarant/certificates/download-key", body: "form", form: url.Values{"wrp_id": {"{other-wrp}"}, "serial_hex": {"{other-wrpac}"}, "format": {"p12"}, "password": {"x"}}, allow: only("other-declarant"), pass: []int{400, 410}, area: true},

	// ----- operator area -----
	{pattern: "GET /operator", path: "/operator", allow: staff, pass: page, area: true},
	{pattern: "POST /operator/requests/{id}/assign", path: "/operator/requests/{own-request}/assign", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "GET /operator/requests/{id}", path: "/operator/requests/{own-request}", allow: staff, pass: page, area: true},
	{pattern: "POST /operator/requests/{id}/decision", path: "/operator/requests/{own-request}/decision", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/requests/{id}/domains/verify", path: "/operator/requests/{own-request}/domains/verify", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/requests/{id}/domains/override", path: "/operator/requests/{own-request}/domains/override", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/requests/{id}/domains", path: "/operator/requests/{own-request}/domains", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/requests/{id}/comment", path: "/operator/requests/{own-request}/comment", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/requests/{id}/sync-version", path: "/operator/requests/{own-request}/sync-version", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/requests/{id}/delete", path: "/operator/requests/{own-request}/delete", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "GET /operator/requests/{id}/mandate", path: "/operator/requests/{own-request}/mandate", allow: staff, pass: []int{200}, area: true},
	{pattern: "GET /operator/wrp/{id}", path: "/operator/wrp/{own-wrp}", allow: staff, pass: page, area: true},
	{pattern: "POST /operator/wrp/{id}/domains", path: "/operator/wrp/{own-wrp}/domains", body: "form", form: url.Values{"domains": {"not a domain"}}, allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/wrp/{id}/revoke-cert", path: "/operator/wrp/{own-wrp}/revoke-cert", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/wrp/{id}/lift-hold", path: "/operator/wrp/{own-wrp}/lift-hold", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/wrp/{id}/lifecycle", path: "/operator/wrp/{own-wrp}/lifecycle", body: "form", form: url.Values{"action": {"NOT_AN_ACTION"}}, allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/notices/{id}/resend", path: "/operator/notices/{unknown}/resend", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /operator/notices/{id}/acknowledge", path: "/operator/notices/{unknown}/acknowledge", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "GET /operator/surveillance", path: "/operator/surveillance", allow: staff, pass: page, area: true},

	// ----- account and security administration -----
	{pattern: "GET /admin/accounts", path: "/admin/accounts", allow: only("admin"), pass: page, area: true},
	{pattern: "POST /admin/accounts/invite", path: "/admin/accounts/invite", body: "form", allow: only("admin"), pass: handled, area: true},
	{pattern: "POST /admin/accounts/{id}/reinvite", path: "/admin/accounts/{unknown-account}/reinvite", body: "form", allow: only("admin"), pass: handled, area: true},
	{pattern: "POST /admin/accounts/{id}/deactivate", path: "/admin/accounts/{unknown-account}/deactivate", body: "form", allow: only("admin"), pass: handled, area: true},
	{pattern: "POST /admin/accounts/{id}/reactivate", path: "/admin/accounts/{unknown-account}/reactivate", body: "form", allow: only("admin"), pass: handled, area: true},
	{pattern: "GET /admin/oidc", path: "/admin/oidc", allow: only("admin"), pass: page, area: true},
	{pattern: "GET /admin/audit", path: "/admin/audit", allow: staff, pass: page, area: true},
	{pattern: "POST /admin/audit/verify", path: "/admin/audit/verify", body: "form", allow: staff, pass: handled, area: true},
	{pattern: "POST /admin/audit/export", path: "/admin/audit/export", body: "form", allow: only("admin"), pass: page, area: true},

	// ----- debug tools: switched off in the test register, so nobody gets past (404 for all) -----
	{pattern: "GET /admin/debug", path: "/admin/debug", allow: nobody, area: true, note: "debug tools are off: 404 for every caller"},
	{pattern: "GET /admin/debug/entities/{id}/delete/preview", path: "/admin/debug/entities/{own-wrp}/delete/preview", allow: nobody, area: true},
	{pattern: "POST /admin/debug/entities/{id}/delete", path: "/admin/debug/entities/{own-wrp}/delete", body: "form", allow: nobody, area: true},
	{pattern: "POST /admin/debug/entities/{id}/status", path: "/admin/debug/entities/{own-wrp}/status", body: "form", allow: nobody, area: true},
	{pattern: "POST /admin/debug/certificates/{type}/{serial}/delete", path: "/admin/debug/certificates/WRPAC/{wrpac}/delete", body: "form", allow: nobody, area: true},
	{pattern: "POST /admin/debug/requests/{id}/delete", path: "/admin/debug/requests/{own-request}/delete", body: "form", allow: nobody, area: true},

	// ----- files of the pages -----
	{pattern: "GET /static/", path: "/static/style.css", allow: everyone, pass: page},
	{pattern: "GET /logo-idakto.png", path: "/logo-idakto.png", allow: everyone, pass: page},
	{pattern: "GET /favicon.ico", path: "/favicon.ico", allow: everyone, pass: page},

	// ----- keys, lists, policy, probes, description -----
	{pattern: "GET /.well-known/jwks.json", path: "/.well-known/jwks.json", allow: everyone, pass: page},
	{pattern: "GET /crl/ca-wrpac.crl", path: "/crl/ca-wrpac.crl", allow: everyone, pass: page},
	{pattern: "GET /status/wrprc.jwt", path: "/status/wrprc.jwt", allow: everyone, pass: page},
	{pattern: "GET /status/wrprc", path: "/status/wrprc", allow: everyone, pass: page},
	{pattern: "GET /certs/ca-wrpac.crt", path: "/certs/ca-wrpac.crt", allow: everyone, pass: page},
	{pattern: "GET /policies/general-access", path: "/policies/general-access", allow: everyone, pass: page},
	{pattern: "GET /healthz", path: "/healthz", allow: everyone, pass: page},
	{pattern: "GET /readyz", path: "/readyz", allow: everyone, pass: page},
	{pattern: "GET /api/openapi.json", path: "/api/openapi.json", allow: everyone, pass: page},
	{pattern: "GET /api", path: "/api", allow: everyone, pass: page},
	{pattern: "GET /api/", path: "/api/", allow: everyone, pass: page},
}

// routerPatterns returns the patterns that router.go registers. The test API of testapi.go is
// registered in debug builds only: it is not in the table, and testapi_routes_test.go reads its
// routes on its own (each must be wrapped in testAuth). See scanRouter for what is read and what
// fails the test instead of escaping the table.
func routerPatterns(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("router.go")
	if err != nil {
		t.Fatal(err)
	}
	patterns, problems := scanRouter(string(src))
	for _, p := range problems {
		t.Error(p)
	}
	if len(patterns) < 50 {
		t.Fatalf("only %d routes found in router.go: the scan is broken", len(patterns))
	}
	return patterns
}

// knownHandlerCalls are the calls that router.go may use as the handler of mux.Handle: they return
// one handler and mount nothing below it.
var knownHandlerCalls = map[string]bool{"StaticHandler": true}

// scanRouter parses the source of router.go and looks at every use of the mux variable: a
// registration must be a direct call of mux.Handle or mux.HandleFunc with a literal "METHOD /path"
// pattern. A pattern without a method, a pattern that is not a literal, a method value
// (reg := mux.HandleFunc), a mux handed to a helper that is not known, a second ServeMux (a handler
// that is mounted below a prefix and dispatches routes of its own) and a handler that the scan does
// not understand (mux.Handle with something else than a function literal or a call of a known
// handler constructor, or a handler built from another mux) are not read, so they are reported as
// problems instead of escaping the table.
func scanRouter(source string) (patterns, problems []string) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "router.go", source, 0)
	if err != nil {
		return nil, []string{err.Error()}
	}
	problem := func(pos token.Pos, format string, args ...any) {
		problems = append(problems, fmt.Sprintf("router.go:%d: ", fset.Position(pos).Line)+fmt.Sprintf(format, args...))
	}
	// Places where the mux itself is passed on, and that the test knows: the debug routes of
	// testapi.go (read by testapi_routes_test.go), and the handler chain that serves the mux (the guard on
	// form input wraps it and registers nothing).
	knownHelpers := map[string]bool{"registerTestAPI": true, "refuseNULInput": true}
	patternRe := regexp.MustCompile(`^[A-Z]+ /\S*$`)
	seen := map[string]bool{}
	handled := map[*ast.Ident]bool{} // uses of mux accounted for
	muxes := 0                       // http.NewServeMux and http.ServeMux, in any form
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == "http" && (x.Sel.Name == "NewServeMux" || x.Sel.Name == "ServeMux") {
				muxes++
				if muxes > 1 {
					problem(x.Pos(), "a second http.%s: routes registered on another mux would escape the route table (register every route on mux, with a method and a path)", x.Sel.Name)
				}
			}
		case *ast.AssignStmt:
			// mux := http.NewServeMux()
			for i, lhs := range x.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && id.Name == "mux" && i < len(x.Rhs) {
					if call, ok := x.Rhs[i].(*ast.CallExpr); ok && types.ExprString(call.Fun) == "http.NewServeMux" {
						handled[id] = true
					}
				}
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "mux" {
					handled[id] = true
					if sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc" {
						problem(x.Pos(), "mux.%s is not a registration the route table test understands", sel.Sel.Name)
						return true
					}
					var lit *ast.BasicLit
					if len(x.Args) > 0 {
						lit, _ = x.Args[0].(*ast.BasicLit)
					}
					if lit == nil || lit.Kind != token.STRING {
						problem(x.Pos(), "the pattern of mux.%s is not a string literal: the route table test cannot read it", sel.Sel.Name)
						return true
					}
					pat, _ := strconv.Unquote(lit.Value)
					if !patternRe.MatchString(pat) {
						problem(x.Pos(), "pattern %q has no method (or is not \"METHOD /path\"): register routes with a method, so that the route table can name who may call them", pat)
						return true
					}
					if len(x.Args) != 2 || !understoodHandler(sel.Sel.Name, x.Args[1]) {
						problem(x.Pos(), "the handler of %q is not one the route table test understands (a function, a method value, a call of a wrapper, or for mux.Handle a function literal or a call of %v): a handler that dispatches routes of its own would escape the table", pat, knownHandlerNames())
						return true
					}
					if !seen[pat] {
						seen[pat] = true
						patterns = append(patterns, pat)
					}
				}
			}
			if id, ok := x.Fun.(*ast.Ident); ok && knownHelpers[id.Name] {
				for _, arg := range x.Args {
					if m, ok := arg.(*ast.Ident); ok && m.Name == "mux" {
						handled[m] = true
					}
				}
			}
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == "mux" && !handled[id] {
			problem(id.Pos(), "mux is used in a way the route table test does not read (an alias, a method value or an unknown helper): routes registered there would escape the table")
		}
		return true
	})
	sort.Strings(patterns)
	return patterns, problems
}

func knownHandlerNames() []string {
	var names []string
	for n := range knownHandlerCalls {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// understoodHandler reports whether the handler given to mux.Handle or mux.HandleFunc is one whose
// routes are the one named by the pattern: it must not be, or contain, a ServeMux or its
// ServeHTTP, a prefix stripper or a file server (they mount a tree of routes), and for mux.Handle it
// is a function literal or a call of a known handler constructor.
func understoodHandler(registration string, handler ast.Expr) bool {
	ok := true
	ast.Inspect(handler, func(n ast.Node) bool {
		if sel, isSel := n.(*ast.SelectorExpr); isSel {
			switch sel.Sel.Name {
			case "ServeHTTP", "StripPrefix", "FileServer", "FileServerFS", "NewServeMux", "ServeMux", "Handler", "Mount":
				ok = false
			}
		}
		return ok
	})
	if !ok {
		return false
	}
	if registration == "Handle" {
		switch h := handler.(type) {
		case *ast.FuncLit:
			return true
		case *ast.CallExpr:
			sel, isSel := h.Fun.(*ast.SelectorExpr)
			return isSel && knownHandlerCalls[sel.Sel.Name]
		}
		return false
	}
	return true
}

// The scan of router.go refuses what it cannot read. These sources are what a change of the router
// could bring in: each must be reported, and the way the router registers its routes today must not.
func TestRouteTable_ScanReportsWhatItDoesNotUnderstand(t *testing.T) {
	const head = "package api\nimport \"net/http\"\nfunc f() {\n mux := http.NewServeMux()\n"
	const tail = "}\n"
	cases := []struct {
		name, body string
		want       string // a part of the problem; "" when the source is fine
	}{
		{"plain registration", `mux.HandleFunc("GET /a", h); mux.Handle("GET /static/", ui.StaticHandler()); mux.HandleFunc("POST /b", func(w http.ResponseWriter, r *http.Request) {}); mux.HandleFunc("POST /c", wrap(ui.Handle))`, ""},
		{"second mux with a prefix", `sub := http.NewServeMux(); sub.HandleFunc("GET /zz", h); mux.Handle("GET /sub/", http.StripPrefix("/sub", sub))`, "second http.NewServeMux"},
		{"second mux declared as a variable", `var sub http.ServeMux; mux.HandleFunc("GET /sub/", sub.ServeHTTP)`, "second http.ServeMux"},
		{"handler of another router", `mux.Handle("GET /sub/", other.Router())`, "handler of \"GET /sub/\""},
		{"handler variable", `mux.Handle("GET /sub/", sub)`, "handler of \"GET /sub/\""},
		{"method value of another mux", `mux.HandleFunc("GET /sub/", other.ServeHTTP)`, "handler of \"GET /sub/\""},
		{"file server", `mux.Handle("GET /files/", http.FileServer(dir))`, "handler of \"GET /files/\""},
		{"no method", `mux.HandleFunc("/a", h)`, "has no method"},
		{"pattern not a literal", `mux.HandleFunc(pattern, h)`, "not a string literal"},
		{"alias", `reg := mux.HandleFunc; reg("GET /a", h)`, "does not read"},
	}
	for _, tc := range cases {
		_, problems := scanRouter(head + tc.body + "\n" + tail)
		joined := strings.Join(problems, "\n")
		switch {
		case tc.want == "" && len(problems) > 0:
			t.Errorf("%s: reported %q, want a source that is understood", tc.name, joined)
		case tc.want != "" && !strings.Contains(joined, tc.want):
			t.Errorf("%s: reported %q, want a problem that says %q", tc.name, joined, tc.want)
		}
	}
}

// A route added to the router and missing from the table fails here (and the other way round).
// To fix it, add a row to routeTable above.
func TestRouteTable_CoversEveryRouteOfTheRouter(t *testing.T) {
	inTable := map[string]bool{}
	for _, row := range routeTable {
		inTable[row.pattern] = true
	}
	inRouter := map[string]bool{}
	for _, p := range routerPatterns(t) {
		inRouter[p] = true
		if !inTable[p] {
			t.Errorf("the router registers %q and the route table of the HTTP tests has no row for it: add one to routeTable (who may call it, which codes it answers)", p)
		}
	}
	for p := range inTable {
		if !inRouter[p] {
			t.Errorf("the route table has a row for %q, which router.go does not register any more: remove or correct the row", p)
		}
	}
}

// concretePath fills the placeholders of a row with the identifiers of the register.
func (g *signInRegister) concretePath(row routeRow) string {
	return g.fill(row.path)
}

func (g *signInRegister) fill(s string) string {
	return strings.NewReplacer(
		"{own-wrp}", g.IDs.OwnWRP, "{other-wrp}", g.IDs.OtherWRP, "{own-request}", g.IDs.OwnRequest,
		"{wrpac}", g.IDs.WRPACSerial, "{other-wrpac}", g.IDs.OtherWRPACSerial, "{other-request}", g.IDs.OtherRequest, "{wrprc}", g.IDs.WRPRCID, "{own-cancelled-wrp}", g.IDs.CancelledWRP,
		"{unknown-account}", "usr-does-not-exist", "{unknown}", "does-not-exist",
	).Replace(s)
}

// RowRequest builds the request of a row as a role: a GET, or a POST with the body the row says.
func (g *signInRegister) RowRequest(row routeRow, role string) *http.Request {
	g.T.Helper()
	path := g.concretePath(row)
	switch row.body {
	case "":
		return g.NewRequest(role, row.method(), path, nil)
	case "json":
		req := g.NewRequest(role, row.method(), path, nil)
		req = g.withJSONBody(req, role)
		return req
	default:
		form := url.Values{}
		for k, vs := range row.form {
			for _, v := range vs {
				form.Add(k, g.fill(v))
			}
		}
		return g.NewRequest(role, row.method(), path, form)
	}
}
