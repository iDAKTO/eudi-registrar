// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The routes of the test API (testapi.go) are registered in debug builds only and are not in the
// route table, which follows router.go. This file reads them on its own: every route of
// registerTestAPI must be wrapped in testAuth, except the ones named in testAPIOpenRoutes, and
// registerTestAPI must be the only place of testapi.go that touches the mux.

// testAPIOpenRoutes are the routes of the test API that answer without an API key, each with its
// reason. To add one, name it here with the reason.
var testAPIOpenRoutes = map[string]string{
	"GET /api/v1/test/openapi.json": "the description of the test API: it holds no data of the register",
}

// scanTestAPI reads the source of testapi.go. It returns the patterns that registerTestAPI
// registers and, for each, whether its handler is wrapped in h.testAuth(...). A use of the mux that
// it does not read (outside registerTestAPI, an alias, a pattern that is not a literal, a
// registration with something else than a plain call of HandleFunc) is a problem.
func scanTestAPI(source string) (patterns map[string]bool, problems []string) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "testapi.go", source, 0)
	if err != nil {
		return nil, []string{err.Error()}
	}
	patterns = map[string]bool{}
	problem := func(pos token.Pos, format string, args ...any) {
		problems = append(problems, fmt.Sprintf("testapi.go:%d: ", fset.Position(pos).Line)+fmt.Sprintf(format, args...))
	}
	patternRe := regexp.MustCompile(`^[A-Z]+ /\S*$`)
	var register *ast.FuncDecl
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "registerTestAPI" {
			register = fn
		}
	}
	if register == nil {
		return nil, []string{"testapi.go has no function registerTestAPI: the test of the routes of the test API reads nothing"}
	}
	// The name of the mux parameter.
	muxName := ""
	if params := register.Type.Params.List; len(params) > 0 && len(params[0].Names) > 0 {
		muxName = params[0].Names[0].Name
	}
	if muxName == "" {
		return nil, []string{"registerTestAPI has no named mux parameter"}
	}
	// The name of the handler parameter: a handler is a method value of it, h.HandleTestX.
	handlerName := ""
	if params := register.Type.Params.List; len(params) > 1 && len(params[1].Names) > 0 {
		handlerName = params[1].Names[0].Name
	}
	handled := map[*ast.Ident]bool{}
	ast.Inspect(register.Body, func(n ast.Node) bool {
		// A mux of its own inside the function: the routes registered on it would escape.
		if s, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := s.X.(*ast.Ident); ok && x.Name == "http" && (s.Sel.Name == "NewServeMux" || s.Sel.Name == "ServeMux") {
				problem(s.Pos(), "http.%s inside registerTestAPI: routes registered on another mux would escape this test (register every route on %s)", s.Sel.Name, muxName)
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != muxName {
			return true
		}
		handled[id] = true
		if sel.Sel.Name != "HandleFunc" {
			problem(call.Pos(), "%s.%s is not a registration this test reads: register test API routes with %s.HandleFunc and a literal \"METHOD /path\"", muxName, sel.Sel.Name, muxName)
			return true
		}
		var lit *ast.BasicLit
		if len(call.Args) == 2 {
			lit, _ = call.Args[0].(*ast.BasicLit)
		}
		if lit == nil || lit.Kind != token.STRING {
			problem(call.Pos(), "a test API registration needs a string literal pattern and one handler")
			return true
		}
		pat, _ := strconv.Unquote(lit.Value)
		if !patternRe.MatchString(pat) {
			problem(call.Pos(), "pattern %q is not \"METHOD /path\"", pat)
			return true
		}
		inner := call.Args[1]
		wrapped := isTestAuthCall(inner)
		if wrapped {
			inner = inner.(*ast.CallExpr).Args[0]
		}
		// The handler is one method of the API handler: not a function literal, a mux or a prefix
		// stripper, which could dispatch routes of their own.
		if sel, ok := inner.(*ast.SelectorExpr); !ok || handlerName == "" || !isIdent(sel.X, handlerName) {
			problem(call.Pos(), "the handler of %q is not a method value of %s (%s.HandleTestX), wrapped or not: a handler that dispatches routes of its own would escape this test", pat, handlerName, handlerName)
			return true
		}
		patterns[pat] = wrapped
		return true
	})
	// Any other use of the mux, in registerTestAPI or in the rest of the file.
	ast.Inspect(file, func(n ast.Node) bool {
		if fn, ok := n.(*ast.FuncDecl); ok && fn != register {
			// A function of the file that builds or registers on a mux of its own.
			ast.Inspect(fn, func(m ast.Node) bool {
				if s, ok := m.(*ast.SelectorExpr); ok {
					if x, ok := s.X.(*ast.Ident); ok && x.Name == "http" && (s.Sel.Name == "NewServeMux" || s.Sel.Name == "ServeMux") {
						problem(s.Pos(), "http.%s outside registerTestAPI: its routes would escape this test", s.Sel.Name)
					}
					if x, ok := s.X.(*ast.Ident); ok && x.Name == muxName {
						problem(s.Pos(), "%s used outside registerTestAPI: its routes would escape this test", muxName)
					}
				}
				return true
			})
			return false
		}
		return true
	})
	ast.Inspect(register.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == muxName && !handled[id] {
			problem(id.Pos(), "%s is used in a way this test does not read (an alias, a method value or a helper): routes registered there would escape it", muxName)
		}
		return true
	})
	return patterns, problems
}

func isIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name
}

// isTestAuthCall reports whether the handler expression is a call of the method testAuth.
func isTestAuthCall(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "testAuth" && len(call.Args) == 1
}

// testAPIUnauthenticated lists what scanTestAPI found that is open and not named in
// testAPIOpenRoutes, as messages.
func testAPIUnauthenticated(patterns map[string]bool) []string {
	var out []string
	for p, wrapped := range patterns {
		if !wrapped && testAPIOpenRoutes[p] == "" {
			out = append(out, fmt.Sprintf("the test API registers %q without h.testAuth(...): wrap its handler in testAuth so that it needs an API key of an operator or an admin, or, if it must be open, name it with its reason in testAPIOpenRoutes (testapi_routes_test.go)", p))
		}
	}
	sort.Strings(out)
	return out
}

func testAPIPatterns(t *testing.T) map[string]bool {
	t.Helper()
	src, err := os.ReadFile("testapi.go")
	if err != nil {
		t.Fatal(err)
	}
	patterns, problems := scanTestAPI(string(src))
	for _, p := range problems {
		t.Error(p)
	}
	if len(patterns) < 8 {
		t.Fatalf("only %d routes found in registerTestAPI: the scan is broken", len(patterns))
	}
	return patterns
}

// Every route of the test API needs the API key, except the ones named as open with a reason; and a
// route that is named as open is still registered.
func TestTestAPIRoutes_EveryRouteIsAuthenticated(t *testing.T) {
	patterns := testAPIPatterns(t)
	for _, msg := range testAPIUnauthenticated(patterns) {
		t.Error(msg)
	}
	for p := range testAPIOpenRoutes {
		if wrapped, ok := patterns[p]; !ok {
			t.Errorf("testAPIOpenRoutes names %q, which registerTestAPI does not register: remove the entry", p)
		} else if wrapped {
			t.Errorf("testAPIOpenRoutes names %q, which is authenticated: remove the entry", p)
		}
	}
}

// The scan reports a route without its authentication and what it cannot read, and accepts the
// way registerTestAPI is written.
func TestTestAPIRoutes_ScanReportsWhatItDoesNotUnderstand(t *testing.T) {
	const head = "package api\nimport \"net/http\"\nfunc registerTestAPI(mux *http.ServeMux, h *APIHandler) {\n"
	cases := []struct {
		name, body, after string
		want              string // part of a problem or message; "" when the source is fine
	}{
		{"wrapped", `mux.HandleFunc("GET /api/v1/test/a", h.testAuth(h.A))`, "", ""},
		{"route without its authentication", `mux.HandleFunc("GET /api/v1/test/a", h.testAuth(h.A)); mux.HandleFunc("POST /api/v1/test/b", h.B)`, "", `"POST /api/v1/test/b" without h.testAuth`},
		{"function literal", `mux.HandleFunc("GET /api/v1/test/b", func(w http.ResponseWriter, r *http.Request) {})`, "", `is not a method value`},
		{"wrapped function literal", `mux.HandleFunc("GET /api/v1/test/b", h.testAuth(func(w http.ResponseWriter, r *http.Request) {}))`, "", `is not a method value`},
		{"another wrapper", `mux.HandleFunc("GET /api/v1/test/b", h.other(h.B))`, "", `is not a method value`},
		{"subtree handler", `mux.HandleFunc("GET /api/v1/test/b/", h.testAuth(sub.ServeHTTP))`, "", `is not a method value`},
		{"second mux inside", `sub := http.NewServeMux(); sub.HandleFunc("GET /api/v1/test/b", h.B); mux.HandleFunc("GET /api/v1/test/c/", h.testAuth(h.C))`, "", `http.NewServeMux inside registerTestAPI`},
		{"pattern not a literal", `mux.HandleFunc(p, h.testAuth(h.A))`, "", "string literal"},
		{"no method", `mux.HandleFunc("/api/v1/test/b", h.testAuth(h.A))`, "", "not \"METHOD /path\""},
		{"handle", `mux.Handle("GET /api/v1/test/b", h.B)`, "", "mux.Handle is not a registration"},
		{"alias", `reg := mux.HandleFunc; reg("GET /api/v1/test/b", h.B)`, "", "does not read"},
		{"mux handed to a helper", `more(mux)`, "", "does not read"},
		{"mux of the file elsewhere", `mux.HandleFunc("GET /api/v1/test/a", h.testAuth(h.A))`, "func other(mux *http.ServeMux) { mux.HandleFunc(\"GET /x\", nil) }", "outside registerTestAPI"},
		{"second mux elsewhere", `mux.HandleFunc("GET /api/v1/test/a", h.testAuth(h.A))`, "func other() { m := http.NewServeMux(); _ = m }", "http.NewServeMux outside"},
	}
	for _, tc := range cases {
		patterns, problems := scanTestAPI(head + tc.body + "\n}\n" + tc.after + "\n")
		all := append([]string{}, problems...)
		all = append(all, testAPIUnauthenticated(patterns)...)
		joined := strings.Join(all, "\n")
		switch {
		case tc.want == "" && len(all) > 0:
			t.Errorf("%s: reported %q, want a source that is understood", tc.name, joined)
		case tc.want != "" && !strings.Contains(joined, tc.want):
			t.Errorf("%s: reported %q, want a message that says %q", tc.name, joined, tc.want)
		}
	}
}

// Every authenticated route of the test API answers 401 to a caller without an API key, with the
// test API on: the walk follows the source, so a route added later is requested too.
func TestTestAPIRoutes_AnswerWithoutKeyOnlyWhereOpen(t *testing.T) {
	env := newTestAPIEnv(t, true)
	patterns := testAPIPatterns(t)
	var list []string
	for p := range patterns {
		list = append(list, p)
	}
	sort.Strings(list)
	for _, p := range list {
		method, path, _ := strings.Cut(p, " ")
		path = strings.ReplaceAll(path, "{id}", "FR-SIREN-000000018")
		rec := env.do(t, method, path, "", nil)
		if testAPIOpenRoutes[p] != "" {
			if rec.Code != http.StatusOK {
				t.Errorf("%s: open route answered %d, want 200", p, rec.Code)
			}
			continue
		}
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: answered %d to a request without an API key, want 401", p, rec.Code)
		}
	}
}
