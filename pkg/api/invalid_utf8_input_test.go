// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func refusedForEncoding(code int, body string) bool {
	return code == http.StatusBadRequest && strings.Contains(body, "UTF-8")
}

// A path or a query string that holds bytes that are not valid UTF-8 is refused with a 400, as a
// NUL is, on every route of the table and on the paths that no route has, so that it never reaches
// a storage (PostgreSQL answers such a text with an error).
func TestTextInput_InvalidUTF8InThePathOrTheQueryIsRefusedOnEveryRoute(t *testing.T) {
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		checked := 0
		for _, row := range routeTable {
			if row.special || !strings.Contains(row.pattern, "{") || strings.Contains(row.pattern, "{$}") {
				continue
			}
			pathPart, query, _ := strings.Cut(row.path, "?")
			target := wildcard.ReplaceAllString(pathPart, "a%FFb")
			if query != "" {
				target += "?" + reg.fill(query)
			}
			role := "anonymous"
			if !row.allowed(reg.Mode, "anonymous") {
				role = formRoleOf(reg.Mode, row)
			}
			var form url.Values
			if row.isPost() {
				form = url.Values{}
			}
			rec := reg.Do(role, row.method(), target, form)
			checked++
			if !refusedForEncoding(rec.Code, rec.Body.String()) {
				t.Errorf("%s as %s with bytes that are not UTF-8 in the path (%s): HTTP %d %q, want 400 naming UTF-8", row.pattern, role, target, rec.Code, firstLine(rec.Body.String()))
			}
		}
		if checked < 25 {
			t.Errorf("only %d routes with a wildcard were walked: the walk is broken", checked)
		}
		for _, target := range []string{
			"/wrp/%ff", "/wrp/a%C3b", "/wrp/%ff/services/x", "/services/%ff/x", "/%ff", "/static/%ff.css",
			"/wrp?identifier=%ff", "/wrp?cursor=a%C0%AFb", "/?x=%ff",
		} {
			rec := reg.Do("anonymous", http.MethodGet, target, nil)
			if !refusedForEncoding(rec.Code, rec.Body.String()) {
				t.Errorf("GET %s: HTTP %d %q, want 400 naming UTF-8", target, rec.Code, firstLine(rec.Body.String()))
			}
		}
		// Text that is valid UTF-8 is not concerned: accents and Greek letters in a path are a 404.
		for _, target := range []string{"/wrp/does-not-exist", "/wrp/%C3%A9t%C3%A9", "/wrp/%CE%B1%CE%B2", "/wrp?identifier=%C3%A9"} {
			if rec := reg.Do("anonymous", http.MethodGet, target, nil); rec.Code == http.StatusBadRequest {
				t.Errorf("GET %s: HTTP 400 %q, want it to reach the route", target, firstLine(rec.Body.String()))
			}
		}
	})
}
