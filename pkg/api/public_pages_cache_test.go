// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"strings"
	"testing"

	"eudi-registrar/pkg/ui"
)

// The language of a public page follows the query, a cookie and Accept-Language. An answer that
// a shared cache may keep would be served in one language to everybody, so every HTML page that
// an anonymous caller reaches says "no-store". The walk follows the route table of the router
// (which another test keeps complete), so a page added later is covered.
func TestPublicHTMLPages_AreNotKeptByASharedCache(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		checked := 0
		for _, row := range routeTable {
			if row.method() != http.MethodGet || row.area || row.special || !containsRole(row.allow, "anonymous") {
				continue
			}
			for _, variant := range []struct{ name, lang, cookie, accept string }{
				{"default", "", "", ""},
				{"query", "fr", "", ""},
				{"cookie", "", "el", ""},
				{"accept-language", "", "", "fr-FR,fr;q=0.9"},
			} {
				req := reg.NewRequest("anonymous", http.MethodGet, reg.concretePath(row), nil)
				if variant.lang != "" {
					q := req.URL.Query()
					q.Set("lang", variant.lang)
					req.URL.RawQuery = q.Encode()
				}
				if variant.cookie != "" {
					req.AddCookie(&http.Cookie{Name: ui.LangCookie, Value: variant.cookie})
				}
				if variant.accept != "" {
					req.Header.Set("Accept-Language", variant.accept)
				}
				// The record page answers in HTML only to a browser.
				if strings.HasPrefix(row.pattern, "GET /wrp/{identifier}") && !strings.Contains(row.pattern, "services") {
					req.Header.Set("Accept", "text/html")
				}
				rec := reg.Serve(req)
				ct := rec.Header().Get("Content-Type")
				if !strings.HasPrefix(ct, "text/html") {
					continue
				}
				checked++
				cc := rec.Header().Get("Cache-Control")
				if cc != "no-store" {
					t.Errorf("%s (%s, HTTP %d): Cache-Control = %q, want no-store", row.pattern, variant.name, rec.Code, cc)
				}
			}
		}
		if checked < 20 {
			t.Fatalf("only %d HTML answers were checked: the walk is broken", checked)
		}
	})
}

// The signed answers and the files keep the cache policy of their specification: the key set and
// the lists are meant to be kept by a cache for a while.
func TestPublicSignedAnswers_KeepTheirCachePolicy(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		for _, path := range []string{"/.well-known/jwks.json", "/crl/ca-wrpac.crl", "/certs/ca-wrpac.crt"} {
			rec := reg.Serve(reg.NewRequest("anonymous", http.MethodGet, path, nil))
			if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "max-age") || strings.Contains(cc, "no-store") {
				t.Errorf("%s: Cache-Control = %q, want the max-age of the handler", path, cc)
			}
		}
	})
}

func containsRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}
