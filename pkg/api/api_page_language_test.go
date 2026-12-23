// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/i18n"
)

// The API documentation page is written in English only. It says so, visibly, in each language of
// the portal, in an element that carries its own language, and its own language attribute stays
// "en" because that is the language of the page.
func TestAPIDocsPage_SaysThatItIsEnglishOnly(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		for _, target := range []string{"/api", "/api?lang=fr", "/api?lang=el"} {
			rec := reg.Do("anonymous", http.MethodGet, target, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: HTTP %d", target, rec.Code)
			}
			body := rec.Body.String()
			if !regexp.MustCompile(`<html lang="en">`).MatchString(body) {
				t.Errorf("GET %s: the page is in English and must say lang=\"en\"", target)
			}
			for _, lang := range []string{"en", "fr", "el"} {
				want := `<p lang="` + lang + `">` + html.EscapeString(i18n.T(lang, "server.api_docs.english_only")) + `</p>`
				if !strings.Contains(body, want) {
					t.Errorf("GET %s: the page does not say, in %s, that it is English only (%s)", target, lang, want)
				}
			}
		}
	})
}
