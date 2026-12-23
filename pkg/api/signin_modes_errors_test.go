// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/i18n"
)

func underAPI(path string) bool {
	return path == "/api" || strings.HasPrefix(path, "/api/")
}

// filingRoutes are the routes that file a registration request: the only ones that are counted
// against the bounds of one account (ten filings a minute, twenty refused submissions an hour,
// open requests), which every group of the shared register adds to.
var filingRoutes = map[string]bool{"POST /wrp": true, "POST /declarant/new-request": true}

// namesFilingBound reports whether the answer is a 429 of one of those bounds on a route that files
// a request. Any other 429 or 503, and any 429 on another route, is not excused by this test.
func namesFilingBound(row routeRow, rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusTooManyRequests && filingRoutes[row.pattern]
}

func isTextPlain(rec *httptest.ResponseRecorder) bool {
	return strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain")
}

// For a browser (Accept: text/html) every 4xx answer of the table that is plain text inside is
// answered as the themed HTML page, with the same status, in the language asked for. The routes
// under /api keep the plain text or JSON of the API for every caller. The 429 and 503 written by
// the gates are not part of this rule.
func groupErrorPages_BrowserGetsTheThemedPageApiCallerKeepsPlainText(t *testing.T, reg *signInRegister) {
	themed, skippedForBound := 0, 0
	defer func() { t.Logf("%d answers skipped because the filing bounds were reached", skippedForBound) }()
	for _, row := range routeTable {
		if row.special {
			continue
		}
		for _, role := range everyone {
			if role == "api-key" || role == "mock-bearer" {
				// A bearer credential is an API client, not a browser: the refusal of the portal to
				// a bearer credential is written before the themed pages (plain text, by design here).
				continue
			}
			plain := reg.RowRequest(row, role)
			plain.Header.Set("Accept", "application/json")
			apiAnswer := reg.Serve(plain)
			if apiAnswer.Code < 400 {
				continue
			}
			if namesFilingBound(row, apiAnswer) {
				skippedForBound++
				t.Logf("skipped (a bound of the filing, not a caller difference): %s as %s answered %d: %.70q", row.pattern, role, apiAnswer.Code, apiAnswer.Body.String())
				continue
			}
			who := row.pattern + " as " + role
			browser := reg.RowRequest(row, role)
			browser.Header.Set("Accept", "text/html,application/xhtml+xml")
			browserAnswer := reg.Serve(browser)
			if namesFilingBound(row, browserAnswer) {
				// The filing bounds of one account (per minute, refused submissions per hour, open
				// requests) were used up between the two requests: every group of this register adds
				// to them. Only a 429 on a route that files a request is excused: any other 429 or
				// 503 for a browser must equal the answer of the API caller.
				skippedForBound++
				t.Logf("skipped (a bound of the filing, not a caller difference): %s as %s answered %d for a browser", row.pattern, role, browserAnswer.Code)
				continue
			}
			if browserAnswer.Code != apiAnswer.Code {
				t.Errorf("%s: HTTP %d for a browser, %d for an API caller: the status must not depend on the caller", who, browserAnswer.Code, apiAnswer.Code)
				continue
			}
			switch {
			case underAPI(reg.concretePath(row)):
				// The API keeps its plain text / JSON answers whoever calls.
				if strings.HasPrefix(browserAnswer.Header().Get("Content-Type"), "text/html") {
					t.Errorf("%s: HTTP %d answered as an HTML page under /api: the API must answer plain text or JSON", who, browserAnswer.Code)
				}
			case isTextPlain(apiAnswer):
				themed++
				if ct := browserAnswer.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
					t.Errorf("%s: HTTP %d for a browser has Content-Type %q (body %q), want the themed HTML error page", who, browserAnswer.Code, ct, firstChars(browserAnswer.Body.String(), 60))
				}
			}
		}
	}
	if themed < 50 {
		t.Errorf("only %d plain-text errors were turned into pages: the walk is broken or the pages stopped being themed", themed)
	}
	// The API caller of a portal route that answers plain text keeps it, never an HTML page.
	for _, tc := range []struct{ role, path string }{
		{"anonymous", "/does-not-exist"}, {"declarant", "/declarant/requests/does-not-exist"},
	} {
		req := reg.NewRequest(tc.role, http.MethodGet, tc.path, nil)
		req.Header.Set("Accept", "application/json")
		rec := reg.Serve(req)
		if rec.Code != http.StatusNotFound || strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Errorf("GET %s as %s for an API caller: HTTP %d, Content-Type %q, want a 404 that is not an HTML page", tc.path, tc.role, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
}

// The themed error page speaks the language of the request (?lang=) and escapes what it shows of the
// request.
func groupErrorPages_LanguageAndEscaping(t *testing.T, reg *signInRegister) {
	get := func(role, target, lang string) *httptest.ResponseRecorder {
		req := reg.NewRequest(role, http.MethodGet, target+"?lang="+lang, nil)
		req.Header.Set("Accept", "text/html")
		return reg.Serve(req)
	}
	fr, en := get("anonymous", "/does-not-exist", "fr"), get("anonymous", "/does-not-exist", "en")
	for _, tc := range []struct {
		lang string
		rec  *httptest.ResponseRecorder
	}{{"fr", fr}, {"en", en}} {
		if tc.rec.Code != http.StatusNotFound || !strings.HasPrefix(tc.rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("?lang=%s: HTTP %d, Content-Type %q, want the themed 404 page", tc.lang, tc.rec.Code, tc.rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(tc.rec.Body.String(), `lang="`+tc.lang+`"`) {
			t.Errorf("?lang=%s: the page does not declare lang=%q: %s", tc.lang, tc.lang, firstChars(tc.rec.Body.String(), 200))
		}
	}
	// The words of the page are those of the language asked for.
	frTitle, enTitle := i18n.T("fr", "server.error.title_not_found"), i18n.T("en", "server.error.title_not_found")
	if frTitle == enTitle || frTitle == "" {
		t.Fatalf("the test cannot tell the languages apart: fr %q, en %q", frTitle, enTitle)
	}
	if !strings.Contains(fr.Body.String(), frTitle) || strings.Contains(fr.Body.String(), enTitle) {
		t.Errorf("?lang=fr: the 404 page does not carry the French title %q (or carries the English one %q): the language of the request is ignored", frTitle, enTitle)
	}
	if !strings.Contains(en.Body.String(), enTitle) || strings.Contains(en.Body.String(), frTitle) {
		t.Errorf("?lang=en: the 404 page does not carry the English title %q (or carries the French one %q)", enTitle, frTitle)
	}
	if fr.Body.String() == en.Body.String() {
		t.Errorf("the French and the English 404 pages are identical: the language of the request is ignored")
	}
	// The same in French for a signed-in refusal (a declarant on an operator page).
	if rec := get("declarant", "/operator", "fr"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `lang="fr"`) || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Errorf("declarant on /operator with ?lang=fr: HTTP %d, Content-Type %q, want the French themed 403 page", rec.Code, rec.Header().Get("Content-Type"))
	}

	// What the request carries is never written back as markup. Some error answers repeat a part of
	// the request (the name of an unknown sign-in provider, the organisation of a download): they
	// show it escaped.
	const payload = `<img src=x onerror=alert(1)>`
	escaped := url.PathEscape(payload)
	reflected := 0
	for _, tc := range []struct{ role, target string }{
		{"anonymous", "/oidc/" + escaped + "/login"},
		{"anonymous", "/oidc/" + escaped + "/callback"},
		{"declarant", "/declarant/certificates/download-wrpac/" + reg.IDs.WRPACSerial + "?wrp=" + url.QueryEscape(payload)},
		{"declarant", "/declarant/certificates/download-wrprc/" + escaped + "?wrp=" + url.QueryEscape(payload)},
		{"anonymous", "/" + escaped},
		{"declarant", "/declarant/requests/" + escaped},
		{"operator", "/operator/requests/" + escaped},
		{"operator", "/operator/wrp/" + escaped},
	} {
		req := reg.NewRequest(tc.role, http.MethodGet, tc.target, nil)
		req.Header.Set("Accept", "text/html")
		rec := reg.Serve(req)
		body := rec.Body.String()
		if rec.Code < 400 {
			t.Errorf("GET %s as %s: HTTP %d, want an error to look at", tc.target, tc.role, rec.Code)
		}
		if strings.Contains(body, payload) || strings.Contains(body, "onerror=alert(1)>") {
			t.Errorf("GET %s as %s: HTTP %d, the answer contains the request text as markup (%q): it must be escaped", tc.target, tc.role, rec.Code, payload)
		}
		if strings.Contains(body, "&lt;img") {
			reflected++
		}
	}
	if reflected == 0 {
		t.Errorf("no error answer repeated the request text: the escaping check looks at nothing; find a route that echoes a part of the request")
	}
}

func firstChars(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
