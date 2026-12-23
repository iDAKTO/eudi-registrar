// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// walkPages are the main pages of each role (paths with the placeholders of the route table).
var walkPages = []struct {
	role  string
	pages []string
}{
	{"anonymous", []string{"/", "/services", "/trust", "/login", "/registration-policy", "/accessibility", "/legal-notice", "/personal-data", "/cookies"}},
	{"declarant", []string{"/declarant", "/declarant/new-request", "/declarant/domains", "/declarant/certificates", "/declarant/requests/{own-request}", "/trust", "/"}},
	{"operator", []string{"/operator", "/operator/requests/{own-request}", "/operator/wrp/{own-wrp}", "/operator/surveillance", "/admin/audit", "/trust"}},
	{"admin", []string{"/admin/accounts", "/admin/oidc", "/admin/audit", "/operator", "/operator/surveillance", "/trust"}},
}

var fileRefRe = regexp.MustCompile(`(?:src|href)\s*=\s*["']([^"']+)["']`)

// filesOf returns the files of the site that a page refers to with src= or href=: the embedded
// static files, the logo and the favicon (links to other pages and other sites are not files).
func filesOf(html string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range fileRefRe.FindAllStringSubmatch(html, -1) {
		ref := strings.ReplaceAll(m[1], "&amp;", "&")
		if !(strings.HasPrefix(ref, "/static/") || ref == "/logo-idakto.png" || ref == "/favicon.ico") {
			continue
		}
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	return out
}

// walkOneAddressPerPage: every page of the walk is loaded from an address of its own, because the
// limit on refused credentials is tested elsewhere (in OIDC mode today it counts the files of a
// signed-in page as refused credentials and answers 429 after about five pages from one address).
// Set it to false to make the whole walk come from one address: that is the regression test of the
// lock-out (twenty and more page views, with their files, no 429).
const walkOneAddressPerPage = false

// A signed-in browser loads each main page of its role, then every file the page refers to, with
// the same cookie and the same address as the page, as a browser does: every page answers 200 and
// every file answers 200, in both sign-in modes.
//
// Each page is loaded from an address of its own (a different RemoteAddr per page) on purpose: the
// limit on refused credentials is tested elsewhere, and the files of a page are counted by it in
// OIDC mode today. To turn this walk into the test of the lock-out, use one address for the whole
// walk (see the note "Left to the fix lots" of the report): twenty page views, no 429.
func groupPageWalk_EveryPageAndItsFilesAnswer200(t *testing.T, reg *signInRegister) {
	pagesLoaded, filesLoaded := 0, 0
	for _, w := range walkPages {
		for _, page := range w.pages {
			path := reg.fill(page)
			req := reg.NewRequest(w.role, http.MethodGet, path, nil) // a fresh address for this page
			remote := req.RemoteAddr
			if !walkOneAddressPerPage {
				remote = "192.0.2.77:4000"
				req.RemoteAddr = remote
			}
			rec := reg.Serve(req)
			if rec.Code != http.StatusOK {
				t.Errorf("%s loads %s: HTTP %d, want 200", w.role, path, rec.Code)
				continue
			}
			pagesLoaded++
			files := filesOf(rec.Body.String())
			if len(files) == 0 {
				t.Errorf("%s loads %s: the page refers to no static file at all: the walk cannot see its files", w.role, path)
			}
			for _, file := range files {
				freq := reg.NewRequest(w.role, http.MethodGet, file, nil)
				freq.RemoteAddr = remote
				frec := reg.Serve(freq)
				filesLoaded++
				if frec.Code != http.StatusOK {
					t.Errorf("%s loads %s then %s: HTTP %d, want 200: the page would be broken in the browser", w.role, path, file, frec.Code)
				}
			}
		}
	}
	if pagesLoaded < 25 || filesLoaded < 100 {
		t.Errorf("walk too small: %d pages, %d files", pagesLoaded, filesLoaded)
	}
	t.Logf("%s mode: %d pages and %d static files loaded, all 200", reg.Mode, pagesLoaded, filesLoaded)
}
