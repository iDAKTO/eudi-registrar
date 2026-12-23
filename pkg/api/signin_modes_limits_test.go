// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// An anonymous caller (or one with a junk cookie) who posts a large body to a state-changing route
// of the signed-in areas is answered without the body being read, on every such route of the table.
// The body has no declared length, so that the size check of the declared length cannot be what
// stops it: only the gate keeps the server from reading.
func groupLimits_AnonymousBodyIsNotReadOnAnyStateChangingRoute(t *testing.T, reg *signInRegister) {
	const size = 11 << 20
	routes := 0
	for _, row := range routeTable {
		// POST /logout is the one route of the areas that reads its small form to check the token.
		if !row.isPost() || !row.area || row.special || reg.concretePath(row) == "/logout" {
			continue
		}
		routes++
		for _, caller := range []struct {
			name   string
			role   string
			cookie *http.Cookie // added on top of the role's credential
		}{
			{"no credential", "anonymous", nil},
			{"junk session cookie", "junk-cookie", nil},
			// A request with the double-submit cookie of the sign-in page can carry a token, so its
			// form is read for the token when nothing stops it before.
			{"double-submit cookie only", "anonymous", &http.Cookie{Name: "csrf_token", Value: "aaaa"}},
		} {
			body := newMultipartBody(size)
			req := multipartRequest(http.MethodPost, reg.concretePath(row), body, size)
			req.ContentLength = -1
			req.RemoteAddr = freshRemote()
			if c := reg.Role(caller.role).cookie; c != nil {
				req.AddCookie(c)
			}
			if caller.cookie != nil {
				req.AddCookie(caller.cookie)
			}
			rec := reg.Serve(req)
			if got := body.read.Load(); got > 64<<10 {
				t.Errorf("%s, %s: the server read %d bytes of the body of a caller who is not signed in; it must not read it (memory and time of the server)", row.pattern, caller.name, got)
			}
			if rec.Code == http.StatusOK || rec.Code >= 500 {
				t.Errorf("%s, %s: HTTP %d for an anonymous large body", row.pattern, caller.name, rec.Code)
			}
		}
	}
	if routes < 30 {
		t.Errorf("only %d state-changing routes of the signed-in areas in the table: the walk is broken", routes)
	}
}

func publicRequest(reg *signInRegister, remote, target string) int {
	req := reg.NewRequest("anonymous", http.MethodGet, target, nil)
	req.RemoteAddr = remote
	return reg.Serve(req).Code
}

// The public limit: one address may read the public routes 120 times a minute; the 121st is
// answered 429 with a Retry-After in seconds, and the 120th is not.
func groupLimits_PublicLimitAnswers429PastItsBoundAndNotBefore(t *testing.T, reg *signInRegister) {
	const bound = 120
	remote := "198.51.100.200:5000"
	for i := 1; i <= bound; i++ {
		if code := publicRequest(reg, remote, "/cookies"); code != http.StatusOK {
			t.Fatalf("request %d of %d from one address: HTTP %d, want 200: the limit is refusing before its bound", i, bound, code)
		}
	}
	req := reg.NewRequest("anonymous", http.MethodGet, "/cookies", nil)
	req.RemoteAddr = remote
	rec := reg.Serve(req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("request %d from one address: HTTP %d, want 429: the public limit is gone", bound+1, rec.Code)
	}
	if secs, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || secs < 1 || secs > 61 {
		t.Errorf("429 without a usable Retry-After: %q (want a number of seconds between 1 and 61)", rec.Header().Get("Retry-After"))
	}
	// Another address is not concerned.
	if code := publicRequest(reg, "198.51.100.201:5000", "/cookies"); code != http.StatusOK {
		t.Errorf("another address: HTTP %d, want 200: the limit must count each address on its own", code)
	}
}

// pageViews is how many pages a signed-in user loads in a row: more than the bound of the limit of
// the public routes (120) and of the limit on refused credentials (30), so that a signed-in session
// that is counted against either one is refused in this test.
const pageViews = 130

// A valid signed-in session is never refused by the public limit or by the limit on refused
// credentials when it loads pages (no static file) many times in a row from one address, in both
// modes, whichever role signs in; public pages and pages of the role alternate.
func groupLimits_SignedInPagesAreNeverRefusedByTheLimits(t *testing.T, reg *signInRegister) {
	pages := map[string][]string{
		"declarant": {"/declarant", "/trust", "/declarant/certificates", "/services"},
		"operator":  {"/operator", "/trust", "/operator/surveillance", "/services"},
		"admin":     {"/admin/accounts", "/trust", "/admin/audit", "/services"},
	}
	for _, role := range []string{"declarant", "operator", "admin"} {
		remote := freshRemote()
		for i := 0; i < pageViews; i++ {
			page := pages[role][i%len(pages[role])]
			req := reg.NewRequest(role, http.MethodGet, page, nil)
			req.RemoteAddr = remote
			if rec := reg.Serve(req); rec.Code != http.StatusOK {
				t.Fatalf("%s, page view %d of %d (%s) from one address: HTTP %d, want 200: a signed-in user must not be locked out by the limits", role, i+1, pageViews, page, rec.Code)
			}
		}
	}
}

// A junk credential is what the limit on refused credentials counts: once an address has sent 30
// of them in a minute, the next request that carries a credential is answered 429 before the
// credential is looked up.
func groupLimits_RefusedCredentialsAreLimitedPerAddress(t *testing.T, reg *signInRegister) {
	remote := "198.51.100.210:5000"
	var codes []int
	for i := 0; i < 32; i++ {
		req := reg.NewRequest("junk-cookie", http.MethodGet, "/declarant", nil)
		req.RemoteAddr = remote
		codes = append(codes, reg.Serve(req).Code)
	}
	for i := 0; i < 30; i++ {
		if codes[i] != http.StatusSeeOther {
			t.Fatalf("junk credential %d: HTTP %d, want 303 to the sign-in page (the limit must not act before its bound): %v", i+1, codes[i], codes)
		}
	}
	if codes[30] != http.StatusTooManyRequests {
		t.Errorf("junk credential 31: HTTP %d, want 429: refused credentials are no longer limited per address", codes[30])
	}
	// A valid session from another address is not affected.
	if rec := reg.Do("declarant", http.MethodGet, "/declarant", nil); rec.Code != http.StatusOK {
		t.Errorf("a valid session from another address: HTTP %d, want 200", rec.Code)
	}
}

// The sign-in routes (/oidc/...) have a limit of their own (30 a minute): it is not the public
// limit. An address that has used up one is not refused by the other.
func groupLimits_SignInRoutesHaveTheirOwnLimit(t *testing.T, reg *signInRegister) {
	signIn := func(remote string) *http.Response {
		req := reg.NewRequest("anonymous", http.MethodGet, "/oidc/unknown/login", nil)
		req.RemoteAddr = remote
		return reg.Serve(req).Result()
	}
	a := "198.51.100.220:5000"
	for i := 1; i <= 30; i++ {
		if resp := signIn(a); resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("sign-in request %d: 429, want it before no more than 30 a minute", i)
		}
	}
	resp := signIn(a)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("sign-in request 31: HTTP %d (Retry-After %q), want 429 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	// The same address still reads the public pages: the public limit is another counter.
	if code := publicRequest(reg, a, "/cookies"); code != http.StatusOK {
		t.Errorf("a public page from an address over the sign-in limit: HTTP %d, want 200", code)
	}
	// And the other way round: an address over the public limit still reaches the sign-in routes.
	b := "198.51.100.221:5000"
	for i := 0; i < 125; i++ {
		publicRequest(reg, b, "/cookies")
	}
	if code := publicRequest(reg, b, "/cookies"); code != http.StatusTooManyRequests {
		t.Fatalf("setup: the public limit did not close (HTTP %d)", code)
	}
	if resp := signIn(b); resp.StatusCode == http.StatusTooManyRequests {
		t.Errorf("a sign-in route from an address over the public limit: 429, want the sign-in limit to count on its own")
	}
}

// A signed-in user who clicks through the portal for a long time from one address (an office is
// one address) is never refused: every page view brings its static files, which carry the session
// cookie too, and none of it counts as a refused credential, in both modes.
func groupLimits_SignedInWalkWithFilesFromOneAddressIsNeverRefused(t *testing.T, reg *signInRegister) {
	for _, role := range []string{"declarant", "operator"} {
		page := map[string]string{"declarant": "/declarant", "operator": "/operator"}[role]
		remote := freshRemote()
		for i := 1; i <= pageViews; i++ {
			req := reg.NewRequest(role, http.MethodGet, page, nil)
			req.RemoteAddr = remote
			rec := reg.Serve(req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s, page view %d of %d: HTTP %d, want 200", role, i, pageViews, rec.Code)
			}
			files := filesOf(rec.Body.String())
			if len(files) == 0 {
				t.Fatalf("%s: the page refers to no static file: the walk cannot see its files", role)
			}
			for _, file := range files {
				freq := reg.NewRequest(role, http.MethodGet, file, nil)
				freq.RemoteAddr = remote
				if code := reg.Serve(freq).Code; code != http.StatusOK {
					t.Fatalf("%s, page view %d of %d, file %s: HTTP %d, want 200: the files of a page must not use up a limit", role, i, pageViews, file, code)
				}
			}
		}
	}
}

// A junk bearer token is a refused credential like a junk cookie: from the 31st in a minute the
// address is answered 429, on a route that is not a static file.
func groupLimits_JunkBearerTokensAreLimitedPerAddress(t *testing.T, reg *signInRegister) {
	remote := "198.51.100.230:5000"
	var codes []int
	for i := 0; i < 32; i++ {
		req := reg.NewRequest("anonymous", http.MethodGet, "/api/requests", nil)
		req.Header.Set("Authorization", "Bearer not-a-valid-token-"+strconv.Itoa(i))
		req.RemoteAddr = remote
		codes = append(codes, reg.Serve(req).Code)
	}
	for i := 0; i < 30; i++ {
		if codes[i] == http.StatusTooManyRequests {
			t.Fatalf("junk bearer token %d: 429 before the bound of 30: %v", i+1, codes)
		}
	}
	if codes[30] != http.StatusTooManyRequests {
		t.Errorf("junk bearer token 31: HTTP %d, want 429: %v", codes[30], codes)
	}
}

// A browser that hits a rate limit gets the themed error page, with Retry-After, whichever limit
// it is (public routes, refused credentials, sign-in routes); a caller of the API keeps the plain
// text.
func groupLimits_ABrowserThatIsRefusedByALimitGetsThePage(t *testing.T, reg *signInRegister) {
	check := func(what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s: HTTP %d, want 429", what, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("%s: Content-Type %q, want the themed page (text/html)", what, ct)
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Errorf("%s: no Retry-After", what)
		}
		if !strings.Contains(rec.Body.String(), "<html") {
			t.Errorf("%s: the body is not a page: %.80q", what, rec.Body.String())
		}
	}
	browser := func(req *http.Request, remote string) *httptest.ResponseRecorder {
		req.RemoteAddr = remote
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		return reg.Serve(req)
	}
	// Public routes.
	remote := freshRemote()
	for i := 0; i < 121; i++ {
		req := reg.NewRequest("anonymous", http.MethodGet, "/cookies", nil)
		req.RemoteAddr = remote
		reg.Serve(req)
	}
	check("public limit", browser(reg.NewRequest("anonymous", http.MethodGet, "/cookies", nil), remote))
	// Refused credentials.
	remote = freshRemote()
	for i := 0; i < 31; i++ {
		req := reg.NewRequest("junk-cookie", http.MethodGet, "/declarant", nil)
		req.RemoteAddr = remote
		reg.Serve(req)
	}
	check("refused credentials", browser(reg.NewRequest("junk-cookie", http.MethodGet, "/declarant", nil), remote))
	// Sign-in routes.
	remote = freshRemote()
	for i := 0; i < 31; i++ {
		req := reg.NewRequest("anonymous", http.MethodGet, "/oidc/unknown/login", nil)
		req.RemoteAddr = remote
		reg.Serve(req)
	}
	check("sign-in limit", browser(reg.NewRequest("anonymous", http.MethodGet, "/oidc/unknown/login", nil), remote))
	// The API keeps plain text.
	req := reg.NewRequest("anonymous", http.MethodGet, "/wrp", nil)
	req.RemoteAddr = remote
	_ = req
	apiRemote := freshRemote()
	for i := 0; i < 121; i++ {
		r := reg.NewRequest("anonymous", http.MethodGet, "/wrp", nil)
		r.RemoteAddr = apiRemote
		reg.Serve(r)
	}
	r := reg.NewRequest("anonymous", http.MethodGet, "/wrp", nil)
	r.RemoteAddr = apiRemote
	rec := reg.Serve(r)
	if rec.Code != http.StatusTooManyRequests || strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Errorf("an API caller refused by the limit: HTTP %d, Content-Type %q, want 429 in plain text", rec.Code, rec.Header().Get("Content-Type"))
	}
}

// An upload slot is not taken by a request that is refused anyway, one account holds at most one
// slot, and the refusal of a browser is the themed page with Retry-After.
func groupLimits_UploadSlotsAreNotTakenByRequestsRefusedAnyway(t *testing.T, reg *signInRegister) {
	d := reg.Role("declarant")
	hold := make(chan struct{})
	var running sync.WaitGroup
	// Two slow uploads: whatever the share of one account is (one or two slots), it is used up.
	for i := 0; i < 2; i++ {
		pr, pw := io.Pipe()
		go func() { <-hold; _ = pw.Close() }()
		slow := multipartRequest(http.MethodPost, "/declarant/new-request", pr, 1000)
		slow.RemoteAddr = freshRemote()
		slow.AddCookie(d.cookie)
		slow.Header.Set("X-CSRF-Token", d.csrf)
		running.Add(1)
		go func() { defer running.Done(); reg.Serve(slow) }()
	}
	defer func() { close(hold); running.Wait() }()
	time.Sleep(200 * time.Millisecond)

	attempt := func(what string, mutate func(*http.Request)) *httptest.ResponseRecorder {
		req := multipartRequest(http.MethodPost, "/declarant/new-request", bytes.NewReader(wellFormedForm("x")), 0)
		req.ContentLength = -1
		req.RemoteAddr = freshRemote()
		req.AddCookie(d.cookie)
		req.Header.Set("Accept", "text/html")
		mutate(req)
		return reg.Serve(req)
	}
	// The slot of the account is taken. Let the first request reach it.
	var rec *httptest.ResponseRecorder
	for i := 0; i < 200; i++ {
		rec = attempt("valid", func(r *http.Request) { r.Header.Set("X-CSRF-Token", d.csrf) })
		if rec.Code == http.StatusTooManyRequests {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a second upload of the same account while the first is in progress: HTTP %d, want 429", rec.Code)
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || rec.Header().Get("Retry-After") == "" {
		t.Errorf("slot refusal for a browser: Content-Type %q, Retry-After %q, want the themed page and Retry-After", rec.Header().Get("Content-Type"), rec.Header().Get("Retry-After"))
	}
	// Requests that are refused anyway are answered for what they are, not 429.
	if rec := attempt("wrong header token", func(r *http.Request) { r.Header.Set("X-CSRF-Token", "wrong") }); rec.Code != http.StatusForbidden {
		t.Errorf("wrong CSRF header while the slot is taken: HTTP %d, want 403 (no slot is taken to refuse it)", rec.Code)
	}
	if rec := attempt("no token", func(r *http.Request) {}); rec.Code != http.StatusForbidden {
		t.Errorf("no CSRF token while the slot is taken: HTTP %d, want 403", rec.Code)
	}
	if rec := attempt("wrong form token", func(r *http.Request) {
		r.Body = io.NopCloser(bytes.NewReader(wellFormedForm("wrong")))
	}); rec.Code != http.StatusForbidden {
		t.Errorf("wrong CSRF form field while the slot is taken: HTTP %d, want 403", rec.Code)
	}
	// A valid token in the first field of the form is accepted for the slot (it is refused for
	// the slot only because it is taken).
	if rec := attempt("valid form token", func(r *http.Request) {
		r.Body = io.NopCloser(bytes.NewReader(wellFormedForm(d.csrf)))
	}); rec.Code != http.StatusTooManyRequests {
		t.Errorf("valid form token while the slot is taken: HTTP %d, want 429", rec.Code)
	}
	// Another account is not concerned.
	o := reg.Role("other-declarant")
	req := multipartRequest(http.MethodPost, "/declarant/new-request", bytes.NewReader(wellFormedForm(o.csrf)), 0)
	req.ContentLength = -1
	req.RemoteAddr = freshRemote()
	req.AddCookie(o.cookie)
	if rec := reg.Serve(req); rec.Code == http.StatusTooManyRequests || rec.Code == http.StatusServiceUnavailable {
		t.Errorf("another account while the first holds its slot: HTTP %d, want it served", rec.Code)
	}
}

// wellFormedForm is a small multipart form (boundary xyz) whose first field is the CSRF token.
func wellFormedForm(token string) []byte {
	return []byte("--xyz\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n" + token + "\r\n" +
		"--xyz\r\nContent-Disposition: form-data; name=\"legal_name\"\r\n\r\nx\r\n--xyz--\r\n")
}

// Someone who sends junk credentials from an office address does not lock out the colleagues who
// are signed in and were seen from that address a moment ago: their session is still looked up
// and served. A session never seen from the address, and any junk credential, is still refused
// once the address has used up its refused credentials.
func groupLimits_JunkCredentialsDoNotLockOutSignedInColleagues(t *testing.T, reg *signInRegister) {
	remote := freshRemote()
	get := func(role, path string) int {
		req := reg.NewRequest(role, http.MethodGet, path, nil)
		req.RemoteAddr = remote
		return reg.Serve(req).Code
	}
	if code := get("declarant", "/declarant"); code != http.StatusOK {
		t.Fatalf("the colleague's first page: HTTP %d, want 200", code)
	}
	var junk []int
	for i := 0; i < 40; i++ {
		junk = append(junk, get("junk-cookie", "/declarant"))
	}
	if junk[39] != http.StatusTooManyRequests {
		t.Fatalf("setup: the address is not locked after 40 junk cookies: %v", junk)
	}
	for i := 0; i < 3; i++ {
		if code := get("declarant", "/declarant"); code != http.StatusOK {
			t.Errorf("a signed-in colleague, request %d after the junk: HTTP %d, want 200 (an office is locked out by one caller)", i+1, code)
		}
	}
	// What is still refused: another junk cookie, a session that was never seen from the address.
	if code := get("junk-cookie", "/declarant"); code != http.StatusTooManyRequests {
		t.Errorf("a junk cookie from the locked address: HTTP %d, want 429", code)
	}
	if code := get("operator", "/operator"); code != http.StatusTooManyRequests {
		t.Errorf("a session never seen from the locked address: HTTP %d, want 429 (the limiter stays closed to what it has not seen)", code)
	}
}
