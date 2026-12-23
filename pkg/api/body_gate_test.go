// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// countingBody is a request body of a given size that counts how much of it was read. When it
// is built by newMultipartBody it is a well-formed multipart form (boundary xyz) whose last part
// is a file of the given size, so that a server that parses it must read it to the end.
type countingBody struct {
	head, tail []byte
	left       int
	read       atomic.Int64
}

func newMultipartBody(size int) *countingBody {
	head := []byte("--xyz\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\nx\r\n" +
		"--xyz\r\nContent-Disposition: form-data; name=\"mandate_file\"; filename=\"m.pdf\"\r\n\r\n")
	tail := []byte("\r\n--xyz--\r\n")
	return &countingBody{head: head, tail: tail, left: size - len(head) - len(tail)}
}

func (c *countingBody) Read(p []byte) (int, error) {
	if len(c.head) > 0 {
		n := copy(p, c.head)
		c.head = c.head[n:]
		c.read.Add(int64(n))
		return n, nil
	}
	if c.left > 0 {
		n := min(len(p), c.left)
		for i := 0; i < n; i++ {
			p[i] = 'a'
		}
		c.left -= n
		c.read.Add(int64(n))
		return n, nil
	}
	if len(c.tail) > 0 {
		n := copy(p, c.tail)
		c.tail = c.tail[n:]
		c.read.Add(int64(n))
		return n, nil
	}
	return 0, io.EOF
}

func (c *countingBody) Close() error { return nil }

func bodyGateRouter(t *testing.T) (http.Handler, *auth.Service, repository.Repository) {
	t.Helper()
	repo, _ := seedTempDataDir(t, false)
	authSvc := auth.NewService(repo, hardeningSecret)
	uiHandler, err := ui.NewUIHandler(repo, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatal(err)
	}
	uiHandler.SetAuthService(authSvc)
	return api.NewRouter(api.NewAPIHandler(repo, nil, "http://localhost:8080"), authSvc, uiHandler), authSvc, repo
}

func multipartRequest(method, path string, body io.Reader, size int) *http.Request {
	req := httptest.NewRequest(method, path, body)
	req.Header.Set("Content-Type", "multipart/form-data; boundary=xyz")
	req.ContentLength = int64(size)
	return req
}

// A caller without a valid session who posts a large multipart body to a route of the signed-in
// areas is answered without the body being read: the server does not hold the body in memory.
func TestBodyGate_AnonymousBodyIsNotRead(t *testing.T) {
	router, _, _ := bodyGateRouter(t)
	const size = 11 << 20
	routes := []string{
		"/declarant/new-request", "/declarant/domains", "/declarant/requests/x/respond",
		"/operator/requests/x/decision", "/operator/wrp/x/domains", "/admin/accounts/invite",
		"/admin/audit/verify", "/api/catalog/validate", "/api/requests/x/decision",
	}
	decorations := map[string]func(*http.Request){
		"no credential":       func(*http.Request) {},
		"junk session cookie": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "session_token", Value: "junk"}) },
		"junk OIDC cookie":    func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: "junk"}) },
		"junk form token":     func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "aaaa"}) },
	}
	for _, path := range routes {
		for name, decorate := range decorations {
			body := newMultipartBody(size)
			req := multipartRequest(http.MethodPost, path, body, size)
			decorate(req)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if got := body.read.Load(); got > 64<<10 {
				t.Errorf("%s, %s: the server read %d bytes of an anonymous body", path, name, got)
			}
			if rec.Code == http.StatusOK || rec.Code >= 500 {
				t.Errorf("%s, %s: HTTP %d", path, name, rec.Code)
			}
		}
	}
}

// Many anonymous connections that each hold a large multipart body do not make the server
// allocate memory in proportion to the bodies.
func TestBodyGate_ManyAnonymousUploadsAllocateLittle(t *testing.T) {
	router, _, _ := bodyGateRouter(t)
	const size, conns = 11 << 20, 30
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var wg sync.WaitGroup
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := newMultipartBody(size)
			req := multipartRequest(http.MethodPost, "/declarant/new-request", body, size)
			req.RemoteAddr = "203.0.113.7:1234"
			router.ServeHTTP(httptest.NewRecorder(), req)
		}()
	}
	wg.Wait()
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 16<<20 {
		t.Fatalf("%d anonymous uploads of %d bytes made the server allocate %d bytes", conns, size, allocated)
	}
}

// A signed-in operator or administrator does not file requests: their multipart body has the small
// limit. A signed-in declarant's body may be as large as the mandate file.
func TestBodyGate_LargeBodyOnlyForADeclarant(t *testing.T) {
	router, authSvc, _ := bodyGateRouter(t)
	post := func(user string, size int) (*httptest.ResponseRecorder, int64) {
		tok, _, err := authSvc.Authenticate(user)
		if err != nil {
			t.Fatal(err)
		}
		body := newMultipartBody(size)
		req := multipartRequest(http.MethodPost, "/declarant/new-request", body, size)
		req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
		req.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(tok))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec, body.read.Load()
	}
	if _, read := post("claire", 11<<20); read > 2<<20 {
		t.Errorf("an operator's multipart body was read for %d bytes", read)
	}
	if rec, _ := post("alice", 13<<20); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body over the large limit: HTTP %d, want 413", rec.Code)
	}

	// A real form with a 5 MB file is read to the end.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	tok, _, _ := authSvc.Authenticate("alice")
	_ = mw.WriteField("csrf_token", authSvc.GenerateCSRFToken(tok))
	fw, _ := mw.CreateFormFile("mandate_file", "mandate.pdf")
	_, _ = fw.Write(bytes.Repeat([]byte("a"), 5<<20))
	_ = mw.Close()
	counted := &readCounter{r: bytes.NewReader(buf.Bytes())}
	req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", counted)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.ContentLength = int64(buf.Len())
	req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code == http.StatusRequestEntityTooLarge || rec.Code == http.StatusForbidden || counted.n.Load() < int64(buf.Len()) {
		t.Errorf("a declarant's 5 MB form: HTTP %d, read %d of %d bytes", rec.Code, counted.n.Load(), buf.Len())
	}
}

type readCounter struct {
	r io.Reader
	n atomic.Int64
}

func (c *readCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// Other routes get the small limit whatever the content type says.
func TestBodyGate_MultipartOnOtherRoutesHasTheSmallLimit(t *testing.T) {
	router, authSvc, _ := bodyGateRouter(t)
	tok, _, _ := authSvc.Authenticate("alice")
	body := newMultipartBody(8 << 20)
	req := multipartRequest(http.MethodPost, "/declarant/domains", body, 8<<20)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
	req.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(tok))
	router.ServeHTTP(httptest.NewRecorder(), req)
	if read := body.read.Load(); read > 2<<20 {
		t.Fatalf("read %d bytes of a multipart body on a route that takes no file", read)
	}
}

// The JSON API reads nothing from a caller without a valid credential.
func TestBodyGate_JSONAPIAnonymousBodyIsNotRead(t *testing.T) {
	router, _, _ := bodyGateRouter(t)
	for _, auth := range []string{"", "Bearer rk_junk", "Bearer junk"} {
		for _, path := range []string{"/wrp", "/api/requests/x/decision"} {
			body := &countingBody{left: 900 << 10}
			req := httptest.NewRequest(http.MethodPost, path, body)
			req.Header.Set("Content-Type", "application/json")
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if got := body.read.Load(); got > 64<<10 {
				t.Errorf("%s with %q: read %d bytes", path, auth, got)
			}
			if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
				t.Errorf("%s with %q: HTTP %d", path, auth, rec.Code)
			}
		}
	}
}

// The CSRF token is read from the header first: a valid header needs no form read, and a valid
// signed-in multipart form still carries the token in a field.
func TestBodyGate_CSRFTokenFromHeaderOrForm(t *testing.T) {
	router, authSvc, _ := bodyGateRouter(t)
	tok, _, _ := authSvc.Authenticate("alice")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("csrf_token", authSvc.GenerateCSRFToken(tok))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/declarant/domains", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("a valid token in the form field was refused: %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/declarant/domains", &bytes.Buffer{})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
	req.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(tok))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden {
		t.Fatalf("a valid token in the header was refused: %d", rec.Code)
	}
}

// Uploads in progress are bounded per account (one) and in total, with a Retry-After header. The
// probe carries a valid token: a request without one takes no slot and is refused as a 403.
func TestBodyGate_BoundsUploadsInProgress(t *testing.T) {
	router, authSvc, _ := bodyGateRouter(t)
	tok, _, _ := authSvc.Authenticate("alice")
	release := make(chan struct{})
	var started sync.WaitGroup
	slow := func() *http.Request {
		pr, pw := io.Pipe()
		go func() { <-release; _ = pw.Close() }()
		req := multipartRequest(http.MethodPost, "/declarant/new-request", pr, 1000)
		req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
		req.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(tok))
		return req
	}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		started.Add(1)
		go func() {
			defer wg.Done()
			started.Done()
			router.ServeHTTP(httptest.NewRecorder(), slow())
		}()
	}
	started.Wait()
	time.Sleep(300 * time.Millisecond)
	// Give the two requests time to take their slots, then ask for a third.
	var rec *httptest.ResponseRecorder
	for i := 0; i < 400; i++ {
		rec = httptest.NewRecorder()
		req := multipartRequest(http.MethodPost, "/declarant/new-request", bytes.NewReader([]byte("x")), 1)
		req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
		// A request with no valid token is refused for that, without taking a slot.
		req.Header.Set("X-CSRF-Token", authSvc.GenerateCSRFToken(tok))
		router.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(release)
	wg.Wait()
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("third upload of one account: HTTP %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}
