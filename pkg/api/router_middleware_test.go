// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
)

// drain reads the whole body and reports 413 when it exceeds the limit.
var drain = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if _, err := io.ReadAll(r.Body); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusOK)
})

func TestWithBodyLimit(t *testing.T) {
	h := withBodyLimit(bodyGate(nil, drain))
	declarant := &model.User{Username: "declarant", Role: model.RoleDeclarant}
	big := func(n int) []byte { return bytes.Repeat([]byte("a"), n) }

	for _, tc := range []struct {
		name        string
		contentType string
		path        string // default /wrp
		size        int
		chunked     bool // unknown Content-Length: the limit is enforced while reading
		want        int
	}{
		{"JSON just under 1 MB", "application/json", "", 1<<20 - 10, false, http.StatusOK},
		{"oversized JSON is refused", "application/json", "", 2 << 20, false, http.StatusRequestEntityTooLarge},
		{"oversized JSON without Content-Length is refused", "application/json", "", 2 << 20, true, http.StatusRequestEntityTooLarge},
		{"oversized URL-encoded form is refused", "application/x-www-form-urlencoded", "", 2 << 20, true, http.StatusRequestEntityTooLarge},
		{"multipart on another route has the small limit", "multipart/form-data; boundary=xyz", "", 2 << 20, false, http.StatusRequestEntityTooLarge},
		{"multipart on another route has the small limit without Content-Length", "multipart/form-data; boundary=xyz", "/declarant/domains", 2 << 20, true, http.StatusRequestEntityTooLarge},
		{"10 MB multipart upload is accepted on the registration form", "multipart/form-data; boundary=xyz", "/declarant/new-request", 10 << 20, false, http.StatusOK},
		{"10 MB multipart upload without Content-Length is accepted on the registration form", "multipart/form-data; boundary=xyz", "/declarant/new-request", 10 << 20, true, http.StatusOK},
		{"oversized multipart is refused", "multipart/form-data; boundary=xyz", "/declarant/new-request", 13 << 20, false, http.StatusRequestEntityTooLarge},
		{"oversized multipart without Content-Length is refused", "multipart/form-data; boundary=xyz", "/declarant/new-request", 13 << 20, true, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			if path == "" {
				path = "/wrp"
			}
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(big(tc.size)))
			req = req.WithContext(auth.WithSession(req.Context(), declarant, "session"))
			req.Header.Set("Content-Type", tc.contentType)
			if tc.chunked {
				req.ContentLength = -1
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}

	t.Run("requests without a body pass", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/wrp", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
	})
}

func TestWithSecurityHeaders_HSTSAndNoStore(t *testing.T) {
	plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	cached := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = w.Write([]byte("ok"))
	})
	do := func(hsts bool, next http.Handler, cookie string) http.Header {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: cookie, Value: "v"})
		}
		rec := httptest.NewRecorder()
		withSecurityHeaders(hsts, next).ServeHTTP(rec, req)
		return rec.Result().Header
	}

	if got := do(true, plain, "").Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Errorf("HSTS with an https public URL = %q", got)
	}
	if got := do(false, plain, "").Get("Strict-Transport-Security"); got != "" {
		t.Errorf("no HSTS expected for an http public URL, got %q", got)
	}
	if got := do(true, plain, "").Get("Cache-Control"); got != "" {
		t.Errorf("anonymous response must keep its own caching, got %q", got)
	}
	for _, c := range []string{"eudi_registrar_session", "session_token"} {
		if got := do(false, plain, c).Get("Cache-Control"); got != "no-store" {
			t.Errorf("cookie %s: Cache-Control = %q, want no-store", c, got)
		}
	}
	if got := do(false, cached, "session_token").Get("Cache-Control"); got != "public, max-age=60" {
		t.Errorf("a Cache-Control set by the handler must be kept, got %q", got)
	}
	if got := do(true, plain, "").Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'self'") {
		t.Errorf("CSP must still be set, got %q", got)
	}
}

func TestWithLogging_NoQueryNoSilent(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(io.Discard)
	h := withLogging(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	for _, target := range []string{"/oidc/x/callback?code=SECRETCODE&state=s", "/wrp?silent=1", "/wrp?silent"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, target, nil))
	}
	out := buf.String()
	if strings.Contains(out, "SECRETCODE") || strings.Contains(out, "state=") || strings.Contains(out, "?") {
		t.Errorf("the query string must never be logged:\n%s", out)
	}
	if n := strings.Count(out, "[API]"); n != 3 {
		t.Errorf("?silent must not suppress the log line: %d lines logged, want 3\n%s", n, out)
	}

	buf.Reset()
	for _, p := range []string{"/healthz", "/readyz", "/favicon.ico"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
	}
	if buf.Len() != 0 {
		t.Errorf("probes and favicon are kept out of the log by path, got:\n%s", buf.String())
	}
}
