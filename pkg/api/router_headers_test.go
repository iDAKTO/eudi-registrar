// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequestIsHTTPS(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		tls        bool
		proto      string
		want       bool
	}{
		{"TLS connection", "203.0.113.9:4000", true, "", true},
		{"plain connection from the internet", "203.0.113.9:4000", false, "", false},
		{"forwarded proto from the internet is not believed", "203.0.113.9:4000", false, "https", false},
		{"forwarded https from a loopback proxy", "127.0.0.1:5000", false, "https", true},
		{"forwarded https from a private proxy", "10.1.2.3:5000", false, "https", true},
		{"forwarded http from a proxy", "10.1.2.3:5000", false, "http", false},
		{"only the last value counts: https then http", "10.1.2.3:5000", false, "https, http", false},
		{"only the last value counts: http then https", "10.1.2.3:5000", false, "http, https", true},
		{"upper case", "[::1]:5000", false, "HTTPS", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.tls {
				req.TLS = &tls.ConnectionState{}
			}
			if tc.proto != "" {
				req.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			if got := requestIsHTTPS(req); got != tc.want {
				t.Errorf("requestIsHTTPS = %v, want %v", got, tc.want)
			}
		})
	}
}

// HSTS follows the request, not only the configured public URL; responses made on
// behalf of a user are not cacheable whichever credential the request carries.
func TestWithSecurityHeaders_HSTSFollowsTheRequestAndNoStoreFollowsTheUser(t *testing.T) {
	plain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	serve := func(publicHTTPS bool, mutate func(*http.Request), path string) http.Header {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if mutate != nil {
			mutate(req)
		}
		rec := httptest.NewRecorder()
		withSecurityHeaders(publicHTTPS, plain).ServeHTTP(rec, req)
		return rec.Result().Header
	}
	const hsts = "max-age=31536000; includeSubDomains"

	// The public URL is configured as http (or not at all), the request is https.
	if got := serve(false, func(r *http.Request) { r.TLS = &tls.ConnectionState{} }, "/").Get("Strict-Transport-Security"); got != hsts {
		t.Errorf("HSTS on a TLS request = %q", got)
	}
	if got := serve(false, func(r *http.Request) {
		r.RemoteAddr = "10.0.0.5:1234"
		r.Header.Set("X-Forwarded-Proto", "https")
	}, "/").Get("Strict-Transport-Security"); got != hsts {
		t.Errorf("HSTS behind a trusted proxy = %q", got)
	}
	if got := serve(false, func(r *http.Request) {
		r.RemoteAddr = "198.51.100.7:1234"
		r.Header.Set("X-Forwarded-Proto", "https")
	}, "/").Get("Strict-Transport-Security"); got != "" {
		t.Errorf("HSTS from a forwarded header of an untrusted peer = %q", got)
	}
	if got := serve(true, nil, "/").Get("Strict-Transport-Security"); got != hsts {
		t.Errorf("HSTS with an https public URL = %q", got)
	}

	// no-store: any session cookie, a bearer token, or an authenticated area.
	for name, mutate := range map[string]func(*http.Request){
		"session_token":          func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "session_token", Value: "v"}) },
		"eudi_registrar_session": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: "v"}) },
		"bearer token":           func(r *http.Request) { r.Header.Set("Authorization", "Bearer rk_x") },
	} {
		if got := serve(false, mutate, "/services").Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", name, got)
		}
	}
	for _, path := range []string{"/declarant", "/declarant/certificates", "/operator/requests/req-1", "/admin/audit", "/api/requests/req-1/mandate", "/api/catalog/validate", "/api/v1/ui/identifier-check"} {
		if got := serve(false, nil, path).Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s without credentials: Cache-Control = %q, want no-store", path, got)
		}
	}
	for _, path := range []string{"/", "/services", "/wrp/FR-SIREN-1", "/declarants"} {
		if got := serve(false, nil, path).Get("Cache-Control"); got != "" {
			t.Errorf("public %s: Cache-Control = %q, want none", path, got)
		}
	}
}
