// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package catalogclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGetAttestationClaims_RejectsInvalidDoctype(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	c, err := NewClient(Config{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, dt := range []string{"", ".", "..", "../admin", "a/b", "a?b=c", "a#b", "a b", "a%2fb", "é", "a\nb", strings.Repeat("a", 129)} {
		if _, err := c.GetAttestationClaims(context.Background(), dt); !errors.Is(err, ErrInvalidDoctype) {
			t.Errorf("doctype %q: err = %v, want ErrInvalidDoctype", dt, err)
		}
	}
	if hits != 0 {
		t.Fatalf("%d request(s) reached the catalogue", hits)
	}
}

func TestGetAttestationClaims_AcceptsRealDoctypes(t *testing.T) {
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.EscapedPath()
		_, _ = w.Write([]byte(`{"doctype":"x"}`))
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL})
	for _, dt := range []string{"eu.europa.ec.eudi.pid.1", "urn:eudi:pid:1", "org.iso.18013.5.1.mDL", "a_b-c+d", strings.Repeat("a", 128)} {
		if _, err := c.GetAttestationClaims(context.Background(), dt); err != nil {
			t.Errorf("doctype %q rejected: %v", dt, err)
		}
		if !strings.HasPrefix(path, "/api/v1/catalog/attestations/") || !strings.HasSuffix(path, "/claims") {
			t.Errorf("unexpected path %q", path)
		}
	}
}

func TestDoGet_ResponseBodyIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxResponseBytes+10)))
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL})
	if _, err := c.GetVersion(context.Background()); err == nil {
		t.Fatal("expected an error for an oversized response")
	}
}

func TestCache_IsBounded(t *testing.T) {
	c, _ := NewClient(Config{BaseURL: "http://catalogue.invalid"})
	for i := 0; i < maxCacheEntries+50; i++ {
		c.store(fmt.Sprintf("u%d", i), "etag", []byte("b"))
	}
	if len(c.etags) != maxCacheEntries || len(c.cache) != maxCacheEntries || len(c.order) != maxCacheEntries {
		t.Fatalf("cache sizes: etags=%d cache=%d order=%d", len(c.etags), len(c.cache), len(c.order))
	}
	if _, ok := c.etags["u0"]; ok {
		t.Error("oldest entry was not dropped")
	}
	if _, ok := c.etags[fmt.Sprintf("u%d", maxCacheEntries+49)]; !ok {
		t.Error("newest entry missing")
	}
}

// The catalogue client refuses HTTP redirects.
func TestClientRefusesRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{}")) }))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirector.Close()
	c, err := NewClient(Config{BaseURL: redirector.URL})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.httpClient.Get(redirector.URL + "/api/v1/catalog/doctypes")
	if err == nil {
		resp.Body.Close()
		t.Fatal("the redirect was followed")
	}
}
