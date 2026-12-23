// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func clientIPFrom(t *testing.T, peer string, xff ...string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = peer
	for _, v := range xff {
		req.Header.Add("X-Forwarded-For", v)
	}
	return ClientIP(req)
}

func setRanges(t *testing.T, list ...string) {
	t.Helper()
	ranges, err := ParseProxyRanges(list)
	if err != nil {
		t.Fatal(err)
	}
	SetTrustedProxyRanges(ranges)
	t.Cleanup(func() { SetTrustedProxyRanges(nil) })
}

// By default only loopback and private peers are believed; a proxy in the carrier-grade NAT or
// link-local range is listed explicitly, and then the private range is no longer trusted unless
// it is listed too.
func TestClientIP_TrustedProxyRanges(t *testing.T) {
	if got := clientIPFrom(t, "100.64.0.7:1", "198.51.100.4"); got != "100.64.0.7" {
		t.Fatalf("default: a carrier-grade NAT peer is not trusted, got %s", got)
	}
	if got := clientIPFrom(t, "10.0.0.1:1", "198.51.100.4"); got != "198.51.100.4" {
		t.Fatalf("default: a private peer is trusted, got %s", got)
	}

	setRanges(t, "100.64.0.0/10", "169.254.0.0/16", "fd00::/8")
	for _, peer := range []string{"100.64.0.7:1", "169.254.1.1:1", "[fd00::5]:1"} {
		if got := clientIPFrom(t, peer, "198.51.100.4"); got != "198.51.100.4" {
			t.Errorf("peer %s listed: got %s", peer, got)
		}
	}
	if got := clientIPFrom(t, "10.0.0.1:1", "198.51.100.4"); got != "10.0.0.1" {
		t.Errorf("a peer outside the list is not trusted, got %s", got)
	}
	if got := clientIPFrom(t, "203.0.113.9:1", "198.51.100.4"); got != "203.0.113.9" {
		t.Errorf("a public peer is never trusted, got %s", got)
	}
}

func TestParseProxyRanges(t *testing.T) {
	got, err := ParseProxyRanges([]string{" 100.64.0.0/10 ", "", "192.0.2.1", "2001:db8::/32"})
	if err != nil || len(got) != 3 {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := ParseProxyRanges([]string{"not-a-network"}); err == nil {
		t.Fatal("an unreadable entry must be refused")
	}
}

// A value the trusted proxy wrote that is not an address ("unknown", an empty element) is never
// replaced by one further to the left, which the caller may have written: the address of the
// connection is used.
func TestClientIP_UnreadableElementFallsBackToThePeer(t *testing.T) {
	for _, xff := range []string{"unknown", "198.51.100.4, unknown", "198.51.100.4,", "198.51.100.4, _hidden", "198.51.100.4, "} {
		if got := clientIPFrom(t, "10.0.0.1:1", xff); got != "10.0.0.1" {
			t.Errorf("X-Forwarded-For %q: got %s, want the peer", xff, got)
		}
	}
	if got := clientIPFrom(t, "10.0.0.1:1", "unknown, 198.51.100.4"); got != "198.51.100.4" {
		t.Errorf("a readable last element is used, got %s", got)
	}
}
