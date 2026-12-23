// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"net/http/httptest"
	"testing"
)

// With N trusted proxy hops the client is the Nth value from the right of X-Forwarded-For;
// the header is read only from a private or loopback peer.
func TestClientIP_TrustedProxyHops(t *testing.T) {
	t.Cleanup(func() { SetTrustedProxyHops(1) })
	cases := []struct {
		name string
		hops int
		peer string
		xff  string
		want string
	}{
		{"one hop, default", 1, "10.0.0.5:1", "1.1.1.1, 198.51.100.7", "198.51.100.7"},
		{"two hops: load balancer then ingress", 2, "10.0.0.5:1", "203.0.113.20, 198.51.100.7", "203.0.113.20"},
		{"two hops, a forged first value stays to the left", 2, "10.0.0.5:1", "6.6.6.6, 203.0.113.20, 198.51.100.7", "203.0.113.20"},
		{"two hops but one value: the connection", 2, "10.0.0.5:1", "198.51.100.7", "10.0.0.5"},
		{"no trusted proxy", 0, "10.0.0.5:1", "198.51.100.7", "10.0.0.5"},
		{"public peer: the header is ignored", 2, "203.0.113.9:1", "198.51.100.7, 198.51.100.8", "203.0.113.9"},
		{"a value that is not an address", 1, "10.0.0.5:1", "198.51.100.7, garbage", "10.0.0.5"},
		{"address with a port", 1, "10.0.0.5:1", "1.1.1.1, 198.51.100.7:51234", "198.51.100.7"},
		{"bracketed IPv6 with a port", 1, "10.0.0.5:1", "1.1.1.1, [2001:db8::7]:443", "2001:db8::7"},
		{"bare IPv6", 1, "10.0.0.5:1", "1.1.1.1, 2001:db8::7", "2001:db8::7"},
		{"bracketed IPv6 without a port", 1, "10.0.0.5:1", "[2001:db8::7]", "2001:db8::7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			SetTrustedProxyHops(c.hops)
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = c.peer
			req.Header.Set("X-Forwarded-For", c.xff)
			if got := ClientIP(req); got != c.want {
				t.Fatalf("ClientIP = %q, want %q", got, c.want)
			}
		})
	}
}

// A proxy that adds its own X-Forwarded-For line instead of appending to the caller's one must
// not let the caller choose the address: every line is joined before the header is split.
func TestClientIP_JoinsEveryHeaderLine(t *testing.T) {
	t.Cleanup(func() { SetTrustedProxyHops(1) })
	SetTrustedProxyHops(1)
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.5:1"
	req.Header.Add("X-Forwarded-For", "6.6.6.6")
	req.Header.Add("X-Forwarded-For", "198.51.100.7")
	if got := ClientIP(req); got != "198.51.100.7" {
		t.Fatalf("ClientIP = %q, want the value of the last line", got)
	}
	SetTrustedProxyHops(2)
	if got := ClientIP(req); got != "6.6.6.6" {
		t.Fatalf("two hops: ClientIP = %q, want the first line", got)
	}
}
