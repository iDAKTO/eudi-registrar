// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"bytes"
	"log"
	"os"
	"strings"
	"testing"
)

// An IPv4-mapped prefix is read as the IPv4 prefix it stands for, so it trusts the peers it names;
// a mapped prefix that is too short and a zone are refused.
func TestParseProxyRanges_MappedPrefixAndZone(t *testing.T) {
	setRanges(t, "::ffff:10.0.0.0/104")
	if got := clientIPFrom(t, "10.0.0.1:1", "198.51.100.4"); got != "198.51.100.4" {
		t.Fatalf("a peer in an IPv4-mapped trusted prefix is not trusted: client %s", got)
	}
	if got := clientIPFrom(t, "11.0.0.1:1", "198.51.100.4"); got != "11.0.0.1" {
		t.Fatalf("a peer outside the prefix is trusted: client %s", got)
	}
	// A range that covers every address would make every caller a trusted proxy.
	for _, bad := range []string{"::ffff:0:0/80", "fe80::1%eth0", "fe80::/10%eth0", "0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"} {
		if _, err := ParseProxyRanges([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A forwarding header from a peer that is not a trusted proxy is logged, but not more than once a
// minute whatever the number of requests; the start-up line states the ranges in force.
func TestClientIP_WarnsOnceAboutAnUntrustedForwardingHeader(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	untrustedForwardedLast.Store(0)
	untrustedForwardedSuppressed.Store(0)
	setRanges(t, "192.0.2.0/24")
	for i := 0; i < 500; i++ {
		clientIPFrom(t, "198.51.100.9:1", "203.0.113.5")
	}
	clientIPFrom(t, "192.0.2.1:1", "203.0.113.5") // trusted peer: no warning
	if n := strings.Count(buf.String(), "not a trusted proxy"); n != 1 {
		t.Fatalf("%d warnings for 500 requests, want 1:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "198.51.100.9") || !strings.Contains(buf.String(), "192.0.2.0/24") {
		t.Errorf("the warning names neither the peer nor the ranges: %s", buf.String())
	}
	if got := DescribeTrustedProxies(); !strings.Contains(got, "192.0.2.0/24") {
		t.Errorf("DescribeTrustedProxies = %q", got)
	}
	SetTrustedProxyRanges(nil)
	if got := DescribeTrustedProxies(); !strings.Contains(got, "private") {
		t.Errorf("default: DescribeTrustedProxies = %q", got)
	}
}

// A list whose ranges together cover every address of a family makes every caller a trusted proxy,
// even when no single range does: the halves of the space, thirds, or a range plus many small ones.
func TestParseProxyRanges_RefusesRangesThatTogetherCoverEveryAddress(t *testing.T) {
	for _, bad := range [][]string{
		{"0.0.0.0/1", "128.0.0.0/1"},
		{"::/1", "8000::/1"},
		{"0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1"},
		{"0.0.0.0/1", "128.0.0.0/2", "192.0.0.0/2"},
		{"::ffff:0.0.0.0/97", "::ffff:128.0.0.0/97"},
	} {
		if _, err := ParseProxyRanges(bad); err == nil {
			t.Errorf("%v was accepted: together the ranges cover every address", bad)
		}
	}
	for _, good := range [][]string{
		{"0.0.0.0/1"},
		{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		{"0.0.0.0/1", "128.0.0.0/2"},
		{"::/1", "0.0.0.0/1"}, // two families: neither is covered
		{"2001:db8::/32", "10.0.0.0/8"},
	} {
		if _, err := ParseProxyRanges(good); err != nil {
			t.Errorf("%v was refused: %v", good, err)
		}
	}
}
