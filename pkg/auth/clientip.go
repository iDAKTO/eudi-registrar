// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// trustedProxyHops is the number of reverse proxies in front of the registrar that append to
// X-Forwarded-For (server.trustedProxyHops). One is the layout of a single load balancer or
// ingress; 0 trusts no header.
var trustedProxyHops atomic.Int32

func init() { trustedProxyHops.Store(1) }

// SetTrustedProxyHops sets the number of trusted reverse proxies (see ClientIP). It is called
// once at start-up, from the configuration.
func SetTrustedProxyHops(n int) {
	if n < 0 {
		n = 0
	}
	trustedProxyHops.Store(int32(n))
}

// trustedProxyRanges lists the networks a reverse proxy may connect from (server.trustedProxyRanges).
// When it is empty (the default), the loopback and the private addresses (RFC 1918, IPv6 unique
// local) are trusted.
var trustedProxyRanges atomic.Pointer[[]netip.Prefix]

// ParseProxyRanges parses a list of CIDR ranges or single addresses. An IPv4-mapped IPv6 prefix
// (::ffff:10.0.0.0/104) is read as the IPv4 prefix it stands for, because the peer address is
// compared in its IPv4 form; a mapped prefix shorter than /96 and an address or range with a
// zone ("fe80::1%eth0") are refused.
func ParseProxyRanges(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range list {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "%") {
			return nil, fmt.Errorf("%q: an address with a zone is not accepted", item)
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			if p.Addr().Is4In6() {
				if p.Bits() < 96 {
					return nil, fmt.Errorf("%q: an IPv4-mapped prefix must be at least /96 (write the IPv4 range instead)", item)
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			if p.Bits() == 0 {
				return nil, fmt.Errorf("%q covers every address: a forwarding header would be believed from any caller", item)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address or a CIDR range", item)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	for _, root := range []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)} {
		if coversPrefix(out, root) {
			return nil, fmt.Errorf("the ranges together cover every %s address: a forwarding header would be believed from any caller", map[bool]string{true: "IPv4", false: "IPv6"}[root.Addr().Is4()])
		}
	}
	return out, nil
}

// coversPrefix reports whether the union of the ranges contains every address of the prefix.
func coversPrefix(ranges []netip.Prefix, p netip.Prefix) bool {
	for _, r := range ranges {
		if r.Addr().Is4() == p.Addr().Is4() && r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	if p.Bits() >= p.Addr().BitLen() {
		return false
	}
	// Split the prefix into its two halves: both must be covered.
	left := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	var right netip.Addr
	if p.Addr().Is4() {
		b := p.Addr().As4()
		b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
		right = netip.AddrFrom4(b)
	} else {
		b := p.Addr().As16()
		b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
		right = netip.AddrFrom16(b)
	}
	return coversPrefix(ranges, left) && coversPrefix(ranges, netip.PrefixFrom(right, p.Bits()+1))
}

// SetTrustedProxyRanges sets the networks the connection of a trusted reverse proxy may come
// from; an empty list restores the default (loopback and private addresses). It is called once at
// start-up, from the configuration.
func SetTrustedProxyRanges(ranges []netip.Prefix) {
	trustedProxyRanges.Store(&ranges)
}

// DescribeTrustedProxies states, for the start-up log, the networks whose X-Forwarded-For header is
// believed and the number of trusted proxy hops.
func DescribeTrustedProxies() string {
	hops := trustedProxyHops.Load()
	if hops == 0 {
		return "forwarding headers are not trusted (trusted proxy hops: 0): the client address is the peer address"
	}
	if ranges := trustedProxyRanges.Load(); ranges != nil && len(*ranges) > 0 {
		parts := make([]string, len(*ranges))
		for i, p := range *ranges {
			parts[i] = p.String()
		}
		return fmt.Sprintf("X-Forwarded-For is believed from %s only (trusted proxy hops: %d)", strings.Join(parts, ", "), hops)
	}
	return fmt.Sprintf("X-Forwarded-For is believed from loopback and private addresses only, the default (trusted proxy hops: %d); set REGISTRAR_TRUSTED_PROXY_RANGES when the reverse proxy connects from another network", hops)
}

// untrustedForwardedWarnEvery is the shortest time between two warnings about a forwarding header
// received from a peer that is not a trusted proxy.
const untrustedForwardedWarnEvery = time.Minute

var (
	untrustedForwardedLast       atomic.Int64 // unix nanoseconds of the last warning
	untrustedForwardedSuppressed atomic.Int64
)

// warnUntrustedForwarded logs, at most once a minute whatever the traffic, that a forwarding header
// arrived from a peer outside the trusted proxy networks and was ignored. It is the sign of a proxy
// that is missing from REGISTRAR_TRUSTED_PROXY_RANGES (every user then counts as the proxy) or of a
// client that sets the header itself. The log carries the peer address and the number of warnings
// held back since the last one.
func warnUntrustedForwarded(peer string) {
	now := time.Now().UnixNano()
	last := untrustedForwardedLast.Load()
	if now-last < int64(untrustedForwardedWarnEvery) || !untrustedForwardedLast.CompareAndSwap(last, now) {
		untrustedForwardedSuppressed.Add(1)
		return
	}
	held := untrustedForwardedSuppressed.Swap(0)
	log.Printf("[WARN] a forwarding header (X-Forwarded-For) came from %s, which is not a trusted proxy: it is ignored and the connection address is used (%d similar requests since the last warning). If this is your reverse proxy, add its network to REGISTRAR_TRUSTED_PROXY_RANGES. %s", peer, held, DescribeTrustedProxies())
}

// FromTrustedProxy reports whether the peer address is a trusted reverse proxy.
func FromTrustedProxy(ip net.IP) bool {
	if ranges := trustedProxyRanges.Load(); ranges != nil && len(*ranges) > 0 {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			return false
		}
		a = a.Unmap()
		for _, p := range *ranges {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// ClientIP returns the address recorded in the audit log and in sessions.
//
// X-Forwarded-For is written by whoever sends the request, so only the values appended by the
// registrar's own proxies can be believed: with N trusted proxy hops (SetTrustedProxyHops,
// default 1) the client is the Nth value from the right, the address the outermost trusted
// proxy saw. The header is read only when the connection comes from a trusted proxy network
// (SetTrustedProxyRanges; by default the loopback and private addresses). In every other case,
// when the header has fewer than N values, or when the value is not an address ("unknown", an
// empty element, a name), the address of the connection is used: a value that cannot be read is
// never replaced by one further left, which the caller could have written. Every X-Forwarded-For line is joined, in order, before the header is split.
func ClientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		peer = host
	}
	hops := int(trustedProxyHops.Load())
	ip := net.ParseIP(peer)
	if hops == 0 || ip == nil || !FromTrustedProxy(ip) {
		if hops > 0 && r.Header.Get("X-Forwarded-For") != "" {
			warnUntrustedForwarded(peer)
		}
		return peer
	}
	xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if strings.TrimSpace(xff) == "" {
		return peer
	}
	parts := strings.Split(xff, ",")
	if len(parts) < hops {
		return peer
	}
	client := forwardedAddress(parts[len(parts)-hops])
	if client == "" {
		return peer
	}
	return client
}

// forwardedAddress extracts the address of one X-Forwarded-For value, which may carry a port
// ("192.0.2.1:443", "[2001:db8::1]:443"). It returns "" when the value is not an address.
func forwardedAddress(v string) string {
	v = strings.TrimSpace(v)
	if net.ParseIP(v) != nil {
		return v
	}
	if host, _, err := net.SplitHostPort(v); err == nil && net.ParseIP(host) != nil {
		return host
	}
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") && net.ParseIP(v[1:len(v)-1]) != nil {
		return v[1 : len(v)-1]
	}
	return ""
}

type clientAddressKey struct{}

// WithClientAddress returns a context carrying the address of the client of the request, for the
// audit rows written by services that do not see the request.
func WithClientAddress(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, clientAddressKey{}, addr)
}

// ClientAddressFromContext returns the address set by WithClientAddress, or "".
func ClientAddressFromContext(ctx context.Context) string {
	a, _ := ctx.Value(clientAddressKey{}).(string)
	return a
}
