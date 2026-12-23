// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"

	"golang.org/x/net/idna"
)

// ToASCIIHost converts a host name to the ASCII form used in mail addresses, URIs and the DNS
// names of certificates. It applies the lookup profile of IDNA 2008 (UTS 46) with mapping and
// validation: "BÜCHER.de" and "bücher.de" give the same result, a label that is not valid
// Punycode, an underscore, a leading or trailing hyphen and a character that a host name cannot
// have are refused, whether the host is written in ASCII or not. The result is in lower case;
// a trailing dot is kept for the caller to refuse or strip.
func ToASCIIHost(host string) (string, error) {
	if host == "" {
		return "", errors.New("the host name is empty")
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil || ascii == "" {
		return "", errors.New("the host name is not valid or cannot be converted to its ASCII form")
	}
	return strings.ToLower(ascii), nil
}

// CheckPublicDomain checks the ASCII host name of a mail domain: at least two labels, the last
// one not numeric (so that it cannot be an IPv4 address written in decimal, octal or
// hexadecimal), and not an IP address.
func CheckPublicDomain(ascii string) error {
	if err := CheckHostNotAddress(ascii); err != nil {
		return err
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		return errors.New("has a domain with a single label: use a full domain name")
	}
	return nil
}

// CheckHostNotAddress refuses an ASCII host that is an IP address or whose last label starts with
// a digit (a top-level label is never numeric; "0x7f.1" reads as an address in some resolvers).
func CheckHostNotAddress(ascii string) error {
	if _, err := netip.ParseAddr(ascii); err == nil {
		return errors.New("has an IP address as its host: use a host name")
	}
	labels := strings.Split(ascii, ".")
	last := labels[len(labels)-1]
	if last != "" && last[0] >= '0' && last[0] <= '9' {
		return errors.New("has a host whose last label starts with a digit: use a host name")
	}
	return nil
}

// productionNames is set once at start-up by the server (SetProductionNames): this package does
// not read the environment.
var productionNames atomic.Bool

// SetProductionNames tells the package whether the registrar runs in production. In production a
// declared name under .example, .test or .invalid is refused like any other reserved name;
// otherwise those three stay accepted (the seed data, the tests and the quick start use them).
func SetProductionNames(production bool) { productionNames.Store(production) }

// reservedAlways are the special-use and internal top-level names that no public service or
// contact has, in every environment.
// "home", "intranet", "private", "corp" and "lan" are names that home routers and company
// networks answer for, "alt" is the alternative-resolver name of RFC 9476, "i2p" an overlay
// network: none of them is a public name.
var reservedAlways = []string{"localhost", "local", "internal", "onion", "arpa", "localdomain", "corp", "lan", "home", "intranet", "private", "alt", "i2p"}

// reservedOutsideProduction are the names reserved for documentation and tests (RFC 2606): the
// top-level names .example, .test and .invalid and the three domains example.com, example.net
// and example.org. They are accepted outside production only.
var reservedOutsideProduction = []string{"example", "test", "invalid", "example.com", "example.net", "example.org"}

// ReservedNames returns the reserved top-level names: always, and with documentation true also
// those that only a production registrar refuses (.example, .test, .invalid, example.com,
// example.net, example.org). It is the one list:
// the declared names, the account addresses and the configured notice addresses all use it.
func ReservedNames(documentation bool) []string {
	out := append([]string(nil), reservedAlways...)
	if documentation {
		out = append(out, reservedOutsideProduction...)
	}
	return out
}

// dotted writes a reserved name for a message: ".example" for a top-level name, "example.com" as is.
func dotted(name string) string {
	if strings.Contains(name, ".") {
		return name
	}
	return "." + name
}

func underSuffix(host string, suffixes []string) string {
	for _, s := range suffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return s
		}
	}
	return ""
}

// CheckReservedName refuses an ASCII host name under a special-use or internal name (.localhost,
// .local, .internal, .onion, .arpa with .home.arpa, .localdomain, .corp, .lan, .home, .intranet,
// .private, .alt, .i2p, and in production
// also .example, .test, .invalid, example.com, example.net and example.org), or equal to one.
func CheckReservedName(ascii string) error {
	host := strings.TrimSuffix(strings.ToLower(ascii), ".")
	if s := underSuffix(host, reservedAlways); s != "" {
		return errors.New("has a reserved or internal domain name (." + s + "): use a public domain name")
	}
	if productionNames.Load() {
		if s := underSuffix(host, reservedOutsideProduction); s != "" {
			return errors.New("has a domain name reserved for documentation and tests (" + dotted(s) + "): use a public domain name")
		}
	}
	return nil
}

// CheckDeclaredHost is the one rule for the host of a declared address, URL or DNS name, given in
// its ASCII form: no trailing dot, at least two labels, not an IP address, not a reserved or
// internal name.
func CheckDeclaredHost(ascii string) error {
	if strings.HasSuffix(ascii, ".") {
		return errors.New("has a host name with a trailing dot: remove it")
	}
	if err := CheckPublicDomain(ascii); err != nil {
		return err
	}
	return CheckReservedName(ascii)
}
