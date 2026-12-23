// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"strings"
	"testing"
)

func TestToASCIIHostMapsAndValidates(t *testing.T) {
	for in, want := range map[string]string{
		"BÜCHER.example": "xn--bcher-kva.example",
		"bücher.example": "xn--bcher-kva.example",
		"Example.ORG":    "example.org",
	} {
		if got, err := ToASCIIHost(in); err != nil || got != want {
			t.Errorf("ToASCIIHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "xn--a.example", "xn--.example", "x_y.example", "-x.example", "a b.example"} {
		if got, err := ToASCIIHost(bad); err == nil {
			t.Errorf("ToASCIIHost(%q) = %q, want an error", bad, got)
		}
	}
}

func TestMailboxDomainsAndTheAccountRule(t *testing.T) {
	if got, err := NormalizeMailbox("a@BÜCHER.example"); err != nil || got != "a@xn--bcher-kva.example" {
		t.Errorf("uppercase IDN: %q, %v", got, err)
	}
	for _, bad := range []string{
		"a@1.2.3.4", "a@localhost", "a@intranet", "a@x.123", "a@0x7f.1", "a@127.1", "a@xn--a.example", "a@x_y.com", "a@-x.com",
	} {
		if got, err := NormalizeMailbox(bad); err == nil {
			t.Errorf("NormalizeMailbox(%q) = %q, want an error", bad, got)
		}
	}
	// The reserved example and test domains stay valid (local development, tests).
	for _, ok := range []string{"a@x.example", "a@host.test", "a@wrp.test.invalid", "a@example.org"} {
		if _, err := NormalizeMailbox(ok); err != nil {
			t.Errorf("NormalizeMailbox(%q): %v", ok, err)
		}
	}
}

func TestCheckURIHost(t *testing.T) {
	for _, bad := range []string{
		"https://acme.example:0/", "https://acme.example:70000/", "https://acme.example:/", "https://[::1]/", "http://[::1]:8080/",
		"http://0x7f.1/", "http://127.0.0.1/", "http://2130706433/", "https://xn--a.example/", "https://acme.example:99999999999/", "http://localhost:8080/",
	} {
		if err := CheckURI(bad, false); err == nil {
			t.Errorf("CheckURI(%q) accepted", bad)
		}
	}
	for _, ok := range []string{"https://acme.example/", "https://acme.example:8443/p", "https://bücher.example/"} {
		if err := CheckURI(ok, false); err != nil {
			t.Errorf("CheckURI(%q): %v", ok, err)
		}
	}
}

func TestDeclaredNamesRefuseReservedNames(t *testing.T) {
	t.Cleanup(func() { SetProductionNames(false) })
	always := []string{"a.local", "x.internal", "x.onion", "a.home.arpa", "1.0.0.127.in-addr.arpa", "host.localdomain", "auth.corp", "x.lan", "foo.localhost", "localhost", "x.home", "x.intranet", "x.private", "x.alt", "x.i2p", "a.b.intranet"}
	docs := []string{"a.example", "a.test", "a.invalid", "example.com", "www.example.com", "a.example.net", "example.org", "mail.example.org"}
	for _, production := range []bool{false, true} {
		SetProductionNames(production)
		for _, h := range always {
			if err := CheckReservedName(h); err == nil {
				t.Errorf("production=%v: %q accepted", production, h)
			}
			if _, err := NormalizeDeclaredMailbox("a@" + h); err == nil && strings.Contains(h, ".") {
				t.Errorf("production=%v: mailbox a@%s accepted", production, h)
			}
			if err := CheckURI("https://"+h+"/", true); err == nil {
				t.Errorf("production=%v: URL on %q accepted", production, h)
			}
		}
		for _, h := range docs {
			err := CheckReservedName(h)
			if production && err == nil {
				t.Errorf("%q accepted in production", h)
			}
			if !production && err != nil {
				t.Errorf("%q refused outside production: %v", h, err)
			}
			_, mailErr := NormalizeDeclaredMailbox("a@" + h)
			uriErr := CheckURI("https://"+h+"/", true)
			if (mailErr != nil) != production || (uriErr != nil) != production {
				t.Errorf("production=%v %q: mailbox err=%v, URL err=%v", production, h, mailErr, uriErr)
			}
		}
	}
	// A stored address is still usable for notices in production, including one at a name that
	// the rule for typed addresses refuses today.
	SetProductionNames(true)
	if _, err := NormalizeMailbox("a@example.com"); err != nil {
		t.Errorf("sending refused a stored address at example.com: %v", err)
	}
	if _, err := NormalizeMailbox("a%b@old.example"); err != nil {
		t.Errorf("sending refused a stored address: %v", err)
	}
}

func TestURIHostFollowsTheMailDomainRule(t *testing.T) {
	for _, bad := range []string{"https://internal/", "https://localhost/", "https://localhost./", "https://example.com./", "https://xn--a.example/"} {
		if err := CheckURI(bad, true); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := CheckURI("https://www.example.org:8443/x", true); err != nil {
		t.Errorf("valid URL refused: %v", err)
	}
}

func TestDeclaredLocalPartCharacters(t *testing.T) {
	for _, bad := range []string{"a%b@x.example.org", "a!b@x.example.org", "a|b@x.example.org", "a/b@x.example.org", "a`b@x.example.org", "a{b}@x.example.org", "a?b@x.example.org", "a=b@x.example.org"} {
		if _, err := NormalizeDeclaredMailbox(bad); err == nil {
			t.Errorf("declared %q accepted", bad)
		}
		if _, err := NormalizeMailbox(bad); err != nil {
			t.Errorf("notice address %q refused: %v", bad, err)
		}
	}
	for _, ok := range []string{"o'brien@x.example.org", "a.b_c+d-e@x.example.org"} {
		if _, err := NormalizeDeclaredMailbox(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
}
