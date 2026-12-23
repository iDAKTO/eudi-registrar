// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"strings"
	"testing"
)

func TestNormalizeMailbox(t *testing.T) {
	good := map[string]string{
		"contact@acme.example":           "contact@acme.example",
		"o'brien@acme.example":           "o'brien@acme.example", // an apostrophe is allowed in an unquoted local part
		"a!#$%&*+-/=?^_`{|}~b@x.example": "a!#$%&*+-/=?^_`{|}~b@x.example",
		"first.last@Acme.EXAMPLE":        "first.last@acme.example",
		"user@bücher.example":            "user@xn--bcher-kva.example",
		"info@café.example":              "info@xn--caf-dma.example",
	}
	for in, want := range good {
		got, err := NormalizeMailbox(in)
		if err != nil || got != want {
			t.Errorf("NormalizeMailbox(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "no-at", "@x.example", "u@", "a@[1.2.3.4]", "a@[IPv6:::1]", "a@1.2.3.4]",
		"jörg@x.example", ".a@x.example", "a.@x.example", "a..b@x.example",
		`"quoted"@x.example`, "a b@x.example", "a\r\nBcc: x@y.example@x.example", "a,b@x.example", "a<b>@x.example",
		"a(c)@x.example", "a:b@x.example", `a\b@x.example`, "a@-bad.example", "a@bad_.example", "a@x..example",
		strings.Repeat("a", 65) + "@x.example", "a@" + strings.Repeat("a", 64) + ".example",
		"a@xn--.example", "a@\u200bx.example",
	} {
		if got, err := NormalizeMailbox(bad); err == nil {
			t.Errorf("NormalizeMailbox(%q) = %q, want an error", bad, got)
		}
	}
}

// Registration (CheckEmail) and sending (NormalizeMailbox) are one rule.
func TestCheckEmailIsNormalizeMailbox(t *testing.T) {
	for _, a := range []string{"a@[1.2.3.4]", "o'brien@x.example", "user@bücher.example", "jörg@x.example", "a@x"} {
		_, nerr := NormalizeMailbox(a)
		if cerr := CheckEmail(a); (cerr == nil) != (nerr == nil) {
			t.Errorf("%q: CheckEmail %v, NormalizeMailbox %v", a, cerr, nerr)
		}
	}
}

func TestASCIIURI(t *testing.T) {
	for in, want := range map[string]string{
		"https://acme.example/a?b=c":     "https://acme.example/a?b=c",
		"https://café.example/été?q=é#é": "https://xn--caf-dma.example/%C3%A9t%C3%A9?q=%C3%A9#%C3%A9",
		"https://Bücher.example:8443/":   "https://xn--bcher-kva.example:8443/",
	} {
		got, err := ASCIIURI(in)
		if err != nil || got != want {
			t.Errorf("ASCIIURI(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if err := CheckURI("https://xn--.example/é", false); err == nil {
		// the host cannot be converted
		t.Errorf("a host that cannot be converted must be refused")
	}
}
