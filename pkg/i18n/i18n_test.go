// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package i18n

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func testCatalogue(t *testing.T, files map[string]string) *Catalog {
	t.Helper()
	fsys := fstest.MapFS{}
	for p, c := range files {
		fsys["loc/"+p] = &fstest.MapFile{Data: []byte(c)}
	}
	c, err := Load(fsys, "loc")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestPositionalFormat(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{"demo.a": {"text": "{1} sent {2} to {1}", "context": "x"}, "demo.h": {"text": "Signed in: <strong>{1}</strong>", "context": "x", "html": true}}`,
		"fr/demo.json": `{"demo.a": "{2} envoyé par {1}", "demo.h": "Connecté : <strong>{1}</strong>"}`,
	})
	if got := c.T(EN, "demo.a", "Alice", "x"); got != "Alice sent x to Alice" {
		t.Errorf("en: %q", got)
	}
	if got := c.T(FR, "demo.a", "Alice", "x"); got != "x envoyé par Alice" {
		t.Errorf("fr (parameter order): %q", got)
	}
	if got := string(c.HTML(FR, "demo.h", "<b>&")); got != "Connecté : <strong>&lt;b&gt;&amp;</strong>" {
		t.Errorf("HTML escapes the arguments: %q", got)
	}
	if got := c.T(EL, "demo.a", "A", "B"); got != "A sent B to A" {
		t.Errorf("fallback to English: %q", got)
	}
	if got := c.T(FR, "demo.unknown"); got != "demo.unknown" {
		t.Errorf("unknown key: %q", got)
	}
}

func TestPlurals(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{"demo.n": {"one": "{1} request", "other": "{1} requests", "context": "x"}}`,
		"fr/demo.json": `{"demo.n": {"one": "{1} demande", "other": "{1} demandes"}}`,
		"el/demo.json": `{"demo.n": {"one": "{1} αίτηση", "other": "{1} αιτήσεις"}}`,
	})
	for _, tc := range []struct {
		lang string
		n    int
		want string
	}{
		{EN, 0, "0 requests"}, {EN, 1, "1 request"}, {EN, 2, "2 requests"}, {EN, 1234, "1,234 requests"},
		{FR, 0, "0 demande"}, {FR, 1, "1 demande"}, {FR, 2, "2 demandes"}, {FR, 1234, "1\u202f234 demandes"},
		{EL, 1, "1 αίτηση"}, {EL, 0, "0 αιτήσεις"}, {EL, 1234, "1.234 αιτήσεις"},
	} {
		if got := c.N(tc.lang, "demo.n", tc.n); got != tc.want {
			t.Errorf("%s %d: %q, want %q", tc.lang, tc.n, got, tc.want)
		}
	}
}

func TestValidate(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{"demo.a": {"text": "Hello {1}", "context": "x", "max": 12}, "demo.b": {"text": "B", "context": "x"}, "demo.h": {"text": "<b>{1}</b>", "context": "x", "html": true}}`,
		"fr/demo.json": `{"demo.a": "Bonjour à toi {2}", "demo.h": "<i>{1}</i>", "demo.z": "en trop"}`,
	})
	kinds := map[string]bool{}
	for _, p := range c.Validate() {
		kinds[p.Key+"/"+p.Kind] = true
	}
	for _, want := range []string{"demo.a/placeholders", "demo.a/max", "demo.b/missing", "demo.h/html", "demo.z/extra"} {
		if !kinds[want] {
			t.Errorf("problem %s not detected (%v)", want, kinds)
		}
	}
}

func TestLoadRejects(t *testing.T) {
	for name, f := range map[string]map[string]string{
		"outside namespace":  {"en/demo.json": `{"autre.a": {"text": "A", "context": "x"}}`},
		"unknown field":      {"en/demo.json": `{"demo.a": {"text": "A", "contexte": "x"}}`},
		"translated context": {"en/demo.json": `{"demo.a": {"text": "A", "context": "x"}}`, "fr/demo.json": `{"demo.a": {"text": "A", "context": "y"}}`},
		"unknown status":     {"en/demo.json": `{"demo.a": {"text": "A", "context": "x"}}`, "fr/demo.json": `{"demo.a": {"text": "A", "status": "done"}}`},
		"unknown language":   {"en/demo.json": `{"demo.a": "A"}`, "de/demo.json": `{"demo.a": "A"}`},
	} {
		fsys := fstest.MapFS{}
		for p, c := range f {
			fsys["loc/"+p] = &fstest.MapFile{Data: []byte(c)}
		}
		if _, err := Load(fsys, "loc"); err == nil {
			t.Errorf("%s: load accepted", name)
		}
	}
}

func TestDefaultFileStatus(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{"demo.a": {"text": "A", "context": "x"}, "demo.b": {"text": "B", "context": "x"}}`,
		"el/demo.json": `{"_meta": {"language": "el", "status": "provisional", "notice": "TO BE REPLACED"}, "demo.a": "Α", "demo.b": {"text": "Β", "status": "reviewed"}}`,
	})
	if s := c.Get(EL, "demo.a").Status; s != StatusProvisional {
		t.Errorf("file status: %q", s)
	}
	if s := c.Get(EL, "demo.b").Status; s != StatusReviewed {
		t.Errorf("entry's own status: %q", s)
	}
}

func TestNegotiation(t *testing.T) {
	all := []string{EN, FR, EL}
	for _, tc := range []struct {
		q, cookie, al string
		allowed       []string
		want          string
	}{
		{"fr", "el", "el", all, FR},
		{"", "el", "fr", all, EL},
		{"", "", "de-DE,el;q=0.8,fr;q=0.9", all, FR},
		{"", "", "el-GR, en;q=0.5", all, EL},
		{"", "", "el-GR", []string{EN, FR}, EN},
		{"xx", "yy", "", all, EN},
		{"", "", "fr;q=0, el;q=0.1", all, EL},
	} {
		if got := Negotiate(tc.q, tc.cookie, tc.al, tc.allowed); got != tc.want {
			t.Errorf("Negotiate(%q,%q,%q) = %q, want %q", tc.q, tc.cookie, tc.al, got, tc.want)
		}
	}
}

func TestDates(t *testing.T) {
	d := time.Date(2026, 12, 1, 15, 4, 5, 0, time.UTC)
	for _, tc := range []struct{ lang, style, want string }{
		{EN, StyleDate, "01/12/2026"},
		{FR, StyleDateTime, "01/12/2026 15:04"},
		{EN, StyleLong, "1 December 2026"},
		{FR, StyleLong, "1er décembre 2026"},
		{EL, StyleLong, "1 Δεκεμβρίου 2026"},
		{EL, StyleLongTime, "1 Δεκεμβρίου 2026, 15:04"},
	} {
		if got := FormatDate(tc.lang, d, tc.style); got != tc.want {
			t.Errorf("%s %s: %q, want %q", tc.lang, tc.style, got, tc.want)
		}
	}
	if got := FormatFloat(FR, 1234.5, 1); got != "1\u202f234,5" {
		t.Errorf("fr decimal: %q", got)
	}
	if got := FormatFloat(EL, -0.25, 2); got != "-0,25" {
		t.Errorf("el decimal: %q", got)
	}
}

func TestMsgError(t *testing.T) {
	m := M("common.yes")
	err := fmt.Errorf("context: %w", m)
	if Localize(FR, err) != "oui" {
		t.Errorf("Localize: %q", Localize(FR, err))
	}
	if m.Error() != "yes" {
		t.Errorf("Error() returns English: %q", m.Error())
	}
	if Localize(FR, errors.New("plain")) != "plain" {
		t.Error("plain error")
	}
}

// The embedded catalogue loads and its source language is complete.
func TestEmbeddedCatalogue(t *testing.T) {
	c := Default()
	if len(c.Keys()) == 0 {
		t.Fatal("empty catalogue")
	}
	for _, k := range c.Keys() {
		if strings.TrimSpace(c.Source(k).Context) == "" {
			t.Errorf("%s: context missing (where the text appears)", k)
		}
	}
}

// A translation cannot change an attribute of a tag, add one, or leave one out; a plural entry
// with HTML is checked too.
func TestValidateHTMLAttributes(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{
			"demo.link": {"text": "<a href=\"/help\" target=\"_blank\" rel=\"noopener\" title=\"Help\">{1}</a>", "context": "x", "html": true},
			"demo.same": {"text": "<a href=\"/help\" title=\"Help\">{1}</a>", "context": "x", "html": true},
			"demo.cls": {"text": "<span class=\"fr-badge\">{1}</span>", "context": "x", "html": true},
			"demo.n": {"one": "<b>{1}</b> request", "other": "<b>{1}</b> requests", "context": "x", "html": true}
		}`,
		"fr/demo.json": `{
			"demo.link": "<a href=\"https://evil.example\" target=\"_blank\" rel=\"noopener\" title=\"Aide\">{1}</a>",
			"demo.same": "<a href=\"/help\" title=\"Aide\">{1}</a>",
			"demo.cls": "<span class=\"fr-badge\" onclick=\"x()\">{1}</span>",
			"demo.n": {"one": "<i>{1}</i> demande", "other": "<b>{1}</b> demandes"}
		}`,
	})
	got := map[string]bool{}
	for _, p := range c.Validate() {
		if p.Kind == "html" {
			got[p.Key] = true
		}
	}
	for _, want := range []string{"demo.link", "demo.cls", "demo.n"} {
		if !got[want] {
			t.Errorf("%s: change not detected (%v)", want, got)
		}
	}
	if got["demo.same"] {
		t.Errorf("a translated title must be accepted")
	}
}

// A ">" inside a quoted value does not end a tag: an attribute hidden behind it is still seen,
// and an attribute that the source lacks is refused whatever its value.
func TestValidateHTMLAttributeBehindQuotedGreaterThan(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{
			"demo.hidden": {"text": "Hello <a href=\"/x\" title=\"Open\">link</a>", "context": "x", "html": true},
			"demo.added": {"text": "<a href=\"/x\">link</a>", "context": "x", "html": true},
			"demo.ok": {"text": "Hello <a href=\"/x\" title=\"Open\">link</a>", "context": "x", "html": true}
		}`,
		"fr/demo.json": `{
			"demo.hidden": "Bonjour <a href=\"/x\" title=\">\" onclick=\"alert(1)\">lien</a>",
			"demo.added": "<a href=\"/x\" title=\"x\">lien</a>",
			"demo.ok": "Bonjour <a href=\"/x\" title=\"Ouvrir > la page\">lien</a>"
		}`,
	})
	got := map[string]bool{}
	for _, p := range c.Validate() {
		if p.Kind == "html" {
			got[p.Key] = true
		}
	}
	if !got["demo.hidden"] || !got["demo.added"] {
		t.Errorf("bypass not detected: %v", got)
	}
	if got["demo.ok"] {
		t.Errorf("a translated title containing > must be accepted")
	}
}

// A translation that ends in a tag that is never closed would take in the characters that follow
// the text in the page, and build an element the source does not have: it is refused, like a
// complete extra tag.
func TestValidateHTMLUnterminatedTag(t *testing.T) {
	const src = `See <a href=\"{1}\" target=\"_blank\" rel=\"noopener\">the page</a> now.`
	entries := map[string]string{
		"demo.img":     `now. <img src=x onerror=alert(1)`,
		"demo.href":    `now. <a href=\"https://evil.example`,
		"demo.script":  `now. <script`,
		"demo.lt":      `now. <`,
		"demo.close":   `now. </`,
		"demo.comment": `now. <!--`,
		"demo.ok":      `now.`,
		"demo.entity":  `now &lt; later.`,
	}
	en, fr := "{", "{"
	for k, v := range entries {
		en += `"` + k + `": {"text": "` + src + `", "context": "x", "html": true},`
		fr += `"` + k + `": "` + strings.Replace(src, "the page", "la page", 1) + " " + strings.TrimPrefix(v, "now. ") + `",`
	}
	en = strings.TrimSuffix(en, ",") + "}"
	fr = strings.TrimSuffix(fr, ",") + "}"
	c := testCatalogue(t, map[string]string{"en/demo.json": en, "fr/demo.json": fr})
	got := map[string]bool{}
	for _, p := range c.Validate() {
		if p.Kind == "html" {
			got[p.Key] = true
		}
	}
	for _, bad := range []string{"demo.img", "demo.href", "demo.script", "demo.lt", "demo.close", "demo.comment"} {
		if !got[bad] {
			t.Errorf("%s: an unterminated tag at the end of the text is not detected", bad)
		}
	}
	for _, ok := range []string{"demo.ok", "demo.entity"} {
		if got[ok] {
			t.Errorf("%s: a plain ending must be accepted", ok)
		}
	}
}

// The tags of a translation are compared in document order: a translation that closes an element
// before it opens it would leave the element open over the rest of the page, although it has the
// same tags as its source.
func TestValidateHTMLTagOrder(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{
			"demo.swap": {"text": "Hello <strong>{1}</strong> and <a href=\"/x\">link</a>", "context": "x", "html": true},
			"demo.same": {"text": "Hello <strong>{1}</strong> and <a href=\"/x\">link</a>", "context": "x", "html": true},
			"demo.plural": {"one": "<b>{1}</b> request", "other": "<b>{1}</b> requests", "context": "x", "html": true}
		}`,
		"fr/demo.json": `{
			"demo.swap": "Bonjour </strong>{1}<strong> et <a href=\"/x\">lien</a>",
			"demo.same": "Bonjour <strong>{1}</strong> et <a href=\"/x\">lien</a>",
			"demo.plural": {"one": "</b>{1}<b> demande", "other": "<b>{1}</b> demandes"}
		}`,
	})
	got := map[string]bool{}
	for _, p := range c.Validate() {
		if p.Kind == "html" {
			got[p.Key] = true
		}
	}
	if !got["demo.swap"] || !got["demo.plural"] {
		t.Errorf("a closing tag before its opening tag is not detected: %v", got)
	}
	if got["demo.same"] {
		t.Errorf("a translation with the tags of its source, in the same order, must be accepted")
	}
}

// An entry that is not marked as HTML carries no tag at all, and that includes a tag that is never
// closed: no ">" ends it, so the pattern for a complete tag does not see it.
func TestValidateTextEntryRefusesUnterminatedTag(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{
			"demo.img": {"text": "Hello {1}.", "context": "x"},
			"demo.lt": {"text": "Hello {1}.", "context": "x"},
			"demo.ok": {"text": "Hello {1}.", "context": "x"},
			"demo.src": {"text": "Hello <img src=x {1}", "context": "x"}
		}`,
		"fr/demo.json": `{
			"demo.img": "Bonjour {1}. <img src=x onerror=alert(1)",
			"demo.lt": "Bonjour {1}. <",
			"demo.ok": "Bonjour {1} (3 < 5).",
			"demo.src": "Bonjour"
		}`,
	})
	got := map[string]bool{}
	for _, p := range c.Validate() {
		if p.Kind == "html" {
			got[p.Lang+" "+p.Key] = true
		}
	}
	for _, bad := range []string{"fr demo.img", "fr demo.lt", "en demo.src"} {
		if !got[bad] {
			t.Errorf("%s: an unterminated tag in an entry without html is not detected: %v", bad, got)
		}
	}
	if got["fr demo.ok"] {
		t.Errorf("a comparison sign inside a text must be accepted")
	}
}

// In an entry that is HTML, a "<" that is not part of a well-formed tag is refused: the tokenizer
// reads "<{2}" as text, so the tags of the translation match its source, but when {2} is a value
// without markup characters that the escaping leaves alone ("img src=x onerror=alert(1)"), the
// text becomes a tag. A literal "<" is written "&lt;".
func TestValidateHTMLRefusesAStrayAngleBracket(t *testing.T) {
	c := testCatalogue(t, map[string]string{
		"en/demo.json": `{
			"demo.lt": {"text": "Your request <strong>{1}</strong> for <strong>{2}</strong> has changed:", "context": "x", "html": true},
			"demo.lt_close": {"text": "Your request <strong>{1}</strong> for <strong>{2}</strong> has changed:", "context": "x", "html": true},
			"demo.lt_plural": {"one": "<b>{1}</b> request for {2}", "other": "<b>{1}</b> requests for {2}", "context": "x", "html": true},
			"demo.ok": {"text": "Value <strong>{1}</strong> is below {2}", "context": "x", "html": true},
			"demo.src": {"text": "Hello <{1}", "context": "x", "html": true}
		}`,
		"fr/demo.json": `{
			"demo.lt": "Votre demande <strong>{1}</strong> pour <strong>x</strong> <{2} a changé :",
			"demo.lt_close": "Votre demande <strong>{1}</strong> pour <strong>x</strong> <{2}> a changé :",
			"demo.lt_plural": {"one": "<b>{1}</b> demande pour <{2}", "other": "<b>{1}</b> demandes pour {2}"},
			"demo.ok": "La valeur <strong>{1}</strong> est inférieure à {2} (&lt; 5, 3 &lt; 5)",
			"demo.src": "Bonjour <{1}"
		}`,
	})
	got := map[string]bool{}
	for _, p := range c.Validate() {
		if p.Kind == "html" {
			got[p.Lang+" "+p.Key] = true
		}
	}
	for _, bad := range []string{"fr demo.lt", "fr demo.lt_close", "fr demo.lt_plural", "en demo.src", "fr demo.src"} {
		if !got[bad] {
			t.Errorf("%s: a '<' that is not part of a tag, in an HTML entry, is not refused: %v", bad, got)
		}
	}
	if got["fr demo.ok"] {
		t.Errorf("a literal '<' written &lt; must be accepted")
	}
}
