// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"strings"
	"testing"
)

func TestMarkFormatCharacters(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"plain text of several languages", "Τα έγγραφα — pièces jointes ✅ \U0001F44D", "Τα έγγραφα — pièces jointes ✅ \U0001F44D"},
		{"text-direction override", "a\u202eb", "a‹U+202E›b"},
		{"zero-width space and byte order mark", "\ufeffx\u200b", "‹U+FEFF›x‹U+200B›"},
		{"zero-width joiner", "\U0001F468\u200d\U0001F469", "\U0001F468‹U+200D›\U0001F469"},
		{"invalid UTF-8 is kept as it is", "a\xffb", "a\xffb"},
		{"markup stays as it was written", "<b>\u2066</b>", "<b>‹U+2066›</b>"},
		{"empty", "", ""},
	} {
		if got := string(markFormatCharacters([]byte(c.in))); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMeasureCaseOf(t *testing.T) {
	issued, withheld := MeasuredUseView{}, MeasuredUseView{Withheld: true}
	for _, c := range []struct {
		name string
		in   []MeasuredUseView
		want string
	}{
		{"none", nil, "issue"},
		{"every use is issued", []MeasuredUseView{issued, issued}, "issue"},
		{"every use is withheld", []MeasuredUseView{withheld, withheld}, "withheld"},
		{"some of each", []MeasuredUseView{issued, withheld}, "mixed"},
	} {
		if got := measureCaseOf(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestMarkPage_LeavesWhatAFormSendsBack(t *testing.T) {
	// [ZW] stands for U+200B and [RLO] for U+202E in the cases below.
	characters := strings.NewReplacer("[ZW]", "\u200b", "[RLO]", "\u202e")
	const hint = `<p class="text-xs mt-1" role="note">`
	for _, c := range []struct {
		name, in, want string
		note           bool
	}{
		{"text of the page", "<p>a[RLO]b</p>", "<p>a‹U+202E›b</p>", false},
		{"attribute that is shown", `<a title="a[ZW]b">x</a>`, `<a title="a‹U+200B›b">x</a>`, false},
		{"title of the page", "<title>a[ZW]b</title>", "<title>a‹U+200B›b</title>", false},
		{"body of a textarea", "<textarea name=\"p\">a[ZW]b</textarea>", "<textarea name=\"p\">a[ZW]b</textarea>", true},
		{"value of an input", `<input type="text" required value="a[ZW]b" name="n">`, `<input type="text" required value="a[ZW]b" name="n">`, true},
		{"value of a hidden input has no note", `<input type="hidden" value="a[ZW]b">`, `<input type="hidden" value="a[ZW]b">`, false},
		{"input whose other attribute holds the character", `<input title="a[ZW]b" value="x">`, `<input title="a‹U+200B›b" value="x">`, false},
		{"option copied into a field", `<option value="s" data-name="a[ZW]b">a[ZW]b</option>`, `<option value="s" data-name="a[ZW]b">a‹U+200B›b</option>`, false},
		{"data attribute of another element", `<button data-confirm="a[RLO]b">x</button>`, `<button data-confirm="a‹U+202E›b">x</button>`, false},
		{"script", `<script type="application/json">{"a":"b[ZW]c"}</script><p>[ZW]</p>`, `<script type="application/json">{"a":"b[ZW]c"}</script><p>‹U+200B›</p>`, false},
		{"textarea in upper case", "<TEXTAREA>a[ZW]b</TEXTAREA><p>[ZW]</p>", "<TEXTAREA>a[ZW]b</TEXTAREA>" + hint + "NOTE</p><p>‹U+200B›</p>", false},
		{"quoted greater-than sign", `<input value="a>b[ZW]">`, `<input value="a>b[ZW]">`, true},
		{"page without such a character", "<p>plain</p>", "<p>plain</p>", false},
	} {
		c.in, c.want = characters.Replace(c.in), characters.Replace(c.want)
		got := string(markPage([]byte(c.in), "en"))
		hasNote := strings.Contains(got, hint)
		if c.note != hasNote && !strings.Contains(c.want, hint) {
			t.Errorf("%s: note = %v, want %v: %s", c.name, hasNote, c.note, got)
		}
		// The note is checked by its presence; the rest of the page must be as expected.
		stripped := got
		for strings.Contains(stripped, hint) {
			i := strings.Index(stripped, hint)
			j := strings.Index(stripped[i:], "</p>")
			stripped = stripped[:i] + stripped[i+j+len("</p>"):]
		}
		want := strings.ReplaceAll(c.want, hint+"NOTE</p>", "")
		if stripped != want {
			t.Errorf("%s:\n got  %q\n want %q", c.name, stripped, want)
		}
	}
}
