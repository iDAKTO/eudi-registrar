// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package i18n

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// Problem is a defect of the catalogue.
type Problem struct {
	Lang string
	Key  string
	Kind string // missing, extra, placeholders, plural, html, max, empty
	Msg  string
}

func (p Problem) String() string {
	return fmt.Sprintf("[%s] %s (%s): %s", p.Lang, p.Key, p.Kind, p.Msg)
}

var tagRe = regexp.MustCompile(`</?([a-zA-Z][a-zA-Z0-9]*)\b[^>]*>`)

// hasMarkup reports whether a text carries a tag, complete or not: an entry that is not HTML has
// none, and a tag that is never closed would take in the characters that follow the text in a page.
func hasMarkup(s string) bool {
	if tagRe.MatchString(s) {
		return true
	}
	for _, t := range tags(s) {
		if t == "!unterminated" {
			return true
		}
	}
	return false
}

// translatableAttrs are the attributes whose value is text for the reader: a translation
// writes its own. Their presence is still compared, their value is not.
var translatableAttrs = map[string]bool{"title": true, "alt": true, "aria-label": true, "aria-description": true, "placeholder": true}

// tags returns the tags of a text in document order (opening and closing), each with its attributes:
// name and value, so that a translation cannot change the target of a link, the source of an
// image, a class, or add an attribute (an event handler for instance) that the source lacks.
// The text is read with the HTML tokenizer, as a browser reads it: a ">" inside a quoted value
// does not end the tag, and a value is compared once its character references are decoded.
// A comment or a declaration is listed too, so that a translation cannot add one, and so is a tag
// that the text leaves unterminated (the tokenizer returns no token for it): in a page it would
// take in the characters that follow the text and build an element the source does not have.
// The order is kept: a translation that closes an element before it opens it has the tags of its
// source but not its structure.
// A "<" that is left in a text (the tokenizer reads "<{2}" as text) is listed as "!stray": when a
// parameter is put after it, and the value has no character that the escaping changes, the text
// becomes a tag that neither the source nor this comparison has seen. A literal "<" is written
// "&lt;".
func tags(s string) []string {
	var out []string
	lastText := ""
	z := html.NewTokenizer(strings.NewReader(s))
	for {
		tt := z.Next()
		if tt != html.TextToken && tt != html.ErrorToken {
			lastText = ""
		}
		switch tt {
		case html.ErrorToken:
			// The unread rest of an unterminated start tag, or a text that ends where a tag
			// would begin ("<" or "</").
			if len(z.Raw()) > 0 || strings.HasSuffix(lastText, "<") || strings.HasSuffix(lastText, "</") {
				out = append(out, "!unterminated")
			}
			return out
		case html.TextToken:
			lastText += string(z.Raw())
			if strings.Contains(string(z.Raw()), "<") {
				out = append(out, "!stray")
			}
		case html.CommentToken:
			out = append(out, "!comment")
		case html.DoctypeToken:
			out = append(out, "!doctype")
		case html.EndTagToken:
			name, _ := z.TagName()
			out = append(out, "/"+strings.ToLower(string(name)))
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			entry := strings.ToLower(string(name))
			var attrs []string
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				an, val := strings.ToLower(string(k)), string(v)
				if translatableAttrs[an] {
					val = ""
				}
				attrs = append(attrs, an+"="+val)
			}
			sort.Strings(attrs)
			if len(attrs) > 0 {
				entry += "[" + strings.Join(attrs, " ") + "]"
			}
			out = append(out, entry)
		}
	}
}

func placeholderSet(texts []string) []int {
	return Placeholders(strings.Join(texts, "\x00"))
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Validate checks the catalogue: keys missing or extra in a language,
// parameters that differ from the source language, plural forms, HTML tags,
// maximum length, empty texts.
func (c *Catalog) Validate() []Problem {
	var out []Problem
	src := c.msgs[Source]
	for _, key := range c.order {
		s := src[key]
		texts := s.Texts()
		want := placeholderSet(texts)
		for _, t := range texts {
			if strings.TrimSpace(t) == "" {
				out = append(out, Problem{Source, key, "empty", "empty text"})
			}
			if !s.HTML && hasMarkup(t) {
				out = append(out, Problem{Source, key, "html", "HTML tag in an entry without \"html\": true"})
			}
			if s.HTML && slices.Contains(tags(t), "!stray") {
				out = append(out, Problem{Source, key, "html", "a \"<\" that is not part of a tag, in an HTML entry (write &lt;)"})
			}
			if s.Max > 0 && utf8.RuneCountInString(t) > s.Max {
				out = append(out, Problem{Source, key, "max", fmt.Sprintf("%d characters, maximum %d", utf8.RuneCountInString(t), s.Max)})
			}
		}
		if s.Forms != nil {
			if _, ok := s.Forms["one"]; !ok {
				out = append(out, Problem{Source, key, "plural", "\"one\" form missing"})
			}
		}
		for _, lang := range c.Langs() {
			if lang == Source {
				continue
			}
			m := c.msgs[lang][key]
			if m == nil {
				out = append(out, Problem{lang, key, "missing", "key missing"})
				continue
			}
			if (m.Forms == nil) != (s.Forms == nil) {
				out = append(out, Problem{lang, key, "plural", "plural in one language and not in the other"})
				continue
			}
			if m.Forms != nil {
				for _, f := range RequiredForms(lang) {
					if _, ok := m.Forms[f]; !ok {
						out = append(out, Problem{lang, key, "plural", fmt.Sprintf("\"%s\" form missing", f)})
					}
				}
			}
			mt := m.Texts()
			if got := placeholderSet(mt); !equalInts(got, want) {
				out = append(out, Problem{lang, key, "placeholders", fmt.Sprintf("parameters %v, source has %v", got, want)})
			}
			for _, t := range mt {
				if strings.TrimSpace(t) == "" {
					out = append(out, Problem{lang, key, "empty", "empty text"})
				}
				if s.Max > 0 && utf8.RuneCountInString(t) > s.Max {
					out = append(out, Problem{lang, key, "max", fmt.Sprintf("%d characters, maximum %d", utf8.RuneCountInString(t), s.Max)})
				}
			}
			if s.HTML {
				if m.Forms == nil {
					if got, wantT := tags(strings.Join(mt, "")), tags(strings.Join(texts, "")); !equalStrings(got, wantT) {
						out = append(out, Problem{lang, key, "html", fmt.Sprintf("tags %v, source has %v", got, wantT)})
					} else if slices.Contains(got, "!stray") {
						out = append(out, Problem{lang, key, "html", "a \"<\" that is not part of a tag (write &lt;)"})
					}
				} else {
					// A plural entry: every form has the tags and attributes of the source form
					// of the same name, or of its "other" form when the source has no such form
					// (the languages do not have the same forms).
					for form, text := range m.Forms {
						ref, ok := srcForms(s, form)
						if !ok {
							continue
						}
						if got, wantT := tags(text), tags(ref); !equalStrings(got, wantT) {
							out = append(out, Problem{lang, key, "html", fmt.Sprintf("form %q: tags %v, source has %v", form, got, wantT)})
						} else if slices.Contains(got, "!stray") {
							out = append(out, Problem{lang, key, "html", fmt.Sprintf("form %q: a \"<\" that is not part of a tag (write &lt;)", form)})
						}
					}
				}
			} else if hasMarkup(strings.Join(mt, "")) {
				out = append(out, Problem{lang, key, "html", "HTML tag in a translation of an entry without \"html\": true"})
			}
		}
	}
	for _, lang := range c.Langs() {
		if lang == Source {
			continue
		}
		var extra []string
		for k := range c.msgs[lang] {
			if src[k] == nil {
				extra = append(extra, k)
			}
		}
		sort.Strings(extra)
		for _, k := range extra {
			out = append(out, Problem{lang, k, "extra", "key absent from the source language"})
		}
		for _, ns := range c.files[Source] {
			found := false
			for _, f := range c.files[lang] {
				if f == ns {
					found = true
				}
			}
			if !found {
				out = append(out, Problem{lang, ns + ".json", "missing", "file missing"})
			}
		}
	}
	return out
}

// srcForms returns the text of the source plural entry for a form: the form of that name, or
// its "other" form, which a language with more forms than the source falls back to.
func srcForms(src *Message, form string) (string, bool) {
	if t, ok := src.Forms[form]; ok {
		return t, true
	}
	t, ok := src.Forms["other"]
	return t, ok
}
