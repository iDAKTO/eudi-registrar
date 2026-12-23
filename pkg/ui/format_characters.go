// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"bytes"
	"fmt"
	"html"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"eudi-registrar/pkg/i18n"
)

// isFormatCharacter reports whether r is a bidirectional or invisible formatting character: Unicode
// category Cf (U+202A to U+202E, U+2066 to U+2069, U+200B to U+200F, U+FEFF, the soft hyphen...).
func isFormatCharacter(r rune) bool { return unicode.Is(unicode.Cf, r) }

// markFormatCharacters returns the text with each formatting character written as its code point
// between single angle quotation marks, for instance ‹U+202E›, so that a text stored with one
// (before such texts were refused) cannot change the order or hide the characters around it. The
// quotation marks are not markup: the page is already escaped. A text without such a character is
// returned as it is. The marker is for reading only: it is never put into a field of a form (see
// markPage).
func markFormatCharacters(page []byte) []byte {
	if bytes.IndexFunc(page, isFormatCharacter) < 0 {
		return page
	}
	var b strings.Builder
	b.Grow(len(page) + 32)
	for rest := page; len(rest) > 0; {
		r, n := utf8.DecodeRune(rest)
		if r != utf8.RuneError && isFormatCharacter(r) {
			fmt.Fprintf(&b, "‹U+%04X›", r)
		} else {
			b.Write(rest[:n])
		}
		rest = rest[n:]
	}
	return []byte(b.String())
}

// writeHTMLPage is the one place where a page that holds stored texts is written: the characters
// are marked (markPage) and the page is sent with the given status. Every page, the error page and
// the statement of the power of attorney included, goes through it.
func (h *UIHandler) writeHTMLPage(w http.ResponseWriter, r *http.Request, status int, page []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(markPage(page, h.lang(r)))
}

// markPage marks the formatting characters that the text of a page shows (see
// markFormatCharacters). What a form sends back is left as it is stored: the body of a textarea,
// the value of an input or of an option, the attributes of an option that a script copies into a
// field, and the scripts and style sheets. A field whose text holds such a character is followed by
// a note that says so, in the language of the page; the rule on names and texts refuses the
// character when the form is saved, so the text has to be typed again.
func markPage(page []byte, lang string) []byte {
	if bytes.IndexFunc(page, isFormatCharacter) < 0 {
		return page
	}
	var out bytes.Buffer
	out.Grow(len(page) + 64)
	note := func() {
		fmt.Fprintf(&out, `<p class="text-xs mt-1" role="note">%s</p>`, html.EscapeString(i18n.T(lang, "common.form.format_characters")))
	}
	for i := 0; i < len(page); {
		j := bytes.IndexByte(page[i:], '<')
		if j < 0 {
			out.Write(markFormatCharacters(page[i:]))
			break
		}
		out.Write(markFormatCharacters(page[i : i+j]))
		i += j
		rest := page[i:]
		if bytes.HasPrefix(rest, []byte("<!--")) {
			end := bytes.Index(rest, []byte("-->"))
			if end < 0 {
				end = len(rest) - 3
			}
			out.Write(markFormatCharacters(rest[:end+3]))
			i += end + 3
			continue
		}
		if len(rest) < 2 || !(rest[1] == '/' || isASCIILetter(rest[1])) {
			out.WriteByte('<')
			i++
			continue
		}
		end := tagEnd(rest)
		tag := rest[:end]
		name := tagName(tag)
		marked, hintNeeded := markTag(tag, name)
		out.Write(marked)
		i += end
		if hintNeeded {
			note()
		}
		if tag[1] == '/' {
			continue
		}
		switch name {
		case "script", "style", "textarea":
			closing := indexFold(page[i:], "</"+name)
			if closing < 0 {
				closing = len(page) - i
			}
			body := page[i : i+closing]
			out.Write(body)
			i += closing
			if name == "textarea" && hasFormatCharacter(html.UnescapeString(string(body))) {
				// The closing tag comes first, the note after it.
				end := tagEnd(page[i:])
				out.Write(page[i : i+end])
				i += end
				note()
			}
		}
	}
	return out.Bytes()
}

func isASCIILetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

func hasFormatCharacter(s string) bool { return strings.IndexFunc(s, isFormatCharacter) >= 0 }

// indexFold finds the first case-insensitive occurrence of the ASCII string sub.
func indexFold(b []byte, sub string) int {
	n := len(sub)
	for i := 0; i+n <= len(b); i++ {
		if strings.EqualFold(string(b[i:i+n]), sub) {
			return i
		}
	}
	return -1
}

// tagEnd returns the length of the tag that starts the slice: up to and including the '>' that is
// not inside a quoted attribute value.
func tagEnd(tag []byte) int {
	var quote byte
	for i := 1; i < len(tag); i++ {
		c := tag[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return i + 1
		}
	}
	return len(tag)
}

// tagName returns the lower-case name of an opening or closing tag.
func tagName(tag []byte) string {
	i := 1
	if i < len(tag) && tag[i] == '/' {
		i++
	}
	start := i
	for i < len(tag) && (isASCIILetter(tag[i]) || tag[i] >= '0' && tag[i] <= '9') {
		i++
	}
	return strings.ToLower(string(tag[start:i]))
}

// markTag marks the attribute values of a tag, except those that a form sends back or a script
// copies into a field. It reports whether a field that the user sees holds such a character in
// its value.
func markTag(tag []byte, name string) (out []byte, hintNeeded bool) {
	if bytes.IndexFunc(tag, isFormatCharacter) < 0 || tag[1] == '/' {
		return tag, false
	}
	var b bytes.Buffer
	isInput, hidden := name == "input", false
	var valueHasCharacter bool
	i := 1 + len(name)
	b.Write(tag[:i])
	for i < len(tag) {
		// The text up to the next attribute value.
		eq := bytes.IndexByte(tag[i:], '=')
		if eq < 0 {
			b.Write(tag[i:])
			break
		}
		// Attributes without a value may come before the one that has it.
		var attr string
		if names := strings.Fields(string(tag[i : i+eq])); len(names) > 0 {
			attr = strings.ToLower(names[len(names)-1])
		}
		b.Write(tag[i : i+eq+1])
		i += eq + 1
		if i >= len(tag) {
			break
		}
		var raw []byte
		if q := tag[i]; q == '"' || q == '\'' {
			closing := bytes.IndexByte(tag[i+1:], q)
			if closing < 0 {
				raw = tag[i:]
			} else {
				raw = tag[i : i+closing+2]
			}
		} else {
			stop := bytes.IndexAny(tag[i:], " \t\r\n>")
			if stop < 0 {
				stop = len(tag) - i
			}
			raw = tag[i : i+stop]
		}
		i += len(raw)
		switch {
		case attr == "value" || name == "option" && strings.HasPrefix(attr, "data-"):
			b.Write(raw)
			if attr == "value" && hasFormatCharacter(html.UnescapeString(string(raw))) {
				valueHasCharacter = true
			}
		default:
			if isInput && attr == "type" && strings.EqualFold(strings.Trim(string(raw), `"'`), "hidden") {
				hidden = true
			}
			b.Write(markFormatCharacters(raw))
		}
	}
	return b.Bytes(), isInput && valueHasCharacter && !hidden
}
