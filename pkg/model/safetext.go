// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on the values a declarant supplies and that end up in a signed certificate or in a page.
const (
	// MaxNameLength is the length, in characters, of a name that goes to a certificate subject
	// or to a registration certificate.
	MaxNameLength = 128
	// MaxTokenLength is the length of a claim path element, a credential type or format.
	MaxTokenLength = 256
	// MaxClaimPathElementLength is the length of one claim path element.
	MaxClaimPathElementLength = 128
	// MaxClaimPathDepth is the number of elements of a claim path.
	MaxClaimPathDepth = 16
	// MaxFreeTextLength is the length of a free text (purpose, description) in a certificate.
	MaxFreeTextLength = 1000
	// MaxEmailLength is the length of an e-mail address (RFC 5321).
	MaxEmailLength = 254
	// MaxURILength is the length of a URI.
	MaxURILength = 2048
)

// markupChars are the characters that make a value look like markup or break out of an attribute.
const markupChars = "<>\"'`&"

// checkPlain refuses a string that contains a control, format (bidirectional, zero-width), line or
// paragraph separator, private-use or surrogate character, or an invalid UTF-8 sequence.
func checkPlain(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("is not valid UTF-8")
	}
	for _, r := range s {
		switch {
		case unicode.IsControl(r):
			return errors.New("contains a control character")
		case unicode.Is(unicode.Cf, r):
			return errors.New("contains an invisible or bidirectional formatting character")
		case unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r):
			return errors.New("contains a line or paragraph separator")
		case unicode.Is(unicode.Co, r) || unicode.Is(unicode.Cs, r):
			return errors.New("contains a private-use or surrogate character")
		}
	}
	return nil
}

// CheckNoControl refuses a text that holds a control character (NUL included: PostgreSQL cannot
// store it) or an invalid UTF-8 sequence. Line breaks and tabs count as control characters: use it
// for values that are written on one line.
func CheckNoControl(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("is not valid UTF-8")
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("contains a control character")
		}
	}
	return nil
}

// CheckText is CheckNoControl for a text that may run over several lines: a line break (CR, LF) and
// a tab are accepted, every other control character is refused.
func CheckText(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("is not valid UTF-8")
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return errors.New("contains a control character")
		}
	}
	return nil
}

// CheckComment is CheckText for a text that a person reads on a page or in a notice (a comment, the
// reason of a decision): it also refuses a bidirectional or invisible formatting character (Unicode
// category Cf), which changes the order or the appearance of the text around it.
func CheckComment(s string) error {
	if err := CheckText(s); err != nil {
		return err
	}
	if strings.IndexFunc(s, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) >= 0 {
		return errors.New("contains an invisible or text-direction character")
	}
	return nil
}

// CheckSingleLine is for a value that is written on one line and shown as it was typed (a
// reference, a short reason, a file name, an address): it refuses a control character (a line break
// and a tab included), an invisible or bidirectional formatting character (zero-width, right-to-left
// override), a line or paragraph separator, a private-use or surrogate character and an invalid
// UTF-8 sequence. It does not look at the length or at markup.
func CheckSingleLine(s string) error { return checkPlain(s) }

// CheckName checks a name that goes to a certificate subject or a registration certificate: not
// empty, at most MaxNameLength characters, no markup, no control, bidirectional or zero-width
// character, no character that looks empty, no leading or trailing space.
func CheckName(s string) error {
	if err := checkText(s, MaxNameLength, false); err != nil {
		return err
	}
	return checkVisible(s)
}

// CheckNameLine checks a name on arrival, before the rules on its length and markup: it is written
// on one line (no control character, line or paragraph separator, invisible or bidirectional
// formatting character) and shows something (see checkVisible).
func CheckNameLine(s string) error {
	if err := checkPlain(s); err != nil {
		return err
	}
	return checkVisible(s)
}

// checkVisible refuses the characters that show as blank without being spaces: the braille blank
// pattern (U+2800) and the hangul fillers (U+115F, U+1160, U+3164, U+FFA0) pass for letters in a
// form and show nothing in a page, a certificate or a notice.
func checkVisible(s string) error {
	if strings.ContainsAny(s, "\u2800\u115f\u1160\u3164\uffa0") {
		return errors.New("contains a character that looks empty")
	}
	return nil
}

// CheckFreeText checks a descriptive text that goes to a registration certificate. The text is a
// single line: a value that was typed on several lines is brought to this form by
// NormalizeFreeText before it is checked, so a line break that reaches this check is refused.
func CheckFreeText(s string) error {
	return checkText(s, MaxFreeTextLength, false)
}

// NormalizeFreeText turns a descriptive text typed on several lines into a single line: each line
// is trimmed, empty lines are dropped and the lines are joined with one space. The text ends up in
// signed registration certificates and in lists where a line break has no meaning, so it is
// replaced rather than kept. A text without a line break is returned unchanged, so that a value
// that is already registered is never altered.
func NormalizeFreeText(s string) string {
	if !strings.ContainsAny(s, "\r\n\u0085\u2028\u2029") {
		return s
	}
	lines := strings.FieldsFunc(s, func(r rune) bool {
		return r == '\r' || r == '\n' || r == '\u0085' || r == '\u2028' || r == '\u2029'
	})
	kept := lines[:0]
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, " ")
}

func checkText(s string, max int, allowEmpty bool) error {
	if strings.TrimSpace(s) == "" {
		if allowEmpty {
			return nil
		}
		return errors.New("is empty")
	}
	if s != strings.TrimSpace(s) {
		return errors.New("starts or ends with a space")
	}
	if n := utf8.RuneCountInString(s); n > max {
		return fmt.Errorf("is longer than %d characters (%d)", max, n)
	}
	if err := checkPlain(s); err != nil {
		return err
	}
	if strings.ContainsAny(s, "<>") {
		return errors.New("contains markup characters")
	}
	return nil
}

// CheckToken checks an identifier-like value (claim path element, credential type): no space,
// markup, control, bidirectional or zero-width character.
func CheckToken(s string, max int) error {
	if s == "" {
		return errors.New("is empty")
	}
	if n := utf8.RuneCountInString(s); n > max {
		return fmt.Errorf("is longer than %d characters (%d)", max, n)
	}
	if err := checkPlain(s); err != nil {
		return err
	}
	if strings.ContainsAny(s, markupChars) {
		return errors.New("contains markup characters")
	}
	if strings.IndexFunc(s, unicode.IsSpace) != -1 || strings.IndexFunc(s, func(r rune) bool { return unicode.Is(unicode.Z, r) }) != -1 {
		return errors.New("contains a space")
	}
	return nil
}

// CheckEmail checks an e-mail address that goes to a subject alternative name and receives
// the notices of the registrar: the rule of NormalizeMailbox (one bare address, an ASCII local
// part, a domain that is a host name or converts to one, no address literal), within the
// RFC 5321 length. Registration, "send again" and the sending share that rule.
func CheckEmail(s string) error {
	if len(s) > MaxEmailLength {
		return fmt.Errorf("is longer than %d characters", MaxEmailLength)
	}
	if err := checkPlain(s); err != nil {
		return err
	}
	if _, err := NormalizeDeclaredMailbox(s); err != nil {
		return err
	}
	return nil
}

var rePhone = regexp.MustCompile(`^\+?[0-9][0-9 ().-]{3,30}[0-9]$`)

// CheckPhone checks a telephone number that goes to a subject alternative name: digits, spaces and
// the usual separators, at most 32 characters.
func CheckPhone(s string) error {
	if !rePhone.MatchString(s) {
		return errors.New("is not a valid telephone number (digits, spaces and + ( ) . - only, 5 to 32 characters)")
	}
	return nil
}

// CheckURI checks a URI that goes to a certificate or a page: an absolute http or https URI with
// a host, at most MaxURILength characters, without space, markup or control characters. When
// httpsOnly is set the scheme must be https.
func CheckURI(s string, httpsOnly bool) error {
	if len(s) > MaxURILength {
		return fmt.Errorf("is longer than %d characters", MaxURILength)
	}
	if err := checkPlain(s); err != nil {
		return err
	}
	if strings.ContainsAny(s, markupChars+" \\") {
		return errors.New("contains a space or markup characters")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("is not a valid absolute URL")
	}
	if _, err := ASCIIURI(s); err != nil {
		return err
	}
	if err := checkURIHost(u); err != nil {
		return err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if httpsOnly {
			return errors.New("must use https")
		}
	default:
		return errors.New("must be an http or https URL")
	}
	return nil
}

// ASCIIURI returns the ASCII form of a URI: an internationalised host name is converted
// to its IDNA form and the other non-ASCII characters are percent-encoded, so that the URI can go
// to a certificate (a subject alternative name is an IA5 string). A URI that is already ASCII is
// returned unchanged. It fails when the host cannot be converted.
func ASCIIURI(s string) (string, error) {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] > unicode.MaxASCII {
			ascii = false
			break
		}
	}
	if ascii {
		return s, nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", errors.New("is not a valid absolute URL")
	}
	host := u.Hostname()
	if _, ipErr := netip.ParseAddr(host); ipErr != nil {
		if host, err = ToASCIIHost(host); err != nil {
			return "", errors.New("has a host name that cannot be converted to its ASCII form")
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" {
		host += ":" + p
	}
	u.Host = strings.ToLower(host)
	// The query and the fragment are kept as written: encode what is still not ASCII.
	var b strings.Builder
	for _, c := range []byte(u.String()) {
		if c > unicode.MaxASCII {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}

// checkURIHost checks the authority of a public URL: a port, if there is one, is a number from 1
// to 65535; the host is a valid host name (also when it is written in ASCII), not an IP address
// (decimal, octal, hexadecimal or bracketed) and not a name whose last label starts with a digit.
func checkURIHost(u *url.URL) error {
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("has an empty port")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return errors.New("has a port out of range")
		}
	}
	host := u.Hostname()
	if strings.ContainsAny(u.Host, "[]") {
		return errors.New("has an address literal as its host: use a host name")
	}
	ascii, err := ToASCIIHost(host)
	if err != nil {
		return errors.New("has a host name that is not valid")
	}
	return CheckDeclaredHost(ascii)
}
