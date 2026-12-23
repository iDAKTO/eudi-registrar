// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// maxMailboxLocalLength is the longest local part of an address (RFC 5321 section 4.5.3.1.1).
const maxMailboxLocalLength = 64

var mailDomainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// isAtext reports whether c is allowed in an unquoted local part (RFC 5322 section 3.2.3).
func isAtext(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-/=?^_`{|}~", c) >= 0
}

// isDeclaredLocalChar reports whether c may be in the local part of an address that is declared
// to the registrar: letters, digits and . _ + - ' only. The other characters of RFC 5322 (% ! |
// / ` { } ? ...) are valid but old relays read some of them as routing or as a pipe.
func isDeclaredLocalChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte(".'_+-", c) >= 0
}

// CheckDeclaredLocalPart refuses an address whose local part has a character that a declared
// address does not use (see isDeclaredLocalChar). It does not read the rest of the address.
func CheckDeclaredLocalPart(address string) error {
	local := address
	if at := strings.LastIndex(address, "@"); at >= 0 {
		local = address[:at]
	}
	for i := 0; i < len(local); i++ {
		if !isDeclaredLocalChar(local[i]) {
			return errors.New("has a character in its local part that is not allowed: use letters, digits and . _ + - '")
		}
	}
	return nil
}

// NormalizeDeclaredMailbox is NormalizeMailbox for an address that is typed or imported into the
// registrar: it also refuses the characters that a declared local part does not use (see
// isDeclaredLocalChar) and a domain that is reserved or internal (CheckDeclaredHost). Notices
// are sent with NormalizeMailbox, so that an address stored before these rules stays usable.
func NormalizeDeclaredMailbox(raw string) (string, error) {
	return normalizeMailbox(raw, true)
}

// NormalizeMailbox is the one rule for an address the registrar writes to a certificate or
// sends mail to: registration, "send again" and the sending itself all call it, so that an
// address accepted at one place is never refused at another.
//
// The address must be one bare mailbox: an ASCII local part made of the characters of an
// unquoted local part (RFC 5322 dot-atom: letters, digits and ! # $ % & ' * + - / = ? ^ _ `
// { | } ~, with dots between non-empty parts), no quoted string, no comment, no display name,
// no address literal ("user@[192.0.2.1]"), and a domain that is a host name. An
// internationalised domain is converted to its ASCII form (IDNA); the result has the domain
// in lower case and is what is written to a certificate, to the headers and to the SMTP
// commands. The registrar does not negotiate SMTPUTF8, so a local part that is not ASCII is
// refused. An address that cannot be converted is refused with the reason.
//
// Every character of the result is printable ASCII with no space, no angle bracket, no
// quote, no comma, no colon, no semicolon, no parenthesis and no backslash, so it cannot add
// a header line, a recipient or an SMTP command; the characters that matter in HTML (& and ')
// are escaped by the HTML writers, which escape every value.
func NormalizeMailbox(raw string) (string, error) {
	return normalizeMailbox(raw, false)
}

func normalizeMailbox(raw string, declared bool) (string, error) {
	if raw == "" {
		return "", errors.New("is empty")
	}
	if len(raw) > MaxEmailLength*4 { // a bound before any conversion; the result is bounded below
		return "", fmt.Errorf("is longer than %d characters", MaxEmailLength)
	}
	if err := checkPlain(raw); err != nil {
		return "", err
	}
	at := strings.LastIndex(raw, "@")
	if at <= 0 || at == len(raw)-1 {
		return "", errors.New("is not a valid e-mail address")
	}
	local, domain := raw[:at], raw[at+1:]
	if len(local) > maxMailboxLocalLength {
		return "", fmt.Errorf("has a local part longer than %d characters", maxMailboxLocalLength)
	}
	for i := 0; i < len(local); i++ {
		c := local[i]
		if c > 0x7f {
			return "", errors.New("has a local part that is not ASCII: addresses with an internationalised local part cannot be notified")
		}
		if c != '.' && !isAtext(c) {
			return "", errors.New("has a character in its local part that an unquoted local part cannot have")
		}
	}
	if declared {
		if err := CheckDeclaredLocalPart(local); err != nil {
			return "", err
		}
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return "", errors.New("has a local part with a misplaced dot")
	}
	if strings.ContainsAny(domain, "[]") {
		return "", errors.New("has an address literal as its domain: use a host name")
	}
	ascii, err := ToASCIIHost(domain)
	if err != nil {
		return "", errors.New("has a domain that is not valid or cannot be converted to its ASCII form")
	}
	if len(ascii) > 253 {
		return "", errors.New("has a domain longer than 253 characters")
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) > 63 || !mailDomainLabel.MatchString(label) {
			return "", errors.New("has a domain that is not a valid host name")
		}
	}
	if err := CheckPublicDomain(ascii); err != nil {
		return "", err
	}
	if declared {
		if err := CheckReservedName(ascii); err != nil {
			return "", err
		}
	}
	out := local + "@" + ascii
	if len(out) > MaxEmailLength {
		return "", fmt.Errorf("is longer than %d characters", MaxEmailLength)
	}
	return out, nil
}
