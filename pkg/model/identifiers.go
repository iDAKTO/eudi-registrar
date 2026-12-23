// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import "strings"

// The comparison form of an identifier is defined over an explicit set of characters, so that no
// library or locale decides it: the database computes the same form with translate() and a list
// of characters (wrp_normalize_identifier_value and wrp_normalize_identifier_type, migration 10),
// and a test runs every code point through both.
//
//   - a value keeps the ASCII letters and digits and nothing else (every other character, ASCII or
//     not, is dropped: spaces, hyphens, dots, slashes, and any character outside ASCII), with the
//     letters in upper case;
//   - a type is trimmed of white space (the characters of unicode.IsSpace) and its ASCII letters are
//     put in upper case; any other character is kept as it is.

// NormalIdentifierValue returns the comparison form of the value of an identifier.
func NormalIdentifierValue(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteByte(c - 'a' + 'A')
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			b.WriteByte(c)
		}
	}
	return b.String()
}

// NormalIdentifierType returns the comparison form of the type of an identifier.
func NormalIdentifierType(s string) string {
	s = strings.TrimSpace(s)
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

// FoldIdentifier returns an identifier of the register (an organisation identifier or the
// organisation identifier of its record) with its ASCII letters in lower case, the form in which
// two such names are compared for equality up to case. Characters outside ASCII are kept as they
// are, so that the database (wrp_fold_identifier) and Go agree on every code point.
func FoldIdentifier(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c - 'A' + 'a'
		}
	}
	return string(b)
}

// alphanumeric is the comparison form of a value.
func alphanumeric(s string) string { return NormalIdentifierValue(s) }

// normalIdentifier is the form in which two identifiers are compared.
func normalIdentifier(id Identifier) (string, string) {
	return NormalIdentifierType(id.Type), NormalIdentifierValue(id.Value)
}

// SharedIdentifier returns an identifier (type and value) that both organisations declare, or the
// organisation identifier they share (reported with the type "organizationIdentifier"). Two
// organisations of the register never share one: an identifier names one legal person.
func SharedIdentifier(a, b *WalletRelyingParty) (Identifier, bool) {
	if a == nil || b == nil {
		return Identifier{}, false
	}
	for _, x := range a.Identifiers {
		xt, xv := normalIdentifier(x)
		if xv == "" {
			continue
		}
		for _, y := range b.Identifiers {
			if yt, yv := normalIdentifier(y); xt == yt && xv == yv {
				return x, true
			}
		}
	}
	if oa, ob := a.ComputeOrganizationIdentifier(), b.ComputeOrganizationIdentifier(); oa != "" && alphanumeric(oa) == alphanumeric(ob) {
		return Identifier{Type: "organizationIdentifier", Value: oa}, true
	}
	return Identifier{}, false
}
