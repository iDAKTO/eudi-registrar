// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"encoding/base64"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"eudi-registrar/pkg/model"
)

// ErrInvalidCursor is returned by ListWRPs for a cursor it did not issue. A cursor that cannot be
// read must never restart the listing: a caller that follows the cursors would loop for ever.
var ErrInvalidCursor = errors.New("invalid pagination cursor")

// encodeWRPCursor returns the cursor that resumes the listing after the given identifier.
func encodeWRPCursor(lastID string) string {
	return base64.StdEncoding.EncodeToString([]byte(lastID))
}

// decodeWRPCursor returns the identifier after which the listing resumes ("" for no cursor).
func decodeWRPCursor(cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	decoded, err := base64.StdEncoding.DecodeString(cursor)
	if err != nil || len(decoded) == 0 || len(decoded) > maxCursorIdentifierBytes || !utf8.Valid(decoded) {
		return "", ErrInvalidCursor
	}
	for _, r := range string(decoded) {
		if unicode.IsControl(r) {
			return "", ErrInvalidCursor
		}
	}
	return string(decoded), nil
}

// maxCursorIdentifierBytes bounds the identifier a cursor may carry: no organisation identifier
// comes near it.
const maxCursorIdentifierBytes = 512

// EncodeWRPCursor returns the cursor that resumes a listing after the given identifier.
func EncodeWRPCursor(lastID string) string { return encodeWRPCursor(lastID) }

// DecodeWRPCursor returns the identifier after which a listing resumes; ErrInvalidCursor for a
// cursor that cannot be read.
func DecodeWRPCursor(cursor string) (string, error) { return decodeWRPCursor(cursor) }

// needsContentFilter reports whether the filter has a criterion that is evaluated on the decoded
// record (the others are evaluated by the database or by the index).
func (f WRPFilter) needsContentFilter() bool {
	return f.Identifier != "" || f.LegalName != "" || f.TradeName != "" || f.Entitlement != "" ||
		f.AttestationType != "" || f.ClaimPath != ""
}

// matchesContent reports whether a decoded organisation satisfies the criteria of the filter
// that need the record itself: the identifier, the names, an entitlement, an attestation type
// or a claim path.
func (f WRPFilter) matchesContent(wrp *model.WalletRelyingParty) bool {
	if f.Identifier != "" && !strings.Contains(strings.ToLower(wrp.Identifier), strings.ToLower(f.Identifier)) {
		return false
	}
	if f.LegalName != "" && !strings.Contains(strings.ToLower(wrp.LegalName), strings.ToLower(f.LegalName)) {
		return false
	}
	if f.TradeName != "" && !strings.Contains(strings.ToLower(wrp.TradeName), strings.ToLower(f.TradeName)) {
		return false
	}
	if f.Entitlement != "" {
		has := false
		for _, s := range wrp.Services {
			for _, e := range s.Entitlements {
				if strings.EqualFold(e, f.Entitlement) {
					has = true
				}
			}
		}
		if !has {
			return false
		}
	}
	if f.AttestationType != "" || f.ClaimPath != "" {
		has := false
		for _, s := range wrp.Services {
			for _, iu := range s.IntendedUses {
				for _, cr := range iu.Credentials {
					if f.AttestationType != "" && strings.Contains(strings.ToLower(cr.Type), strings.ToLower(f.AttestationType)) {
						has = true
					}
					if f.ClaimPath != "" {
						for _, cl := range cr.Claims {
							if cl.MatchesPath(f.ClaimPath) {
								has = true
							}
						}
					}
				}
			}
		}
		if !has {
			return false
		}
	}
	return true
}
