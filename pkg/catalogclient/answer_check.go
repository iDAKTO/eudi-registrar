// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package catalogclient

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"

	"eudi-registrar/pkg/model"
)

// Bounds of what the registrar accepts from the catalogue. The version and the claim paths of an
// answer end up in the register and in certificates: a catalogue that answers beyond these is not
// believed.
const (
	maxCatalogVersionLen = 128
	maxStatusLen         = 32
	maxClaimPathLen      = 16
	maxPathElementLen    = 256
	maxListedAttestation = 5000
)

var catalogVersionPattern = regexp.MustCompile(`^[A-Za-z0-9._:+-]+$`)

// validCatalogVersion reports whether a catalogue version is empty or a short token of letters,
// digits and . _ : + - only.
func validCatalogVersion(v string) bool {
	return v == "" || (len(v) <= maxCatalogVersionLen && catalogVersionPattern.MatchString(v))
}

// CheckValidateResponse checks that the catalogue's answer to a validation matches the question and
// stays within bounds: the version is a short token; there are as many credentials, and as many
// claims in a credential, as were asked (a shorter answer would leave claims unchecked), and every
// claim asked is answered once, matched by its path; an identifier that the answer carries is the one that was
// sent; the doctype and the status are short; every claim path is a short list of strings, integers
// and nulls, whose strings are short and free of control characters.
func CheckValidateResponse(req *ValidateRequest, res *ValidateResponse) error {
	if req == nil || res == nil {
		return fmt.Errorf("%w: no question or no answer", ErrInvalidAnswer)
	}
	if !validCatalogVersion(res.CatalogVersion) {
		return fmt.Errorf("%w: the catalogue version is not acceptable", ErrInvalidAnswer)
	}
	if len(res.Credentials) != len(req.Credentials) {
		return fmt.Errorf("%w: %d credentials for %d asked", ErrInvalidAnswer, len(res.Credentials), len(req.Credentials))
	}
	for i, vc := range res.Credentials {
		asked := req.Credentials[i]
		if vc.ID != "" && vc.ID != asked.ID {
			return fmt.Errorf("%w: credential %d does not carry the identifier that was sent", ErrInvalidAnswer, i)
		}
		if len(vc.Doctype) > maxDoctypeLen {
			return fmt.Errorf("%w: doctype of credential %d is too long", ErrInvalidAnswer, i)
		}
		if len(vc.Claims) != len(asked.Claims) {
			return fmt.Errorf("%w: %d claims for %d asked in credential %d", ErrInvalidAnswer, len(vc.Claims), len(asked.Claims), i)
		}
		for j, cl := range vc.Claims {
			if len(cl.Status) > maxStatusLen {
				return fmt.Errorf("%w: status of claim %d of credential %d is too long", ErrInvalidAnswer, j, i)
			}
			if err := checkClaimPath(cl.Path); err != nil {
				return fmt.Errorf("%w: claim %d of credential %d: %v", ErrInvalidAnswer, j, i, err)
			}
		}
		if _, err := MatchClaims(asked.Claims, vc.Claims); err != nil {
			return fmt.Errorf("%w: credential %d: %v", ErrInvalidAnswer, i, err)
		}
	}
	return nil
}

// MatchClaims pairs each claim that was asked with the claim of the answer that has the same path,
// and returns, for each asked claim, the index of its answer. Each answered claim is used once; an
// asked claim with no answer of the same path is an error. The answer is never read by position.
func MatchClaims(asked []DCQLClaim, answered []ValidatedClaim) ([]int, error) {
	free := make(map[string][]int, len(answered))
	for i, cl := range answered {
		k := claimPathKey(cl.Path)
		free[k] = append(free[k], i)
	}
	out := make([]int, len(asked))
	for i, cl := range asked {
		k := claimPathKey(cl.Path)
		idx := free[k]
		if len(idx) == 0 {
			return nil, fmt.Errorf("no answer for claim %d", i)
		}
		out[i] = idx[0]
		free[k] = idx[1:]
	}
	return out, nil
}

func claimPathKey(path []any) string {
	b, err := json.Marshal(path)
	if err != nil {
		return fmt.Sprintf("%v", path)
	}
	return string(b)
}

func checkClaimPath(path []any) error {
	if len(path) > maxClaimPathLen {
		return fmt.Errorf("path of %d elements", len(path))
	}
	for _, el := range path {
		switch v := el.(type) {
		case nil:
		case string:
			// The path of the answer is stored and signed in place of the declared one: an element
			// follows the rule of a declared path element (model.CheckToken: no control,
			// bidirectional or zero-width character, no markup, no space).
			if len(v) > maxPathElementLen {
				return fmt.Errorf("a path element is too long")
			}
			if err := model.CheckToken(v, maxPathElementLen); err != nil {
				return fmt.Errorf("a path element %s", err)
			}
		case float64:
			if v < 0 || v != math.Trunc(v) || v > math.MaxInt32 {
				return fmt.Errorf("a path index is not a small non-negative integer")
			}
		case int:
			if v < 0 || v > math.MaxInt32 {
				return fmt.Errorf("a path index is not a small non-negative integer")
			}
		default:
			return fmt.Errorf("a path element is neither a string, an integer nor null")
		}
	}
	return nil
}

// CheckVersionResponse checks the answer of the version endpoint: a short version, a bounded
// number of doctypes, each short.
func CheckVersionResponse(ver *VersionResponse) error {
	if ver == nil {
		return fmt.Errorf("%w: no answer", ErrInvalidAnswer)
	}
	if !validCatalogVersion(ver.CatalogVersion) {
		return fmt.Errorf("%w: the catalogue version is not acceptable", ErrInvalidAnswer)
	}
	if len(ver.Doctypes) > maxListedAttestation {
		return fmt.Errorf("%w: %d doctypes listed", ErrInvalidAnswer, len(ver.Doctypes))
	}
	for i, d := range ver.Doctypes {
		if len(d) > maxDoctypeLen {
			return fmt.Errorf("%w: doctype %d of the version has a value that is too long", ErrInvalidAnswer, i)
		}
	}
	return nil
}

// CheckAttestationList checks the list of attestations the catalogue answers: a short version, a
// bounded number of entries, short values.
func CheckAttestationList(list *AttestationListResponse) error {
	if list == nil {
		return fmt.Errorf("%w: no answer", ErrInvalidAnswer)
	}
	if !validCatalogVersion(list.CatalogVersion) {
		return fmt.Errorf("%w: the catalogue version is not acceptable", ErrInvalidAnswer)
	}
	if len(list.Attestations) > maxListedAttestation {
		return fmt.Errorf("%w: %d attestations listed", ErrInvalidAnswer, len(list.Attestations))
	}
	for i, a := range list.Attestations {
		if len(a.Doctype) > maxDoctypeLen || len(a.Type) > maxDoctypeLen || len(a.Format) > maxStatusLen {
			return fmt.Errorf("%w: entry %d of the list has a value that is too long", ErrInvalidAnswer, i)
		}
	}
	return nil
}
