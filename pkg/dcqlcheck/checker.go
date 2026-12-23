// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package dcqlcheck

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"eudi-registrar/pkg/model"
)

// Evaluate evaluates a DCQL Query against declared credentials from a WRPRC payload.
// strictMode indicates whether all alternatives in claim_sets must be covered (strict mode, default true).
func Evaluate(declaredCreds []model.DCQLCredential, query Query, strictMode bool) CheckResult {
	result := CheckResult{
		Verdict:     "OK",
		Credentials: make([]CredentialResult, 0, len(query.Credentials)),
	}

	credStatusByID := make(map[string]bool)
	hasValues := false

	for _, qCred := range query.Credentials {
		cRes := CredentialResult{
			ID:     qCred.ID,
			Format: qCred.Format,
			Status: "OK",
		}

		// Find matching declared credential by format and type (Rule R1)
		var matchedDeclared *model.DCQLCredential
		for _, d := range declaredCreds {
			if !strings.EqualFold(d.Format, qCred.Format) {
				continue
			}
			cRes.FormatMatch = true

			// Check meta type match
			if strings.EqualFold(qCred.Format, "mso_mdoc") {
				if qCred.Meta.DoctypeValue != "" && d.Meta.DoctypeValue != "" {
					if qCred.Meta.DoctypeValue == d.Meta.DoctypeValue {
						cRes.TypeMatch = true
						dc := d
						matchedDeclared = &dc
						break
					}
				}
			} else {
				// sd-jwt: check vct_values
				if len(qCred.Meta.VctValues) > 0 {
					allVctMatch := true
					for _, qVct := range qCred.Meta.VctValues {
						found := false
						for _, dVct := range d.Meta.VctValues {
							if qVct == dVct {
								found = true
								break
							}
						}
						if !found {
							allVctMatch = false
							break
						}
					}
					if allVctMatch {
						cRes.TypeMatch = true
						dc := d
						matchedDeclared = &dc
						break
					}
				}
			}
		}

		// If R1 check failed
		if matchedDeclared == nil {
			cRes.Status = "KO"
			if !cRes.FormatMatch {
				cRes.Error = fmt.Sprintf("Format not allowed: %s", qCred.Format)
			} else if strings.EqualFold(qCred.Format, "mso_mdoc") {
				cRes.Error = fmt.Sprintf("Doctype not allowed: %s", qCred.Meta.DoctypeValue)
			} else {
				cRes.Error = fmt.Sprintf("VCT not allowed: %v", qCred.Meta.VctValues)
			}
			result.Credentials = append(result.Credentials, cRes)
			credStatusByID[qCred.ID] = false

			if result.Verdict == "OK" {
				result.Verdict = "KO"
				result.Rule = "R1"
				if strings.EqualFold(qCred.Format, "mso_mdoc") {
					result.Explanation = "R1 doctype not allowed"
				} else {
					result.Explanation = "R1 vct not allowed"
				}
			}
			continue
		}

		// Rule R3: Credential query without "claims" (OpenID4VP 1.0 §6.1)
		// Compliant because the WRPRC authorises this credential (format + meta match).
		if len(qCred.Claims) == 0 {
			cRes.Status = "OK"
			result.Credentials = append(result.Credentials, cRes)
			credStatusByID[qCred.ID] = true
			if result.Verdict == "OK" && result.Rule == "" {
				result.Rule = "R3"
				result.Explanation = "R3 credential query without claims: credential allowed by the WRPRC"
			}
			continue
		}

		// Evaluate individual claims (Rule R2)
		claimsCoveredByID := make(map[string]bool)
		hasClaimSet := len(qCred.ClaimSets) > 0
		firstR2Reason := ""

		for _, qClaim := range qCred.Claims {
			if len(qClaim.Values) > 0 {
				hasValues = true
			}

			clRes := ClaimResult{
				ID:     qClaim.ID,
				Path:   qClaim.Path,
				Values: qClaim.Values,
			}

			covered, reason := isClaimPathCovered(matchedDeclared.Claims, qClaim.Path)
			clRes.Covered = covered
			if covered {
				clRes.Status = "OK"
				if qClaim.ID != "" {
					claimsCoveredByID[qClaim.ID] = true
				}
			} else {
				clRes.Status = "KO"
				clRes.Error = reason
				cRes.Status = "KO"

				if firstR2Reason == "" {
					firstR2Reason = reason
				}
			}
			cRes.Claims = append(cRes.Claims, clRes)
		}

		// If no claim_sets, individual claim failures trigger Rule R2
		if !hasClaimSet && cRes.Status == "KO" {
			if result.Verdict == "OK" {
				result.Verdict = "KO"
				result.Rule = "R2"
				result.Explanation = firstR2Reason
			}
		}

		// Evaluate claim_sets (Rule R4 - OpenID4VP 1.0 §6.4)
		if hasClaimSet {
			hasValidSet := false
			allSetsValid := true

			for sIdx, set := range qCred.ClaimSets {
				csRes := ClaimSetResult{
					Index:  sIdx,
					Claims: set,
					Valid:  true,
				}

				for _, cid := range set {
					if !claimsCoveredByID[cid] {
						csRes.Valid = false
						csRes.Error = fmt.Sprintf("Claim '%s' out of scope or not covered", cid)
						allSetsValid = false
						break
					}
				}

				if csRes.Valid {
					hasValidSet = true
				}
				cRes.ClaimSets = append(cRes.ClaimSets, csRes)
			}

			// In strict mode (default): every option in claim_sets must be covered (KO-06)
			if strictMode && !allSetsValid {
				cRes.Status = "KO"
				result.Verdict = "KO"
				result.Rule = "R4"
				result.Explanation = "R4 claim_sets with an out-of-scope option (strict mode)"
			} else if !strictMode && !hasValidSet {
				cRes.Status = "KO"
				result.Verdict = "KO"
				result.Rule = "R4"
				result.Explanation = "R4 no claim_sets option is fully covered"
			} else if allSetsValid && result.Verdict == "OK" {
				result.Rule = "R4"
				result.Explanation = "R4 all claim_sets options are fully covered"
			}
		}

		credStatusByID[qCred.ID] = (cRes.Status == "OK")
		result.Credentials = append(result.Credentials, cRes)
	}

	// Evaluate credential_sets (Rule R5 - OpenID4VP 1.0 §6.2)
	for _, cs := range query.CredentialSets {
		if cs.IsRequired() {
			for _, opt := range cs.Options {
				for _, credID := range opt {
					if valid, exists := credStatusByID[credID]; !exists || !valid {
						result.Verdict = "KO"
						result.Rule = "R5"
						result.Explanation = fmt.Sprintf("R5 required credential_sets references a non-compliant credential: %s", credID)
						return result
					}
				}
			}
		}
	}

	// Rule R6: claims with values (OpenID4VP 1.0 §6.3)
	// Values are informational / filter for the wallet, outside conformity verdict.
	if result.Verdict == "OK" {
		if hasValues {
			result.Rule = "R6"
			result.Explanation = "R6 claims with values: restriction outside the verdict, shown only"
		} else if result.Rule == "" {
			result.Rule = "R2"
			result.Explanation = "R2 all requested claims are covered"
		}
	}

	return result
}

// EvaluatePayload parses a raw WRPRC payload JSON and a DCQL query JSON, then evaluates.
func EvaluatePayload(wrprcPayloadJSON []byte, queryJSON []byte, strictMode bool) (CheckResult, error) {
	var payload struct {
		Credentials []model.DCQLCredential `json:"credentials"`
	}
	if err := json.Unmarshal(wrprcPayloadJSON, &payload); err != nil {
		return CheckResult{Verdict: "KO"}, fmt.Errorf("parsing WRPRC payload: %w", err)
	}

	var query Query
	if err := json.Unmarshal(queryJSON, &query); err != nil {
		return CheckResult{Verdict: "KO"}, fmt.Errorf("parsing DCQL query: %w", err)
	}

	return Evaluate(payload.Credentials, query, strictMode), nil
}

// isClaimPathCovered checks if queryPath is covered by any declared claim in declaredClaims.
func isClaimPathCovered(declaredClaims []model.DCQLClaim, queryPath []any) (bool, string) {
	var bestMismatchReason string

	for _, d := range declaredClaims {
		covered, reason := matchPath(d.Path, queryPath)
		if covered {
			return true, ""
		}
		if reason != "" && bestMismatchReason == "" {
			bestMismatchReason = reason
		}
	}

	if bestMismatchReason != "" {
		return false, bestMismatchReason
	}
	return false, "R2 undeclared claim"
}

// matchPath compares a declared path with a query path.
// Rule R2: element by element, same length:
// - string = string
// - integer covered by same integer or null in declared
// - null covered ONLY by null (not covered by integer)
// - no prefix coverage
func matchPath(declared []any, query []any) (bool, string) {
	if len(declared) == 0 || len(query) == 0 {
		return false, "R2 empty path"
	}

	// Check if query is requesting a parent object/prefix while declared specifies children (KO-02)
	// Example: declared is ["place_of_birth", "country"], query is ["place_of_birth"]
	if len(query) < len(declared) {
		isPrefix := true
		for i := 0; i < len(query); i++ {
			if !elementsEqual(declared[i], query[i]) {
				isPrefix = false
				break
			}
		}
		if isPrefix {
			return false, "R2 prefix: whole object while only a sub-element is allowed"
		}
	}

	// Exact length match: same length required (element by element)
	if len(declared) == len(query) {
		for i := 0; i < len(declared); i++ {
			dElem := declared[i]
			qElem := query[i]

			// string = same string
			dStr, dIsStr := dElem.(string)
			qStr, qIsStr := qElem.(string)
			if dIsStr && qIsStr {
				if dStr != qStr {
					return false, ""
				}
				continue
			}

			// integer covered by the same integer or by null in declared
			qInt, qIsInt := toInt(qElem)
			if qIsInt && qInt >= 0 {
				if dElem == nil {
					// integer covered by null (wildcard)
					continue
				}
				dInt, dIsInt := toInt(dElem)
				if dIsInt && dInt == qInt {
					// integer covered by the same integer
					continue
				}
				return false, ""
			}

			// null covered only by null
			if qElem == nil {
				if dElem == nil {
					continue
				}
				if isNonNegativeInt(dElem) {
					return false, "R2 null requested while the WRPRC declares only an index"
				}
				return false, ""
			}

			return false, ""
		}
		return true, ""
	}

	return false, ""
}

func elementsEqual(a, b any) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}

	// Check string comparison
	aStr, aIsStr := a.(string)
	bStr, bIsStr := b.(string)
	if aIsStr && bIsStr {
		return aStr == bStr
	}

	// Check numeric comparison
	aNum, aIsNum := toInt(a)
	bNum, bIsNum := toInt(b)
	if aIsNum && bIsNum {
		return aNum == bNum
	}

	return false
}

func isNonNegativeInt(v any) bool {
	n, ok := toInt(v)
	return ok && n >= 0
}

func toInt(v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	switch val := v.(type) {
	case int:
		return int64(val), true
	case int64:
		return val, true
	case int32:
		return int64(val), true
	case float64:
		if val >= 0 && val == math.Trunc(val) {
			return int64(val), true
		}
		return 0, false
	case json.Number:
		n, err := val.Int64()
		if err == nil {
			return n, true
		}
		return 0, false
	}
	return 0, false
}
