// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package dcqlcheck

import "encoding/json"

// Query represents a top-level DCQL presentation query (OpenID4VP 1.0 §6).
type Query struct {
	Credentials    []CredentialQuery    `json:"credentials"`
	CredentialSets []CredentialSetQuery `json:"credential_sets,omitempty"`
}

// UnmarshalJSON supports both OpenID4VP 1.0 §6.2 objects and shorthand [][]string.
func (q *Query) UnmarshalJSON(data []byte) error {
	type Alias Query
	var raw struct {
		Credentials    []CredentialQuery `json:"credentials"`
		CredentialSets json.RawMessage   `json:"credential_sets,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	q.Credentials = raw.Credentials

	if len(raw.CredentialSets) > 0 && string(raw.CredentialSets) != "null" {
		var sets []CredentialSetQuery
		if err := json.Unmarshal(raw.CredentialSets, &sets); err == nil && len(sets) > 0 && (len(sets[0].Options) > 0 || sets[0].Required != nil) {
			q.CredentialSets = sets
		} else {
			var directOptions [][]string
			if err := json.Unmarshal(raw.CredentialSets, &directOptions); err == nil {
				req := true
				q.CredentialSets = []CredentialSetQuery{
					{
						Options:  directOptions,
						Required: &req,
					},
				}
			}
		}
	}
	return nil
}

// CredentialSetQuery represents a credential set option group in DCQL (OpenID4VP 1.0 §6.2).
type CredentialSetQuery struct {
	Options  [][]string `json:"options"`
	Required *bool      `json:"required,omitempty"`
}

// IsRequired returns true if the set is required (default true per OpenID4VP 1.0 §6.2).
func (c *CredentialSetQuery) IsRequired() bool {
	if c.Required == nil {
		return true
	}
	return *c.Required
}

// CredentialQuery represents a credential requested in a DCQL query (OpenID4VP 1.0 §6.1).
type CredentialQuery struct {
	ID        string       `json:"id"`
	Format    string       `json:"format"`
	Meta      QueryMeta    `json:"meta"`
	Claims    []ClaimQuery `json:"claims,omitempty"`
	ClaimSets [][]string   `json:"claim_sets,omitempty"`
}

// QueryMeta represents meta filters in a credential query.
type QueryMeta struct {
	VctValues    []string `json:"vct_values,omitempty"`
	DoctypeValue string   `json:"doctype_value,omitempty"`
}

// ClaimQuery represents a requested claim in a DCQL query (OpenID4VP 1.0 §6.3).
type ClaimQuery struct {
	ID             string `json:"id,omitempty"`
	Path           []any  `json:"path"`
	Values         []any  `json:"values,omitempty"`
	IntentToRetain *bool  `json:"intent_to_retain,omitempty"`
}

// CheckResult represents the detailed evaluation verdict of a DCQL query against a WRPRC.
type CheckResult struct {
	Verdict     string             `json:"verdict"` // "OK" or "KO"
	Rule        string             `json:"rule,omitempty"`
	Explanation string             `json:"explanation,omitempty"`
	Credentials []CredentialResult `json:"credentials,omitempty"`
}

// CredentialResult represents evaluation details for a specific credential query.
type CredentialResult struct {
	ID          string           `json:"id"`
	Format      string           `json:"format"`
	FormatMatch bool             `json:"format_match"`
	TypeMatch   bool             `json:"type_match"`
	Claims      []ClaimResult    `json:"claims,omitempty"`
	ClaimSets   []ClaimSetResult `json:"claim_sets,omitempty"`
	Status      string           `json:"status"` // "OK" or "KO"
	Error       string           `json:"error,omitempty"`
}

// ClaimResult represents evaluation details for a specific claim query.
type ClaimResult struct {
	ID      string `json:"id,omitempty"`
	Path    []any  `json:"path"`
	Values  []any  `json:"values,omitempty"`
	Covered bool   `json:"covered"`
	Status  string `json:"status"` // "OK" or "KO"
	Error   string `json:"error,omitempty"`
}

// ClaimSetResult represents evaluation details for an alternative claim set option (OpenID4VP 1.0 §6.4).
type ClaimSetResult struct {
	Index  int      `json:"index"`
	Claims []string `json:"claims"`
	Valid  bool     `json:"valid"`
	Error  string   `json:"error,omitempty"`
}
