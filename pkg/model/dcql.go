// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"encoding/json"
	"strings"
)

// DCQLMeta represents DCQL metadata for a requested credential.
type DCQLMeta struct {
	VctValues    []string `json:"vct_values,omitempty"`
	DoctypeValue string   `json:"doctype_value,omitempty"`
}

// DCQLClaim represents a claim in DCQL / TS5 output format (path only).
type DCQLClaim struct {
	ID   string `json:"id,omitempty"`
	Path []any  `json:"path"`
}

// UnmarshalJSON implements tolerant JSON unmarshaling for DCQLClaim.
func (dc *DCQLClaim) UnmarshalJSON(b []byte) error {
	var raw struct {
		ID   string `json:"id,omitempty"`
		Path any    `json:"path"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	dc.ID = raw.ID
	path, err := NormalizePath(raw.Path)
	if err != nil {
		return err
	}
	dc.Path = path
	return nil
}

// MarshalJSON ensures Path is never serialized as null.
func (dc DCQLClaim) MarshalJSON() ([]byte, error) {
	type Alias DCQLClaim
	if dc.Path == nil {
		dc.Path = []any{}
	}
	return json.Marshal((Alias)(dc))
}

// DCQLCredential represents a credential formatted for DCQL / TS5 / WRPRC.
type DCQLCredential struct {
	ID     string      `json:"id,omitempty"`
	Format string      `json:"format"`
	Meta   DCQLMeta    `json:"meta"`
	Claims []DCQLClaim `json:"claims"`
}

// ToDCQLCredential converts an internal model.Credential to a DCQLCredential.
func ToDCQLCredential(cred Credential) DCQLCredential {
	meta := DCQLMeta{}
	switch cred.Format {
	case "mso_mdoc":
		meta.DoctypeValue = cred.Type
	case "dc+sd-jwt", "sd-jwt-vc":
		if cred.Type != "" {
			meta.VctValues = []string{cred.Type}
		}
	default:
		if strings.HasPrefix(cred.Type, "urn:") {
			meta.VctValues = []string{cred.Type}
		} else if cred.Type != "" {
			meta.DoctypeValue = cred.Type
		}
	}

	claims := make([]DCQLClaim, 0, len(cred.Claims))
	for _, c := range cred.Claims {
		p := c.Path
		if p == nil {
			p = []any{}
		}
		claims = append(claims, DCQLClaim{
			Path: p,
		})
	}

	return DCQLCredential{
		Format: cred.Format,
		Meta:   meta,
		Claims: claims,
	}
}

// ToDCQLCredentials converts a slice of internal model.Credential to DCQLCredentials.
func ToDCQLCredentials(creds []Credential) []DCQLCredential {
	out := make([]DCQLCredential, 0, len(creds))
	for _, c := range creds {
		out = append(out, ToDCQLCredential(c))
	}
	return out
}
