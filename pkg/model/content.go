// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// registeredContent is what an organisation declares: identity, entitlements, contacts, services and
// intended uses. It leaves out what the registrar writes about the record: the certificates and
// their delivery dates, the status history and its notification dates, the version, the dates and
// the registry address. A request is prepared against this content, not against the stored version
// number, which every write raises.
type registeredContent struct {
	Identifier                  string                      `json:"identifier"`
	LegalName                   string                      `json:"legalName"`
	TradeName                   string                      `json:"tradeName"`
	Identifiers                 []Identifier                `json:"identifiers"`
	Country                     string                      `json:"country"`
	URL                         string                      `json:"url"`
	IsPSB                       bool                        `json:"isPSB"`
	LegalRepresentative         *LegalRepresentative        `json:"legalRepresentative"`
	NoOtherNationalRegistration bool                        `json:"noOtherNationalRegistration"`
	SupervisoryAuthority        SupervisoryAuthority        `json:"supervisoryAuthority"`
	PostalAddress               *PostalAddress              `json:"postalAddress"`
	Contact                     *ElectronicAddress          `json:"contact"`
	IsIntermediary              bool                        `json:"isIntermediary"`
	UsesIntermediaries          []string                    `json:"usesIntermediaries"`
	Services                    []WalletRelyingPartyService `json:"services"`
}

// ContentDigest returns a fingerprint of the registered content of the organisation (see
// registeredContent). Two records have the same digest when they declare the same thing, whatever
// the registrar wrote about them since: handing out a key, recording that a notice was delivered,
// issuing or revoking a certificate or suspending and resuming do not change it. Absent, null,
// empty and empty-list values are the same value.
func (wrp *WalletRelyingParty) ContentDigest() string {
	if wrp == nil {
		return ""
	}
	raw, err := json.Marshal(registeredContent{
		Identifier: wrp.Identifier, LegalName: wrp.LegalName, TradeName: wrp.TradeName,
		Identifiers: wrp.Identifiers, Country: wrp.Country, URL: wrp.URL, IsPSB: wrp.IsPSB,
		LegalRepresentative: wrp.LegalRepresentative, NoOtherNationalRegistration: wrp.NoOtherNationalRegistration,
		SupervisoryAuthority: wrp.SupervisoryAuthority, PostalAddress: wrp.PostalAddress, Contact: wrp.Contact,
		IsIntermediary: wrp.IsIntermediary, UsesIntermediaries: wrp.UsesIntermediaries, Services: wrp.Services,
	})
	if err != nil {
		return ""
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return ""
	}
	canonical, err := json.Marshal(dropEmpty(generic))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// dropEmpty removes null, empty strings, empty lists and empty objects from a decoded JSON value.
// Maps are marshalled with sorted keys, so the result is canonical.
func dropEmpty(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			if c := dropEmpty(e); c != nil {
				out[k] = c
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, e := range t {
			out = append(out, dropEmpty(e))
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case string:
		if t == "" {
			return nil
		}
	}
	return v
}

// SetBase records the registered record a request is prepared on: its version, for display, and
// its content digest, which decides whether the request is still current. A nil record (a
// creation) clears both.
func (r *Request) SetBase(registered *WalletRelyingParty) {
	if registered == nil {
		r.BaseVersion, r.BaseContent, r.AlternateBaseContents = 0, "", nil
		return
	}
	r.BaseVersion = registered.Version
	r.BaseContent = registered.ContentDigest()
	r.AlternateBaseContents = nil
}

// BaseIsCurrent reports whether the request was prepared on the content that is registered now. A
// request that carries a content digest is current as long as the registered content is the same,
// whatever its version number; one filed before the digest existed is current only on the same
// version.
func (r *Request) BaseIsCurrent(registered *WalletRelyingParty) bool {
	if registered == nil {
		return true
	}
	if r.BaseContent != "" {
		digest := registered.ContentDigest()
		if r.BaseContent == digest {
			return true
		}
		for _, alt := range r.AlternateBaseContents {
			if alt == digest {
				return true
			}
		}
		return false
	}
	return r.BaseVersion <= 0 || r.BaseVersion == registered.Version
}
