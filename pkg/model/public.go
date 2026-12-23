// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"time"
)

// PublicClaim represents a claim in the public projection.
// Strictly conforms to spec/ts5/data-model.schema.json (#/definitions/Claim: only "path" as an array).
type PublicClaim = DCQLClaim

// PublicCredential represents a credential in the public projection.
type PublicCredential = DCQLCredential

// PublicIntendedUse represents an intended use in the public projection.
type PublicIntendedUse struct {
	IntendedUseID string             `json:"intendedUseIdentifier"`
	Purpose       []LanguageString   `json:"purpose"`
	PrivacyPolicy Policy             `json:"privacyPolicy"`
	Credentials   []PublicCredential `json:"credentials"`
	CreatedAt     string             `json:"createdAt,omitempty"`
	RevokedAt     string             `json:"revokedAt,omitempty"`
	Status        string             `json:"status,omitempty"`
}

// PublicService represents a service in the public projection.
type PublicService struct {
	ServiceIdentifier    string                `json:"serviceIdentifier"`
	ServiceTradeName     string                `json:"serviceTradeName"`
	ServiceDescription   [][]LanguageString    `json:"srvDescription,omitempty"`
	SupportURI           string                `json:"supportURI,omitempty"`
	Contact              *ElectronicAddress    `json:"contact,omitempty"`
	Entitlements         []string              `json:"entitlements"`
	SubEntitlements      []string              `json:"subEntitlements,omitempty"`
	DNSNames             []string              `json:"dnsNames,omitempty"`
	IntendedUses         []PublicIntendedUse   `json:"intendedUses,omitempty"`
	ProvidesAttestations []ProvidedAttestation `json:"providesAttestations,omitempty"`
	ServedWRPServices    []string              `json:"servedWRPServices,omitempty"`
	Status               string                `json:"status"`
}

// PublicCertificate represents current and historical certificates in the public projection (Annex II §2.1(c)).
type PublicCertificate struct {
	ID        string `json:"id"`
	Type      string `json:"type"` // "WRPAC" or "WRPRC"
	ServiceID string `json:"serviceId,omitempty"`
	IUseID    string `json:"intendedUseId,omitempty"`
	SerialHex string `json:"serialHex,omitempty"`
	IssuedAt  string `json:"issuedAt"`
	ExpiresAt string `json:"expiresAt"`
	RevokedAt string `json:"revokedAt,omitempty"`
	Status    string `json:"status"` // "VALID", "EXPIRING", "EXPIRED", "REVOKED"
}

// PublicWalletRelyingParty is the strict whitelist projection for public API responses.
// Excluded by design (Section 1.5, Annex I §4, Annex II §2.1(c)):
// - postalAddress (strictly omitted)
// - legalRepresentative (internal mandate)
// - noOtherNationalRegistration (internal attestation)
// - evidence (internal documents)
// - internal statusHistory details (reasons, proportionality assessments, notification timestamps).
//
// Conforms directly to spec/ts5/data-model.schema.json.
type PublicWalletRelyingParty struct {
	Identifier           string               `json:"identifier"`
	LegalName            string               `json:"legalName"`
	TradeName            string               `json:"tradeName,omitempty"`
	Identifiers          []Identifier         `json:"identifiers,omitempty"`
	Country              string               `json:"country"`
	URL                  string               `json:"url,omitempty"`
	IsPSB                bool                 `json:"isPSB"`
	SupervisoryAuthority SupervisoryAuthority `json:"supervisoryAuthority"`
	Contact              *ElectronicAddress   `json:"contact,omitempty"`
	RegistryURI          string               `json:"registryURI"`
	IsIntermediary       bool                 `json:"isIntermediary,omitempty"`
	UsesIntermediaries   []string             `json:"usesIntermediaries,omitempty"`
	Services             []PublicService      `json:"services"`
	Certificates         []PublicCertificate  `json:"certificates,omitempty"`
	Status               string               `json:"status"`
	RegisteredAt         string               `json:"registeredAt"`
	UpdatedAt            string               `json:"updatedAt"`
}

// ProjectToPublic builds the public representation of a WRP using an explicit whitelist.
// No internal fields or physical address can ever leak. The status is published in its normalised
// form (REGISTERED, SUSPENDED, CANCELLED). An organisation whose stored status is none of these
// has no public record: nil is returned, because no value of the format says "unknown" and a
// value outside the format could be read as registered.
func ProjectToPublic(wrp *WalletRelyingParty) *PublicWalletRelyingParty {
	if wrp == nil || !IsKnownWRPStatus(wrp.Status) {
		return nil
	}

	pub := &PublicWalletRelyingParty{
		Identifier:           wrp.Identifier,
		LegalName:            wrp.LegalName,
		TradeName:            wrp.TradeName,
		Country:              wrp.Country,
		URL:                  wrp.URL,
		IsPSB:                wrp.IsPSB,
		SupervisoryAuthority: wrp.SupervisoryAuthority,
		RegistryURI:          wrp.RegistryURI,
		IsIntermediary:       wrp.IsIntermediary,
		Status:               CanonicalWRPStatus(wrp.Status),
		RegisteredAt:         wrp.RegisteredAt.Format(time.RFC3339),
		UpdatedAt:            wrp.UpdatedAt.Format(time.RFC3339),
	}

	if wrp.Contact != nil {
		pub.Contact = &ElectronicAddress{
			Email: wrp.Contact.Email,
			Phone: wrp.Contact.Phone,
			URI:   wrp.Contact.URI,
		}
	}

	if len(wrp.Identifiers) > 0 {
		pub.Identifiers = make([]Identifier, len(wrp.Identifiers))
		copy(pub.Identifiers, wrp.Identifiers)
	}

	if len(wrp.UsesIntermediaries) > 0 {
		pub.UsesIntermediaries = make([]string, len(wrp.UsesIntermediaries))
		copy(pub.UsesIntermediaries, wrp.UsesIntermediaries)
	}

	// Project services
	pub.Services = make([]PublicService, 0, len(wrp.Services))
	for _, s := range wrp.Services {
		ps := PublicService{
			ServiceIdentifier: s.ServiceIdentifier,
			ServiceTradeName:  s.ServiceTradeName,
			SupportURI:        s.SupportURI,
			Status:            s.Status,
		}
		if s.Contact != nil {
			ps.Contact = &ElectronicAddress{
				Email: s.Contact.Email,
				Phone: s.Contact.Phone,
				URI:   s.Contact.URI,
			}
		}
		if len(s.ServiceDescription) > 0 {
			descCopy := make([]LanguageString, len(s.ServiceDescription))
			copy(descCopy, s.ServiceDescription)
			ps.ServiceDescription = [][]LanguageString{descCopy}
		}
		if len(s.Entitlements) > 0 {
			ps.Entitlements = make([]string, len(s.Entitlements))
			copy(ps.Entitlements, s.Entitlements)
		}
		if len(s.SubEntitlements) > 0 {
			ps.SubEntitlements = make([]string, len(s.SubEntitlements))
			copy(ps.SubEntitlements, s.SubEntitlements)
		}
		if len(s.DNSNames) > 0 {
			ps.DNSNames = make([]string, len(s.DNSNames))
			copy(ps.DNSNames, s.DNSNames)
		}
		if len(s.ProvidesAttestations) > 0 {
			ps.ProvidesAttestations = make([]ProvidedAttestation, len(s.ProvidesAttestations))
			copy(ps.ProvidesAttestations, s.ProvidesAttestations)
		}
		if len(s.ServedWRPServices) > 0 {
			ps.ServedWRPServices = make([]string, len(s.ServedWRPServices))
			copy(ps.ServedWRPServices, s.ServedWRPServices)
		}

		// Project intended uses (strip displayName from claims to conform strictly to TS5 schema)
		ps.IntendedUses = make([]PublicIntendedUse, 0, len(s.IntendedUses))
		for _, u := range s.IntendedUses {
			pu := PublicIntendedUse{
				IntendedUseID: u.IntendedUseID,
				PrivacyPolicy: u.PrivacyPolicy,
				Status:        u.Status,
			}
			if !u.CreatedAt.IsZero() {
				pu.CreatedAt = u.CreatedAt.Format(time.RFC3339)
			}
			if u.RevokedAt != nil {
				pu.RevokedAt = u.RevokedAt.Format(time.RFC3339)
			}
			if len(u.Purpose) > 0 {
				pu.Purpose = make([]LanguageString, len(u.Purpose))
				copy(pu.Purpose, u.Purpose)
			}
			pu.Credentials = ToDCQLCredentials(u.Credentials)
			ps.IntendedUses = append(ps.IntendedUses, pu)
		}
		pub.Services = append(pub.Services, ps)
	}

	// Project current and historical certificates
	if len(wrp.Certificates) > 0 {
		pub.Certificates = make([]PublicCertificate, 0, len(wrp.Certificates))
		for _, c := range wrp.Certificates {
			pc := PublicCertificate{
				ID:        c.ID,
				Type:      c.Type,
				ServiceID: c.ServiceID,
				IUseID:    c.IUseID,
				SerialHex: c.SerialHex,
				Status:    c.Status,
			}
			if !c.IssuedAt.IsZero() {
				pc.IssuedAt = c.IssuedAt.Format(time.RFC3339)
			}
			if !c.ExpiresAt.IsZero() {
				pc.ExpiresAt = c.ExpiresAt.Format(time.RFC3339)
			}
			if c.RevokedAt != nil {
				pc.RevokedAt = c.RevokedAt.Format(time.RFC3339)
			}
			pub.Certificates = append(pub.Certificates, pc)
		}
	}

	return pub
}

// ProjectServiceToPublic projects a single service for GET /wrp/{id}/services/{serviceId}.
func ProjectServiceToPublic(s *WalletRelyingPartyService) *PublicService {
	if s == nil {
		return nil
	}
	// Re-use logic
	tmpWRP := &WalletRelyingParty{Services: []WalletRelyingPartyService{*s}}
	pubWRP := ProjectToPublic(tmpWRP)
	if pubWRP != nil && len(pubWRP.Services) > 0 {
		return &pubWRP.Services[0]
	}
	return nil
}
