// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// LanguageString represents a localized string with language tag.
type LanguageString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// Identifier represents an official identifier (SIREN, VAT, LEI, EORI, EUID, etc.).
// Annex I §3 & §6: ISO 3166-1 alpha-2 prefix required on EORI, VAT, tax number and national identifiers.
type Identifier struct {
	Type  string `json:"type"`  // e.g. "VAT", "NTR", "LEI", "EORI", "EUID", "TAX", "EXCISE", "OTHER"
	Value string `json:"value"` // e.g. "FR000000018", "EL123456789"
}

// PostalAddress represents a physical address.
// CRITICAL RULE: Physical address (street, postal code, locality) is NEVER exposed publicly.
type PostalAddress struct {
	StreetAddress   string `json:"streetAddress,omitempty"`
	PostalCode      string `json:"postalCode,omitempty"`
	Locality        string `json:"locality,omitempty"`
	StateOrProvince string `json:"stateOrProvince,omitempty"`
	Country         string `json:"country"` // ISO 3166-1 alpha-2 (e.g. "FR", "EL")
}

// ElectronicAddress represents contacts (email, web, phone).
type ElectronicAddress struct {
	Email string `json:"email,omitempty"`
	Phone string `json:"phone,omitempty"`
	URI   string `json:"uri,omitempty"`
}

// SupervisoryAuthority represents the competent Data Protection Authority (DPA).
type SupervisoryAuthority struct {
	Name    string             `json:"name"`
	Country string             `json:"country"`
	Contact *ElectronicAddress `json:"contact,omitempty"`
	URI     string             `json:"uri,omitempty"`
}

// Claim represents an attribute claim requested from an attestation (Annex I §9 / DCQL).
// Path contains the machine-readable path elements (strings, nulls, and non-negative integers).
// Contains both machine-readable technical name (path) and human-readable names (displayName).
type Claim struct {
	Path        []any            `json:"path"`                  // DCQL path elements (e.g. ["family_name"] or ["eu.europa.ec.eudi.pid.1", "family_name"])
	DisplayName []LanguageString `json:"displayName,omitempty"` // Human-readable name (e.g. [{"lang":"fr","value":"Family name"}])
}

// NormalizePath converts a claim path from either a single string or an array to []any.
// Tolerant migration: a single string becomes [string] without any splitting on '.' or '~'.
func NormalizePath(val any) ([]any, error) {
	if val == nil {
		return nil, nil
	}
	switch v := val.(type) {
	case string:
		return []any{v}, nil
	case []any:
		return v, nil
	case []string:
		res := make([]any, len(v))
		for i, s := range v {
			res[i] = s
		}
		return res, nil
	default:
		return nil, fmt.Errorf("invalid type for claim path: %T", val)
	}
}

// UnmarshalJSON implements tolerant JSON unmarshaling for Claim.
// Accepts either a single string (migrated to [string]) or an array []any.
func (c *Claim) UnmarshalJSON(b []byte) error {
	var raw struct {
		Path        any              `json:"path"`
		DisplayName []LanguageString `json:"displayName,omitempty"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	c.DisplayName = raw.DisplayName
	path, err := NormalizePath(raw.Path)
	if err != nil {
		return err
	}
	c.Path = path
	return nil
}

// MarshalJSON ensures Path is never serialized as null.
func (c Claim) MarshalJSON() ([]byte, error) {
	type Alias Claim
	if c.Path == nil {
		c.Path = []any{}
	}
	return json.Marshal((Alias)(c))
}

// ValidateClaimPath validates that path is a non-empty array of at most MaxClaimPathDepth
// elements that are strings, nulls, or non-negative integers (per DCQL / TS5). A string element has
// at most MaxClaimPathElementLength characters and no space, markup, control, bidirectional or
// zero-width character: it is shown on pages and written in registration certificates.
func ValidateClaimPath(path []any) error {
	if len(path) == 0 {
		return errors.New("claim path must be a non-empty array")
	}
	if len(path) > MaxClaimPathDepth {
		return fmt.Errorf("claim path has %d elements, at most %d are allowed", len(path), MaxClaimPathDepth)
	}
	for i, elem := range path {
		if elem == nil {
			continue // null is allowed in DCQL
		}
		switch v := elem.(type) {
		case string:
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("claim path element at index %d is empty string", i)
			}
			if err := CheckToken(v, MaxClaimPathElementLength); err != nil {
				return fmt.Errorf("claim path element at index %d %v", i, err)
			}
		case int:
			if v < 0 {
				return fmt.Errorf("claim path element at index %d is negative: %d", i, v)
			}
		case int64:
			if v < 0 {
				return fmt.Errorf("claim path element at index %d is negative: %d", i, v)
			}
		case int32:
			if v < 0 {
				return fmt.Errorf("claim path element at index %d is negative: %d", i, v)
			}
		case float64:
			if v < 0 || v != math.Trunc(v) {
				return fmt.Errorf("claim path element at index %d must be a non-negative integer, got %v", i, v)
			}
		case json.Number:
			n, err := v.Int64()
			if err != nil || n < 0 {
				return fmt.Errorf("claim path element at index %d must be a non-negative integer, got %v", i, v)
			}
		default:
			return fmt.Errorf("claim path element at index %d has unsupported type %T (must be string, null, or non-negative integer)", i, elem)
		}
	}
	return nil
}

// ValidateClaimPathForFormat validates a claim path against DCQL rules and format-specific requirements.
// For mso_mdoc (OpenID4VP 1.0 §7.2.1), the path MUST contain exactly two string components: [namespace, element].
func ValidateClaimPathForFormat(format string, path []any) error {
	if err := ValidateClaimPath(path); err != nil {
		return err
	}
	if strings.EqualFold(format, "mso_mdoc") {
		if len(path) != 2 {
			return fmt.Errorf("for the mso_mdoc format, a claim path must have exactly 2 elements [namespace, element], got %d element(s): %v", len(path), path)
		}
		if _, ok := path[0].(string); !ok {
			return fmt.Errorf("for the mso_mdoc format, the first path element (namespace) must be a string: %v", path[0])
		}
		if _, ok := path[1].(string); !ok {
			return fmt.Errorf("for the mso_mdoc format, the second path element (element) must be a string: %v", path[1])
		}
	}
	return nil
}

// FormatClaimPath formats a claim path slice into a human-readable string joined by " › " (for display only).
func FormatClaimPath(path []any) string {
	if len(path) == 0 {
		return ""
	}
	parts := make([]string, len(path))
	for i, elem := range path {
		if elem == nil {
			parts[i] = "null"
		} else {
			parts[i] = fmt.Sprintf("%v", elem)
		}
	}
	return strings.Join(parts, " › ")
}

// DisplayPath returns the human-readable representation of Path joined by " › ".
func (c Claim) DisplayPath() string {
	return FormatClaimPath(c.Path)
}

// MatchesPath checks if a claim path matches a query string.
func (c Claim) MatchesPath(query string) bool {
	q := strings.TrimSpace(query)
	if q == "" {
		return false
	}
	formatted := FormatClaimPath(c.Path)
	if strings.EqualFold(formatted, q) || strings.Contains(strings.ToLower(formatted), strings.ToLower(q)) {
		return true
	}
	var strElements []string
	for _, elem := range c.Path {
		if elem != nil {
			strElem := fmt.Sprintf("%v", elem)
			strElements = append(strElements, strElem)
			if strings.EqualFold(strElem, q) {
				return true
			}
		}
	}
	return false
}

// Credential represents an attestation requested in an intended use (internal storage format).
type Credential struct {
	Format string  `json:"format"`
	Type   string  `json:"type"`
	Claims []Claim `json:"claims"`
}

// Policy represents a privacy policy according to TS5 schema.
type Policy struct {
	PolicyURI string `json:"policyURI"`
	Type      string `json:"type,omitempty"`
}

// UnmarshalJSON supports both a plain string URL and an object {"policyURI": "..."}.
func (p *Policy) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		p.PolicyURI = s
		return nil
	}
	type Alias Policy
	var a Alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*p = Policy(a)
	return nil
}

// IntendedUse represents a specific declared purpose for requesting wallet data.
type IntendedUse struct {
	IntendedUseID  string           `json:"intendedUseIdentifier"` // Assigned by registrar
	Purpose        []LanguageString `json:"purpose"`
	PrivacyPolicy  Policy           `json:"privacyPolicy"`
	Credentials    []Credential     `json:"credentials"`
	CatalogVersion string           `json:"catalogVersion,omitempty"`
	CreatedAt      time.Time        `json:"createdAt"`
	RevokedAt      *time.Time       `json:"revokedAt,omitempty"`
	Status         string           `json:"status"` // "ACTIVE", "REVOKED"
}

// ProvidedAttestation represents attestations provided by PID/EAA providers.
type ProvidedAttestation struct {
	Format string `json:"format"` // e.g. "dc+sd-jwt"
	Type   string `json:"type"`   // e.g. "urn:eu.europa.ec.eudi:pid:1"
}

// WalletRelyingPartyService represents a service operated by a WRP.
type WalletRelyingPartyService struct {
	ServiceIdentifier    string                `json:"serviceIdentifier"`
	ServiceTradeName     string                `json:"serviceTradeName"`
	ServiceDescription   []LanguageString      `json:"srvDescription,omitempty"`
	SupportURI           string                `json:"supportURI,omitempty"`
	Contact              *ElectronicAddress    `json:"contact,omitempty"`
	Entitlements         []string              `json:"entitlements"` // Exactly the 10 values of Annex I §12
	SubEntitlements      []string              `json:"subEntitlements,omitempty"`
	DNSNames             []string              `json:"dnsNames,omitempty"` // For WRPAC SAN
	IntendedUses         []IntendedUse         `json:"intendedUses,omitempty"`
	ProvidesAttestations []ProvidedAttestation `json:"providesAttestations,omitempty"`
	ServedWRPServices    []string              `json:"servedWRPServices,omitempty"` // If intermediary (Annex I §16)
	Status               string                `json:"status"`                      // "ACTIVE", "SUSPENDED", "REVOKED"
}

// CertificateHistoryEntry tracks issued WRPAC and WRPRC.
type CertificateHistoryEntry struct {
	ID             string     `json:"id"`
	EntityID       string     `json:"entityId,omitempty"`
	Type           string     `json:"type"` // "WRPAC" or "WRPRC"
	ServiceID      string     `json:"serviceId,omitempty"`
	IUseID         string     `json:"intendedUseId,omitempty"`
	SerialHex      string     `json:"serialHex,omitempty"`
	IssuedAt       time.Time  `json:"issuedAt"`
	ExpiresAt      time.Time  `json:"expiresAt"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
	KeyDeliveredAt *time.Time `json:"keyDeliveredAt,omitempty"`
	Status         string     `json:"status"` // "VALID", "EXPIRING", "EXPIRED", "REVOKED"

	// IntermediaryID is the registry identifier of the intermediary a registration certificate was
	// issued through, empty when there is none.
	IntermediaryID string `json:"intermediaryId,omitempty"`
	// OperatorHold is set when an operator revoked this certificate on its own. While it is set, no
	// change of the organisation issues a certificate in its place: an operator lifts the measure
	// first (docs/WORKFLOW.md, "Revocation by an operator").
	OperatorHold bool `json:"operatorHold,omitempty"`
	// RevokedBy and RevocationReason record who withdrew the certificate on its own, and why, for the
	// operator who later reviews a change that would bring the intended use back.
	RevokedBy        string `json:"revokedBy,omitempty"`
	RevocationReason string `json:"revocationReason,omitempty"`
	// RevocationReasonCode is the reason code the operator chose (an RFC 5280 reason name such as
	// keyCompromise or privilegeWithdrawn); RevocationReason is the free text that goes with it.
	// Empty for a certificate withdrawn before the code was recorded.
	RevocationReasonCode string `json:"revocationReasonCode,omitempty"`
	// IssuedWithoutReview is set on a registration certificate issued by a change that was applied
	// without review. Only these count towards the daily limit of such changes.
	IssuedWithoutReview bool `json:"issuedWithoutReview,omitempty"`
	// ContentDigest is the digest of everything the registration certificate certifies (see
	// crypto.WRPRCContentDigest), recorded when it was issued. While an operator measure is in
	// force, only a certificate with the same digest may replace it without an operator's
	// confirmation. Empty for a certificate issued before the digest was recorded.
	ContentDigest string `json:"contentDigest,omitempty"`
	// ContentDigestVersion is the version of the algorithm that computed ContentDigest
	// (crypto.WRPRCContentDigestVersion). Zero for a digest recorded before the version was kept: it
	// stands for version 1.
	ContentDigestVersion int `json:"contentDigestVersion,omitempty"`
}

// RevokedCertificateEntry models a revoked X.509 certificate for CRL generation.
type RevokedCertificateEntry struct {
	SerialHex  string    `json:"serialHex"`
	EntityID   string    `json:"entityId"`
	RevokedAt  time.Time `json:"revokedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	ReasonCode int       `json:"reasonCode"`
}

// CRLReasonCodes are the RFC 5280 reasons that the registrar gives for the revocation of an access
// certificate, by name.
var CRLReasonCodes = map[string]int{
	"keyCompromise":        1,
	"affiliationChanged":   3,
	"superseded":           4,
	"cessationOfOperation": 5,
	"privilegeWithdrawn":   9,
}

// CRLReasonCode returns the code of a reason by its name. A name that is not one of CRLReasonCodes
// (a row written without a reason) is "superseded", the reason of a certificate that is replaced.
func CRLReasonCode(name string) int {
	if code, ok := CRLReasonCodes[strings.TrimSpace(name)]; ok {
		return code
	}
	return CRLReasonCodes["superseded"]
}

// LegalRepresentative represents the representative of the organization (art. 6(3)(b)).
type LegalRepresentative struct {
	Name             string     `json:"name"`
	Email            string     `json:"email,omitempty"`
	Phone            string     `json:"phone,omitempty"`
	Role             string     `json:"role,omitempty"` // e.g. "Chief Executive Officer", "Mandataire"
	MandateExpiresAt *time.Time `json:"mandateExpiresAt,omitempty"`
}

// ProportionalityAssessment holds the proportionality assessment required before discretionary suspension/cancellation (art. 9(4)).
type ProportionalityAssessment struct {
	FundamentalRightsImpact string    `json:"fundamentalRightsImpact"`
	DisruptionSeverity      string    `json:"disruptionSeverity"`
	Costs                   string    `json:"costs"`
	PriorNotice             bool      `json:"priorNotice"`
	ConductedBy             string    `json:"conductedBy"`
	ConductedAt             time.Time `json:"conductedAt"`
}

// StatusHistoryEntry tracks status changes with origin, reason, proportionality evaluation, and notifications (art. 9(4), 9(5)).
type StatusHistoryEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	FromStatus string    `json:"fromStatus"`
	ToStatus   string    `json:"toStatus"`
	Origin     string    `json:"origin"` // "CONTROL_BODY", "WRP_SELF", "OPERATOR_INITIATIVE"
	Reason     string    `json:"reason"`
	ControlRef string    `json:"controlRef,omitempty"` // reference given by the supervisory body (origin CONTROL_BODY)
	// RequestRef is the reference of the organisation's own request, written down by the operator who
	// records it (origin WRP_SELF on the operator's route).
	RequestRef                string                     `json:"requestRef,omitempty"`
	Actor                     string                     `json:"actor,omitempty"`   // account that applied the change
	Appeals                   string                     `json:"appeals,omitempty"` // Remedies/voies de recours
	ProportionalityAssessment *ProportionalityAssessment `json:"proportionalityAssessment,omitempty"`
	NotifiedWRPAt             *time.Time                 `json:"notifiedWrpAt,omitempty"`
	NotifiedProvidersAt       *time.Time                 `json:"notifiedProvidersAt,omitempty"`
}

// WalletRelyingParty is the core data model of a Relying Party (ARF TS5 & CIR 2025/848 consolidated).
type WalletRelyingParty struct {
	Identifier                  string                      `json:"identifier"` // e.g. "FR-SIREN-000000018"
	LegalName                   string                      `json:"legalName"`
	TradeName                   string                      `json:"tradeName,omitempty"`
	Identifiers                 []Identifier                `json:"identifiers,omitempty"`
	Country                     string                      `json:"country"`                          // ISO 3166-1 alpha-2
	URL                         string                      `json:"url,omitempty"`                    // Annex I §5 URL of the WRP
	IsPSB                       bool                        `json:"isPSB"`                            // Public Sector Body (Annex I §11)
	LegalRepresentative         *LegalRepresentative        `json:"legalRepresentative,omitempty"`    // art. 6(3)(b)
	NoOtherNationalRegistration bool                        `json:"noOtherNationalRegistration"`      // art. 6(3)(d)
	OrganizationIdentifier      string                      `json:"organizationIdentifier,omitempty"` // ETSI EN 319 412-1 (e.g. "NTRFR-000000018")
	SupervisoryAuthority        SupervisoryAuthority        `json:"supervisoryAuthority"`
	PostalAddress               *PostalAddress              `json:"postalAddress,omitempty"` // NEVER EXPOSED PUBLICLY (Annex I §4)
	Contact                     *ElectronicAddress          `json:"contact,omitempty"`
	RegistryURI                 string                      `json:"registryURI"`
	IsIntermediary              bool                        `json:"isIntermediary,omitempty"`
	UsesIntermediaries          []string                    `json:"usesIntermediaries,omitempty"` // Annex I §14-15
	Services                    []WalletRelyingPartyService `json:"services"`
	Certificates                []CertificateHistoryEntry   `json:"certificates,omitempty"`
	StatusHistory               []StatusHistoryEntry        `json:"statusHistory,omitempty"` // art. 9(4)-(5)
	Version                     int                         `json:"version"`                 // Incremented on each update (conserved 10y)
	Status                      string                      `json:"status"`                  // "REGISTERED", "SUSPENDED", "CANCELLED"
	RegisteredAt                time.Time                   `json:"registeredAt"`
	UpdatedAt                   time.Time                   `json:"updatedAt"`
}

// ComputeOrganizationIdentifier computes the ETSI EN 319 412-1 compliant identifier:
// 3-char type ('NTR', 'VAT', 'LEI') + 2-char country code + '-' + identifier string.
// Examples:
// - SIREN 000000018 -> "NTRFR-000000018"
// - VAT FR000000018 -> "VATFR-000000018"
// - LEI 969500ACMEBANK000001 -> "LEIXG-969500ACMEBANK000001"
func (wrp *WalletRelyingParty) ComputeOrganizationIdentifier() string {
	if wrp == nil {
		return ""
	}
	if wrp.OrganizationIdentifier != "" {
		return wrp.OrganizationIdentifier
	}
	country := strings.ToUpper(wrp.Country)
	if country == "" {
		country = "FR"
	}

	// 1. Check SIREN / NTR
	for _, id := range wrp.Identifiers {
		if strings.EqualFold(id.Type, "SIREN") || strings.EqualFold(id.Type, "NTR") {
			val := strings.TrimSpace(id.Value)
			val = strings.TrimPrefix(val, country)
			val = strings.TrimPrefix(val, "-")
			return fmt.Sprintf("NTR%s-%s", country, val)
		}
	}

	// 2. Check VAT
	for _, id := range wrp.Identifiers {
		if strings.EqualFold(id.Type, "VAT") {
			val := strings.TrimSpace(id.Value)
			val = strings.TrimPrefix(val, country)
			val = strings.TrimPrefix(val, "-")
			return fmt.Sprintf("VAT%s-%s", country, val)
		}
	}

	// 3. Check LEI
	for _, id := range wrp.Identifiers {
		if strings.EqualFold(id.Type, "LEI") {
			val := strings.TrimSpace(id.Value)
			return fmt.Sprintf("LEIXG-%s", val)
		}
	}

	// 4. Fallback based on wrp.Identifier (e.g. "FR-SIREN-000000018"). The type of the identifier
	// is kept when it is not one of the three above: "FR-EORI-123456" and "FR-DUNS-123456" name
	// two different legal persons.
	parts := strings.Split(wrp.Identifier, "-")
	if len(parts) >= 3 {
		cc, typ, val := strings.ToUpper(parts[0]), strings.ToUpper(parts[1]), strings.Join(parts[2:], "-")
		switch typ {
		case "SIREN", "NTR":
			return fmt.Sprintf("NTR%s-%s", cc, val)
		case "VAT":
			return fmt.Sprintf("VAT%s-%s", cc, val)
		case "LEI":
			return fmt.Sprintf("LEIXG-%s", val)
		}
		return fmt.Sprintf("%s%s-%s", typ, cc, val)
	}
	if len(parts) >= 2 {
		return fmt.Sprintf("NTR%s-%s", country, parts[len(parts)-1])
	}
	return fmt.Sprintf("NTR%s-%s", country, wrp.Identifier)
}

// ToPublic returns a copy of the WalletRelyingParty strictly excluding the physical address.
// This enforces Annex I §4 and Annex II §2.1(c).
func (wrp *WalletRelyingParty) ToPublic() *WalletRelyingParty {
	if wrp == nil {
		return nil
	}
	cp := *wrp
	if wrp.PostalAddress != nil {
		cp.PostalAddress = &PostalAddress{
			Country: wrp.PostalAddress.Country,
		}
	}
	// Deep copy services
	cp.Services = make([]WalletRelyingPartyService, len(wrp.Services))
	copy(cp.Services, wrp.Services)
	cp.Certificates = make([]CertificateHistoryEntry, len(wrp.Certificates))
	copy(cp.Certificates, wrp.Certificates)
	cp.StatusHistory = make([]StatusHistoryEntry, len(wrp.StatusHistory))
	copy(cp.StatusHistory, wrp.StatusHistory)
	return &cp
}

// Type aliases for convenient usage across packages
type WRP = WalletRelyingParty
type RegistrationRequest = Request
type WRPStatus = string
type RequestStatus = string

// ActiveWRPRCCount returns the count of currently VALID WRPRC certificates of an organisation that
// is registered (the stored status is read in its normalised form; an unknown one counts nothing).
func (wrp *WalletRelyingParty) ActiveWRPRCCount() int {
	if wrp == nil || CanonicalWRPStatus(wrp.Status) != WRPStatusRegistered {
		return 0
	}
	cnt := 0
	for _, c := range wrp.Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			cnt++
		}
	}
	return cnt
}

// ActiveWRPACCount returns the count of currently VALID WRPAC certificates of an organisation that
// is registered (see ActiveWRPRCCount).
func (wrp *WalletRelyingParty) ActiveWRPACCount() int {
	if wrp == nil || CanonicalWRPStatus(wrp.Status) != WRPStatusRegistered {
		return 0
	}
	cnt := 0
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" {
			cnt++
		}
	}
	return cnt
}

// WRPRCCertificates returns all certificate entries of type WRPRC.
func (wrp *WalletRelyingParty) WRPRCCertificates() []CertificateHistoryEntry {
	if wrp == nil {
		return nil
	}
	var res []CertificateHistoryEntry
	for _, c := range wrp.Certificates {
		if c.Type == "WRPRC" {
			res = append(res, c)
		}
	}
	return res
}

// FindServiceName returns the trade name or identifier of the service, or a fallback.
func (wrp *WalletRelyingParty) FindServiceName(serviceID string) string {
	if wrp == nil {
		return ""
	}
	for _, s := range wrp.Services {
		if s.ServiceIdentifier == serviceID {
			if s.ServiceTradeName != "" {
				return s.ServiceTradeName
			}
			return s.ServiceIdentifier
		}
	}
	if len(wrp.Services) > 0 {
		if wrp.Services[0].ServiceTradeName != "" {
			return wrp.Services[0].ServiceTradeName
		}
		return wrp.Services[0].ServiceIdentifier
	}
	return "Declared service"
}

// FindIntendedUsePurpose returns the purpose text of the specified intended use, or a fallback.
func (wrp *WalletRelyingParty) FindIntendedUsePurpose(iuseID string) string {
	if wrp == nil {
		return ""
	}
	for _, s := range wrp.Services {
		for _, u := range s.IntendedUses {
			if u.IntendedUseID == iuseID {
				if len(u.Purpose) > 0 && u.Purpose[0].Value != "" {
					return u.Purpose[0].Value
				}
				break
			}
		}
	}
	return "Identity verification and EUDI attribute presentation"
}
