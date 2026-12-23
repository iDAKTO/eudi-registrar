// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"eudi-registrar/pkg/model"
)

// JAdESHeader represents protected JOSE headers for ETSI TS 119 182-1 JAdES B-B profile.
type JAdESHeader struct {
	Typ     string   `json:"typ"`
	Alg     string   `json:"alg"`
	SigT    string   `json:"sigT"`
	X5tS256 string   `json:"x5t#S256"`
	X5c     []string `json:"x5c"`
	Crit    []string `json:"crit"`
}

// WRPRCStatusClaim represents the status list pointer in WRPRC according to ETSI TS 119 475.
// Supports flat (GEN-6.2.6.1-04), TSL (Annex C), or both.
type WRPRCStatusClaim struct {
	Idx        string                  `json:"idx,omitempty"`
	URI        string                  `json:"uri,omitempty"`
	StatusList *WRPRCStatusListPointer `json:"status_list,omitempty"`
}

// WRPRCStatusListPointer represents the nested status list pointer.
type WRPRCStatusListPointer struct {
	Idx int    `json:"idx"`
	URI string `json:"uri"`
}

var decIntRegex = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// BuildWRPRCStatusClaim constructs the WRPRC status claim according to the requested format ("flat", "tsl", "both").
func BuildWRPRCStatusClaim(statusIndex int, statusURI string, format string) (WRPRCStatusClaim, error) {
	if format == "" {
		format = "flat"
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "flat":
		return WRPRCStatusClaim{
			Idx: strconv.Itoa(statusIndex),
			URI: statusURI,
		}, nil
	case "tsl":
		return WRPRCStatusClaim{
			StatusList: &WRPRCStatusListPointer{
				Idx: statusIndex,
				URI: statusURI,
			},
		}, nil
	case "both":
		return WRPRCStatusClaim{
			Idx: strconv.Itoa(statusIndex),
			URI: statusURI,
			StatusList: &WRPRCStatusListPointer{
				Idx: statusIndex,
				URI: statusURI,
			},
		}, nil
	default:
		return WRPRCStatusClaim{}, fmt.Errorf("invalid WRPRC status format: %q (allowed values: flat, tsl, both)", format)
	}
}

// ParseWRPRCStatus parses a WRPRC status claim object across all three supported forms:
// 1. Flat: {"idx": "4", "uri": "https://..."} where idx is decimal string and uri is https.
// 2. TSL: {"status_list": {"idx": 4, "uri": "https://..."}} where idx is non-negative int and uri is https.
// 3. Both: both flat and TSL present, where idx and uri must strictly agree.
// Any other format, or numerical idx in flat, or disagreement in both returns an error.
func ParseWRPRCStatus(status any) (int, string, error) {
	if status == nil {
		return 0, "", errors.New("status claim is nil")
	}
	m, ok := status.(map[string]any)
	if !ok {
		return 0, "", fmt.Errorf("status claim must be a JSON object, got %T", status)
	}

	rawFlatIdx, hasFlatIdx := m["idx"]
	rawFlatURI, hasFlatURI := m["uri"]
	slVal, hasTSL := m["status_list"]
	hasFlat := hasFlatIdx || hasFlatURI

	if !hasFlat && !hasTSL {
		return 0, "", errors.New("status: neither flat ('idx', 'uri') nor 'status_list' found")
	}

	var flatIdxInt int
	var flatURI string
	if hasFlat {
		if !hasFlatIdx {
			return 0, "", errors.New("status: missing flat idx")
		}

		flatIdxStr, isStr := rawFlatIdx.(string)
		if !isStr {
			return 0, "", errors.New("status: flat idx must be a numeric string")
		}
		if !decIntRegex.MatchString(flatIdxStr) {
			return 0, "", fmt.Errorf("status: flat idx %q must match ^(0|[1-9][0-9]*)$", flatIdxStr)
		}
		parsedInt, err := strconv.Atoi(flatIdxStr)
		if err != nil {
			return 0, "", fmt.Errorf("status: invalid flat idx: %w", err)
		}

		if hasFlatURI {
			uStr, isStr := rawFlatURI.(string)
			if !isStr || strings.TrimSpace(uStr) == "" {
				return 0, "", errors.New("status: flat uri must be a non-empty string")
			}
			parsedURL, err := url.Parse(uStr)
			if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" {
				return 0, "", fmt.Errorf("status: flat uri %q must be a valid https URL", uStr)
			}
			flatURI = uStr
		}
		flatIdxInt = parsedInt
	}

	var tslIdxInt int
	var tslURI string
	if hasTSL {
		slMap, ok := slVal.(map[string]any)
		if !ok {
			return 0, "", errors.New("status: status_list must be object")
		}

		slIdxVal, hasSLIdx := slMap["idx"]
		slURIVal, hasSLURI := slMap["uri"]

		if !hasSLIdx {
			return 0, "", errors.New("status: missing status_list.idx")
		}

		switch v := slIdxVal.(type) {
		case float64:
			if v != math.Floor(v) || v < 0 {
				return 0, "", errors.New("status: status_list.idx must be an integer >= 0")
			}
			tslIdxInt = int(v)
		case int:
			if v < 0 {
				return 0, "", errors.New("status: status_list.idx must be an integer >= 0")
			}
			tslIdxInt = v
		case int64:
			if v < 0 {
				return 0, "", errors.New("status: status_list.idx must be an integer >= 0")
			}
			tslIdxInt = int(v)
		case json.Number:
			iv, err := v.Int64()
			if err != nil || iv < 0 {
				return 0, "", errors.New("status: status_list.idx must be an integer >= 0")
			}
			tslIdxInt = int(iv)
		default:
			return 0, "", errors.New("status: status_list.idx must be an integer >= 0")
		}

		if hasSLURI {
			uStr, isStr := slURIVal.(string)
			if !isStr || strings.TrimSpace(uStr) == "" {
				return 0, "", errors.New("status: status_list.uri must be a non-empty string")
			}
			parsedURL, err := url.Parse(uStr)
			if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" {
				return 0, "", fmt.Errorf("status: status_list.uri %q must be a valid https URL", uStr)
			}
			tslURI = uStr
		}
	}

	if hasFlat && hasTSL {
		if flatIdxInt != tslIdxInt || (flatURI != "" && tslURI != "" && flatURI != tslURI) {
			return 0, "", errors.New("status: flat and status_list disagree")
		}
		if flatURI != "" {
			return flatIdxInt, flatURI, nil
		}
		return tslIdxInt, tslURI, nil
	}
	if hasFlat {
		return flatIdxInt, flatURI, nil
	}
	return tslIdxInt, tslURI, nil
}

// WRPRCAct represents the acting intermediary assertion claim (RFC 8693 / ETSI TS 119 475).
type WRPRCAct struct {
	Sub string `json:"sub"`
}

// WRPRCIntermediary represents the intermediary details claim in ETSI TS 119 475.
type WRPRCIntermediary struct {
	Sub   string `json:"sub"`
	SName string `json:"sname,omitempty"`
}

// EntitlementURIMap maps the 10 entitlement values of CIR 2025/848 Annex I §12
// to their corresponding full URIs specified in ETSI TS 119 475 Annex A.2.
var EntitlementURIMap = map[string]string{
	"Service_Provider":             "https://uri.etsi.org/19475/Entitlement/Service_Provider",
	"QEAA_Provider":                "https://uri.etsi.org/19475/Entitlement/QEAA_Provider",
	"Non_Q_EAA_Provider":           "https://uri.etsi.org/19475/Entitlement/Non_Q_EAA_Provider",
	"PUB_EAA_Provider":             "https://uri.etsi.org/19475/Entitlement/PUB_EAA_Provider",
	"PID_Provider":                 "https://uri.etsi.org/19475/Entitlement/PID_Provider",
	"QCert_for_ESeal_Provider":     "https://uri.etsi.org/19475/Entitlement/QCert_for_ESeal_Provider",
	"QCert_for_ESig_Provider":      "https://uri.etsi.org/19475/Entitlement/QCert_for_ESig_Provider",
	"rQSigCDs_Provider":            "https://uri.etsi.org/19475/Entitlement/rQSigCDs_Provider",
	"rQSealCDs_Provider":           "https://uri.etsi.org/19475/Entitlement/rQSealCDs_Provider",
	"ESig_ESeal_Creation_Provider": "https://uri.etsi.org/19475/Entitlement/ESig_ESeal_Creation_Provider",
}

// ConvertEntitlementToURI converts a short-form entitlement to its Annex A.2 full URI.
// If already in full URI form matching one of the 10 values, it returns it directly.
// Any unknown value returns an error.
func ConvertEntitlementToURI(val string) (string, error) {
	val = strings.TrimSpace(val)
	if uri, ok := EntitlementURIMap[val]; ok {
		return uri, nil
	}
	for _, uri := range EntitlementURIMap {
		if val == uri {
			return uri, nil
		}
	}
	return "", fmt.Errorf("unknown or unauthorised entitlement: %q (must be one of the 10 values of Annex I §12)", val)
}

// ProvidedAttestationClaim represents an entry in provides_attestations (ETSI TS 119 475 Table 8).
type ProvidedAttestationClaim struct {
	Format string         `json:"format"`
	Meta   model.DCQLMeta `json:"meta"`
}

// WRPRCPayload represents the complete claims of an ETSI TS 119 475 WRPRC token.
type WRPRCPayload struct {
	ID                   string                     `json:"id"`
	Name                 string                     `json:"name,omitempty"`
	SubLN                string                     `json:"sub_ln"`
	Sub                  string                     `json:"sub"`
	Country              string                     `json:"country"`
	PublicBody           bool                       `json:"public_body"` // Always present (CIR 2025/848 Annex V §3(j), point 11)
	RegistryURI          string                     `json:"registry_uri"`
	SrvDescription       [][]model.LanguageString   `json:"srv_description,omitempty"`
	Entitlements         []string                   `json:"entitlements"`
	ProvidesAttestations []ProvidedAttestationClaim `json:"provides_attestations,omitempty"`
	PrivacyPolicy        string                     `json:"privacy_policy"`
	GeneralAccessPolicy  string                     `json:"general_access_policy"`
	InfoURI              string                     `json:"info_uri,omitempty"`
	SupportURI           string                     `json:"support_uri,omitempty"`
	SupervisoryAuthority any                        `json:"supervisory_authority,omitempty"`
	PolicyID             []string                   `json:"policy_id"`
	CertificatePolicy    string                     `json:"certificate_policy"`
	Iat                  int64                      `json:"iat"`
	Exp                  int64                      `json:"exp"`
	Status               WRPRCStatusClaim           `json:"status"`

	// Service Provider attributes (ETSI TS 119 475 Table 9)
	IntendedUseID string                 `json:"intended_use_id,omitempty"`
	Purpose       []model.LanguageString `json:"purpose,omitempty"`
	Credentials   []model.DCQLCredential `json:"credentials,omitempty"`

	// Intermediary attributes (ETSI TS 119 475)
	Act          *WRPRCAct          `json:"act,omitempty"`
	Intermediary *WRPRCIntermediary `json:"intermediary,omitempty"`
}

// BuildWRPRCPayload constructs the claims object for a WRPRC according to ETSI TS 119 475.
func BuildWRPRCPayload(
	wrp *model.WalletRelyingParty,
	service *model.WalletRelyingPartyService,
	intendedUse *model.IntendedUse,
	statusIndex int,
	publicURL string,
	policyID string,
	intermediary *model.WalletRelyingParty,
	wrprcID string,
	now time.Time,
	statusFormat ...string,
) (*WRPRCPayload, error) {
	iat := now.Unix()
	exp := now.AddDate(1, 0, 0).Unix()

	registryURI := wrp.RegistryURI
	if registryURI == "" {
		registryURI = fmt.Sprintf("%s/wrp/%s", publicURL, wrp.Identifier)
	}

	var privacyPolicy string
	if intendedUse != nil && intendedUse.PrivacyPolicy.PolicyURI != "" {
		privacyPolicy = intendedUse.PrivacyPolicy.PolicyURI
	} else if wrp.URL != "" {
		privacyPolicy = wrp.URL
	} else {
		privacyPolicy = fmt.Sprintf("%s/policies/general-access", publicURL)
	}

	generalAccessPolicy := fmt.Sprintf("%s/policies/general-access", publicURL)

	supportURI := service.SupportURI
	if supportURI == "" && wrp.Contact != nil {
		supportURI = wrp.Contact.URI
	}
	if supportURI == "" {
		supportURI = wrp.URL
	}

	var srvDesc [][]model.LanguageString
	if len(service.ServiceDescription) > 0 {
		srvDesc = append(srvDesc, service.ServiceDescription)
	}

	if wrprcID == "" {
		wrprcID = GenerateUUIDv4()
	}

	orgID := wrp.ComputeOrganizationIdentifier()

	if policyID == "" {
		policyID = "0.4.0.19475.3.1"
	}

	if len(service.Entitlements) == 0 {
		return nil, errors.New("at least one entitlement is required")
	}

	// A verifier certificate carries the Service_Provider entitlement the service holds; a
	// provider certificate carries the other ones. Nothing is added: a service that does not hold
	// the entitlement a certificate is for cannot get that certificate.
	var entsToConvert []string
	for _, ent := range service.Entitlements {
		isVerifier := ent == "Service_Provider" || strings.HasSuffix(ent, "/Service_Provider")
		if isVerifier == (intendedUse != nil) {
			entsToConvert = append(entsToConvert, ent)
		}
	}
	if len(entsToConvert) == 0 {
		if intendedUse != nil {
			return nil, fmt.Errorf("service %q does not hold the Service_Provider entitlement: no registration certificate can be issued for an intended use", service.ServiceIdentifier)
		}
		return nil, fmt.Errorf("service %q holds no provider entitlement: no provider registration certificate can be issued", service.ServiceIdentifier)
	}

	convertedEntitlements := make([]string, 0, len(entsToConvert)+len(service.SubEntitlements))
	for _, ent := range entsToConvert {
		uri, err := ConvertEntitlementToURI(ent)
		if err != nil {
			return nil, err
		}
		convertedEntitlements = append(convertedEntitlements, uri)
	}

	if intendedUse == nil {
		for _, subEnt := range service.SubEntitlements {
			subEnt = strings.TrimSpace(subEnt)
			if subEnt != "" {
				if strings.HasPrefix(subEnt, "http://") || strings.HasPrefix(subEnt, "https://") || strings.HasPrefix(subEnt, "urn:") {
					convertedEntitlements = append(convertedEntitlements, subEnt)
				} else {
					convertedEntitlements = append(convertedEntitlements, "https://uri.etsi.org/19475/SubEntitlement/psp/"+subEnt)
				}
			}
		}
	}

	name := wrp.TradeName
	if name == "" {
		name = service.ServiceTradeName
	}

	payload := &WRPRCPayload{
		ID:                  wrprcID,
		Name:                name,
		SubLN:               wrp.LegalName,
		Sub:                 orgID, // Strictly organizationIdentifier per EN 319 412-1
		Country:             wrp.Country,
		PublicBody:          wrp.IsPSB, // Always present
		RegistryURI:         registryURI,
		SrvDescription:      srvDesc,
		Entitlements:        convertedEntitlements,
		PrivacyPolicy:       privacyPolicy,
		GeneralAccessPolicy: generalAccessPolicy,
		InfoURI:             wrp.URL,
		SupportURI:          supportURI,
		PolicyID:            []string{policyID},
		CertificatePolicy:   fmt.Sprintf("%s/cps/wrprc.html", publicURL),
		Iat:                 iat,
		Exp:                 exp,
	}

	statusFmt := "flat"
	if len(statusFormat) > 0 && statusFormat[0] != "" {
		statusFmt = statusFormat[0]
	}
	stClaim, err := BuildWRPRCStatusClaim(statusIndex, fmt.Sprintf("%s/status/wrprc.jwt", publicURL), statusFmt)
	if err != nil {
		return nil, fmt.Errorf("building status claim: %w", err)
	}
	payload.Status = stClaim

	if intendedUse != nil {
		creds := model.ToDCQLCredentials(intendedUse.Credentials)
		payload.IntendedUseID = intendedUse.IntendedUseID
		payload.Purpose = intendedUse.Purpose
		payload.Credentials = creds
	}

	if intendedUse == nil && len(service.ProvidesAttestations) > 0 {
		var paClaims []ProvidedAttestationClaim
		for _, pa := range service.ProvidesAttestations {
			meta := model.DCQLMeta{}
			switch pa.Format {
			case "mso_mdoc":
				meta.DoctypeValue = pa.Type
			case "dc+sd-jwt", "sd-jwt-vc":
				if pa.Type != "" {
					meta.VctValues = []string{pa.Type}
				}
			default:
				if strings.HasPrefix(pa.Type, "urn:") {
					meta.VctValues = []string{pa.Type}
				} else if pa.Type != "" {
					meta.DoctypeValue = pa.Type
				}
			}
			paClaims = append(paClaims, ProvidedAttestationClaim{
				Format: pa.Format,
				Meta:   meta,
			})
		}
		payload.ProvidesAttestations = paClaims
	}

	if wrp.SupervisoryAuthority.Contact != nil || wrp.SupervisoryAuthority.URI != "" {
		type supAuth struct {
			Email string `json:"email,omitempty"`
			Phone string `json:"phone,omitempty"`
			URI   string `json:"uri,omitempty"`
		}
		sa := supAuth{URI: wrp.SupervisoryAuthority.URI}
		if wrp.SupervisoryAuthority.Contact != nil {
			sa.Email = wrp.SupervisoryAuthority.Contact.Email
			sa.Phone = wrp.SupervisoryAuthority.Contact.Phone
			if sa.URI == "" {
				sa.URI = wrp.SupervisoryAuthority.Contact.URI
			}
		}
		payload.SupervisoryAuthority = sa
	}

	// Intermediary (ETSI TS 119 475)
	if intermediary != nil {
		intermOrgID := intermediary.ComputeOrganizationIdentifier()
		sname := intermediary.TradeName
		if sname == "" {
			sname = intermediary.LegalName
		}
		payload.Act = &WRPRCAct{
			Sub: intermOrgID,
		}
		payload.Intermediary = &WRPRCIntermediary{
			Sub:   intermOrgID,
			SName: sname,
		}
	}

	return payload, nil
}

// VerifyWRPACPrecondition checks that validWRPACCert is non-nil and matches the WRP's organizationIdentifier.
func VerifyWRPACPrecondition(validWRPACCert *x509.Certificate, wrp *model.WalletRelyingParty) error {
	if validWRPACCert == nil {
		return errors.New("precondition failed: a valid WRPAC is required to issue a WRPRC")
	}
	if err := verifyWRPACMatchesWRP(validWRPACCert, wrp); err != nil {
		return fmt.Errorf("precondition failed: WRPAC mismatch: %w", err)
	}
	return nil
}

// IssueWRPRC creates, formats, and signs a WRPRC token according to JAdES B-B and ETSI TS 119 475.
func IssueWRPRC(
	signer *CAEntity,
	wrp *model.WalletRelyingParty,
	service *model.WalletRelyingPartyService,
	intendedUse *model.IntendedUse,
	statusIndex int,
	publicURL string,
	validWRPACCert *x509.Certificate,
	intermediary *model.WalletRelyingParty,
	wrprcID string,
	statusFormat ...string,
) (string, error) {
	if signer == nil || signer.Certificate == nil || signer.PrivateKey == nil {
		return "", errors.New("wrprc-signer-v2 CAEntity is required")
	}
	if wrp == nil {
		return "", errors.New("wrp is required")
	}
	if service == nil {
		return "", errors.New("service is required")
	}
	// 1. Precondition: Valid WRPAC with matching organizationIdentifier (CIR 2025/848 Annex V / TS 119 475)
	if err := VerifyWRPACPrecondition(validWRPACCert, wrp); err != nil {
		return "", err
	}

	now := time.Now().UTC()

	// 2. Build JAdES B-B header (ETSI TS 119 182-1)
	certHash := sha256.Sum256(signer.Certificate.Raw)
	x5tS256 := base64.RawURLEncoding.EncodeToString(certHash[:])

	var x5c []string
	x5c = append(x5c, base64.StdEncoding.EncodeToString(signer.Certificate.Raw))
	for _, parent := range signer.Chain {
		if !isSameCert(parent, signer.Certificate) && !isRootCA(parent) {
			x5c = append(x5c, base64.StdEncoding.EncodeToString(parent.Raw))
		}
	}

	header := JAdESHeader{
		Typ:     "rc-wrp+jwt",
		Alg:     "ES256",
		SigT:    now.Format(time.RFC3339),
		X5tS256: x5tS256,
		X5c:     x5c,
		Crit:    []string{"sigT"},
	}

	// 3. Build payload claims (ETSI TS 119 475)
	policyID := "0.4.0.19475.3.1"
	if signer != nil && signer.PolicyID != "" {
		policyID = signer.PolicyID
	}

	payload, err := BuildWRPRCPayload(wrp, service, intendedUse, statusIndex, publicURL, policyID, intermediary, wrprcID, now, statusFormat...)
	if err != nil {
		return "", fmt.Errorf("building WRPRC payload: %w", err)
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshalling JAdES header: %w", err)
	}

	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshalling WRPRC payload: %w", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := fmt.Sprintf("%s.%s", headerB64, payloadB64)

	hash := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, signer.PrivateKey, hash[:])
	if err != nil {
		return "", fmt.Errorf("signing WRPRC: %w", err)
	}

	// P-256 R || S (64 bytes)
	sigBytes := make([]byte, 64)
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	copy(sigBytes[32-len(rBytes):32], rBytes)
	copy(sigBytes[64-len(sBytes):64], sBytes)

	sigB64 := base64.RawURLEncoding.EncodeToString(sigBytes)
	return fmt.Sprintf("%s.%s", signingInput, sigB64), nil
}

func isSameCert(c1, c2 *x509.Certificate) bool {
	if c1 == nil || c2 == nil {
		return false
	}
	return bytes.Equal(c1.Raw, c2.Raw)
}

func sanitize(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "-", "_"), " ", "_")
}

func isRootCA(c *x509.Certificate) bool {
	if c == nil {
		return false
	}
	return c.IsCA && bytes.Equal(c.RawSubject, c.RawIssuer)
}

func verifyWRPACMatchesWRP(cert *x509.Certificate, wrp *model.WalletRelyingParty) error {
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return errors.New("WRPAC is expired or not yet valid")
	}

	// Check organizationIdentifier attribute in Subject (OID 2.5.4.97)
	foundOrgID := ""
	for _, name := range cert.Subject.Names {
		if name.Type.Equal(OIDOrganizationIdentifier) {
			if strVal, ok := name.Value.(string); ok {
				foundOrgID = strVal
				break
			}
		}
	}

	// An access certificate without organisation identifier cannot be tied to the organisation: it is
	// refused, not accepted for lack of something to compare.
	if foundOrgID == "" {
		return errors.New("WRPAC has no organizationIdentifier in its subject")
	}
	expectedOrgID := wrp.ComputeOrganizationIdentifier()
	if foundOrgID != expectedOrgID {
		return fmt.Errorf("WRPAC organizationIdentifier (%s) does not match expected WRP organizationIdentifier (%s)", foundOrgID, expectedOrgID)
	}

	return nil
}

// WRPRCContentDigestVersion is the version of the algorithm of WRPRCContentDigest. It is recorded with
// every digest. A release that changes the claims of a token (a new, renamed or reordered claim)
// raises it: a digest recorded under another version is then not compared with a digest computed
// from the record, but with the one computed again from the token that was issued
// (WRPRCTokenContentDigest).
const WRPRCContentDigestVersion = 1

// digestPayload is the payload as the digest hashes it: without the dates and the status pointer.
func digestPayload(payload *WRPRCPayload) ([]byte, error) {
	payload.Iat, payload.Exp = 0, 0
	payload.Status = WRPRCStatusClaim{}
	return json.Marshal(payload)
}

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// WRPRCContentDigest returns a digest of everything a registration certificate would certify
// for the given organisation, service, intended use (nil for a provider certificate) and
// intermediary: every claim except the identifier, the validity dates, the status pointer and the
// links built from the registrar's own URL. Two states with the same digest produce certificates
// with the same content, so a certificate is still right for a registered state exactly when the
// digests of the state it was issued for and of the current state are equal.
func WRPRCContentDigest(wrp *model.WalletRelyingParty, service *model.WalletRelyingPartyService, intendedUse *model.IntendedUse, intermediary *model.WalletRelyingParty) (string, error) {
	if wrp == nil || service == nil {
		return "", errors.New("organisation and service are required")
	}
	w := *wrp
	w.RegistryURI = ""
	payload, err := BuildWRPRCPayload(&w, service, intendedUse, 0, "", "", intermediary, "digest", time.Unix(0, 0).UTC())
	if err != nil {
		return "", err
	}
	raw, err := digestPayload(payload)
	if err != nil {
		return "", err
	}
	return digestOf(raw), nil
}

// WRPRCTokenContentDigest computes the digest of a registration certificate from the token that was
// issued, in the form of the current version of WRPRCContentDigest: for a certificate whose recorded
// digest was computed under another version, it tells whether the content is the one a record
// would give it. The parts of the token that come from the registrar's address are put back in
// the form the digest uses.
func WRPRCTokenContentDigest(token string) (string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return "", errors.New("not a compact token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decoding the token payload: %w", err)
	}
	var payload WRPRCPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", fmt.Errorf("reading the token payload: %w", err)
	}
	const generalAccess = "/policies/general-access"
	payload.ID = "digest"
	if i := strings.LastIndex(payload.RegistryURI, "/wrp/"); i >= 0 {
		payload.RegistryURI = payload.RegistryURI[i:]
	}
	if strings.HasSuffix(payload.GeneralAccessPolicy, generalAccess) {
		payload.GeneralAccessPolicy = generalAccess
	}
	if strings.HasSuffix(payload.PrivacyPolicy, generalAccess) {
		payload.PrivacyPolicy = generalAccess
	}
	if strings.HasSuffix(payload.CertificatePolicy, "/cps/wrprc.html") {
		payload.CertificatePolicy = "/cps/wrprc.html"
	}
	payload.PolicyID = []string{"0.4.0.19475.3.1"}
	out, err := digestPayload(&payload)
	if err != nil {
		return "", err
	}
	return digestOf(out), nil
}
