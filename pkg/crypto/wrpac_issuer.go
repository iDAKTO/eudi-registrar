// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/url"
	"sort"
	"strings"
	"time"

	"eudi-registrar/pkg/model"
)

var (
	// OIDExtensionSubjectAltName = 2.5.29.17
	OIDExtensionSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	// OIDExtensionCertificatePolicies = 2.5.29.32
	OIDExtensionCertificatePolicies = asn1.ObjectIdentifier{2, 5, 29, 32}
	// OIDExtensionAuthorityInfoAccess = 1.3.6.1.5.5.7.1.1
	OIDExtensionAuthorityInfoAccess = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	// OIDCpsQualifier = 1.3.6.1.5.5.7.2.1
	OIDCpsQualifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 2, 1}
	// OIDAIACAIssuers = 1.3.6.1.5.5.7.48.2
	OIDAIACAIssuers = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
	// OIDOrganizationIdentifier = 2.5.4.97 (ETSI EN 319 412-1)
	OIDOrganizationIdentifier = asn1.ObjectIdentifier{2, 5, 4, 97}
	// OIDTelephoneNumber = 2.5.4.20 (ITU-T X.520 / ETSI TS 119 411-8 GEN-6.6.1-07)
	OIDTelephoneNumber = asn1.ObjectIdentifier{2, 5, 4, 20}
	// OIDPolicyQCPLEudiWRP = 0.4.0.194118.1.4 (ETSI TS 119 411-8)
	OIDPolicyQCPLEudiWRP = asn1.ObjectIdentifier{0, 4, 0, 194118, 1, 4}
)

// WRPACCertificateResult holds the generated WRPAC certificate and private key assets.
type WRPACCertificateResult struct {
	SerialHex     string
	Certificate   *x509.Certificate
	PrivateKey    *ecdsa.PrivateKey
	CertPEM       []byte
	ChainPEM      []byte
	PrivateKeyPEM []byte
}

// WRPACParams holds extracted Subject and SAN parameters for WRPAC issuance.
type WRPACParams struct {
	CN                   string
	Org                  string
	Country              string
	OrgID                string
	SANDNS               []string
	SANURIs              []string
	SANEmails            []string
	SANPhones            []string
	CPSURL               string
	CAIssuerURL          string
	CRLDistributionPoint string
}

// ExtractWRPACParams extracts all subject, SAN and extension parameters strictly per ETSI TS 119 411-8.
func ExtractWRPACParams(wrp *model.WalletRelyingParty, publicURL string) WRPACParams {
	cn := wrp.TradeName
	if cn == "" {
		cn = wrp.LegalName
	}
	orgID := wrp.ComputeOrganizationIdentifier()

	registryURI := fmt.Sprintf("%s/wrp/%s", publicURL, wrp.Identifier)
	var sanURIs []string
	sanURIs = append(sanURIs, registryURI)

	// A subject alternative name is an IA5 string: a URI is written with the ASCII form of its
	// host (IDNA) and an address with the ASCII form of its domain (model.NormalizeMailbox, the
	// rule of registration and of sending). A value that cannot be converted is left out (it
	// was refused at registration; an older record may still hold one) rather than written as
	// text that breaks the certificate.
	addURI := func(u string) {
		if u == "" {
			return
		}
		ascii, err := model.ASCIIURI(u)
		if err != nil {
			log.Printf("[CRYPTO-WARN] The URI %q is left out of the access certificate: %v", u, err)
			return
		}
		if !contains(sanURIs, ascii) {
			sanURIs = append(sanURIs, ascii)
		}
	}
	addURI(wrp.URL)

	var sanEmails []string
	var sanPhones []string
	addEmail := func(e string) {
		if e == "" {
			return
		}
		ascii, err := model.NormalizeMailbox(e)
		if err != nil {
			log.Printf("[CRYPTO-WARN] The address %q is left out of the access certificate: %v", e, err)
			return
		}
		if !contains(sanEmails, ascii) {
			sanEmails = append(sanEmails, ascii)
		}
	}

	if wrp.Contact != nil {
		addEmail(wrp.Contact.Email)
		if wrp.Contact.Phone != "" {
			sanPhones = append(sanPhones, wrp.Contact.Phone)
		}
		addURI(wrp.Contact.URI)
	}

	for _, s := range wrp.Services {
		addURI(s.SupportURI)
		if s.Contact != nil {
			addEmail(s.Contact.Email)
			if s.Contact.Phone != "" && !contains(sanPhones, s.Contact.Phone) {
				sanPhones = append(sanPhones, s.Contact.Phone)
			}
			addURI(s.Contact.URI)
		}
	}

	sanDNS := ExtractSANDNSNames(wrp)

	cpsURL := fmt.Sprintf("%s/cps/ca-wrpac.html", publicURL)
	caIssuerURL := fmt.Sprintf("%s/certs/ca-wrpac.crt", publicURL)
	crlDP := fmt.Sprintf("%s/crl/ca-wrpac.crl", publicURL)

	return WRPACParams{
		CN:                   cn,
		Org:                  wrp.LegalName,
		Country:              wrp.Country,
		OrgID:                orgID,
		SANDNS:               sanDNS,
		SANURIs:              sanURIs,
		SANEmails:            sanEmails,
		SANPhones:            sanPhones,
		CPSURL:               cpsURL,
		CAIssuerURL:          caIssuerURL,
		CRLDistributionPoint: crlDP,
	}
}

// ExtractSANDNSNames extracts, normalizes (punycode) and deduplicates DNS names across all services of a WRP.
// A name that cannot be converted to its ASCII form is left out.
func ExtractSANDNSNames(wrp *model.WalletRelyingParty) []string {
	if wrp == nil {
		return nil
	}
	var sanDNS []string
	for _, s := range wrp.Services {
		for _, raw := range s.DNSNames {
			d := strings.ToLower(strings.TrimSpace(raw))
			if d == "" {
				continue
			}
			ascii, err := model.ToASCIIHost(d)
			if err != nil {
				continue // a stored name that cannot be converted is left out, not kept as it is
			}
			d = ascii
			if !contains(sanDNS, d) {
				sanDNS = append(sanDNS, d)
			}
		}
	}
	sort.Strings(sanDNS)
	return sanDNS
}

// IssueWRPAC issues an X.509 WRPAC certificate adhering strictly to ETSI TS 119 411-8 V1.1.1 and CIR 2025/848 Annex IV §3(k).
func IssueWRPAC(ca *CAEntity, wrp *model.WalletRelyingParty, publicURL string, durationDays int) (*WRPACCertificateResult, error) {
	if ca == nil || ca.Certificate == nil || ca.PrivateKey == nil {
		return nil, errors.New("valid CAEntity (ca-wrpac-v1) is required")
	}
	if wrp == nil {
		return nil, errors.New("wrp is required")
	}

	// 1. Generate EC P-256 key pair
	privKey, err := GenerateECP256Key()
	if err != nil {
		return nil, fmt.Errorf("generating WRP EC key: %w", err)
	}
	return issueWRPACForKey(ca, wrp, publicURL, durationDays, &privKey.PublicKey, privKey)
}

// ParseWRPACCSR decodes a PEM PKCS#10 request, checks its proof of possession
// and returns its public key. Only EC P-256 keys are accepted, so that the key
// is usable with ES256 like the server-generated ones.
func ParseWRPACCSR(csrPEM string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(csrPEM)))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("csr must be a PEM \"CERTIFICATE REQUEST\" block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature verification failed (proof of possession): %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("CSR public key must be EC P-256")
	}
	return pub, nil
}

// IssueWRPACFromCSR issues a WRPAC for the public key of a CSR. The subject and
// extensions come from the registered WRP, never from the CSR. The result has
// no private key: the client keeps it.
func IssueWRPACFromCSR(ca *CAEntity, wrp *model.WalletRelyingParty, publicURL string, durationDays int, csrPEM string) (*WRPACCertificateResult, error) {
	if ca == nil || ca.Certificate == nil || ca.PrivateKey == nil {
		return nil, errors.New("valid CAEntity (ca-wrpac-v1) is required")
	}
	if wrp == nil {
		return nil, errors.New("wrp is required")
	}
	pub, err := ParseWRPACCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	return issueWRPACForKey(ca, wrp, publicURL, durationDays, pub, nil)
}

func issueWRPACForKey(ca *CAEntity, wrp *model.WalletRelyingParty, publicURL string, durationDays int, pubKey *ecdsa.PublicKey, privKey *ecdsa.PrivateKey) (*WRPACCertificateResult, error) {

	// 2. Generate random 128-bit positive serial number
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, fmt.Errorf("generating serial number: %w", err)
	}
	serialHex := fmt.Sprintf("%032x", serialNumber)

	now := time.Now().UTC().Truncate(time.Second)
	if now.Before(ca.Certificate.NotBefore) {
		return nil, fmt.Errorf("the WRPAC CA certificate is not valid before %s", ca.Certificate.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(ca.Certificate.NotAfter) {
		return nil, fmt.Errorf("the WRPAC CA certificate expired on %s", ca.Certificate.NotAfter.UTC().Format(time.RFC3339))
	}
	if durationDays <= 0 {
		durationDays = 365 // Default 1 year
	}
	notBefore := now.Add(-5 * time.Minute)
	if notBefore.Before(ca.Certificate.NotBefore) {
		notBefore = ca.Certificate.NotBefore
	}
	notAfter := now.AddDate(0, 0, durationDays)
	// A certificate never outlives its issuer.
	if notAfter.After(ca.Certificate.NotAfter) {
		notAfter = ca.Certificate.NotAfter
	}

	// Extract parameters
	params := ExtractWRPACParams(wrp, publicURL)

	// 3. Subject DN (TS 119 411-8 GEN-6.1.1-04 & GEN-6.6.1-05)
	subject := pkix.Name{
		Country:      []string{params.Country},
		Organization: []string{params.Org},
		CommonName:   params.CN,
	}

	// Add organizationIdentifier (OID 2.5.4.97, e.g. NTRFR-000000018)
	subject.ExtraNames = []pkix.AttributeTypeAndValue{
		{
			Type:  OIDOrganizationIdentifier,
			Value: params.OrgID,
		},
	}

	// 4. SAN: Build Subject Alternative Name extension
	sanExt, err := buildSANExtension(params.SANDNS, params.SANURIs, params.SANEmails, params.SANPhones, false)
	if err != nil {
		return nil, fmt.Errorf("building SAN extension: %w", err)
	}

	// 5. Certificate Policies extension: OID 0.4.0.194118.1.4 + CPS
	policiesExt, err := buildCertificatePoliciesExtension([]asn1.ObjectIdentifier{OIDPolicyQCPLEudiWRP}, []string{params.CPSURL}, false)
	if err != nil {
		return nil, fmt.Errorf("building Certificate Policies extension: %w", err)
	}

	// 6. Authority Information Access (AIA): caIssuers -> https://<publicURL>/certs/ca-wrpac.crt
	aiaExt, err := buildAIAExtension([]string{params.CAIssuerURL}, nil, false)
	if err != nil {
		return nil, fmt.Errorf("building AIA extension: %w", err)
	}

	// 7. Calculate SubjectKeyId
	pubBytes := ellipticMarshalPublicKey(pubKey)
	ski := sha256.Sum256(pubBytes)

	// 8. Template
	template := x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature, // Critical (Section A.6)
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski[:20],
		AuthorityKeyId:        ca.Certificate.SubjectKeyId,
		CRLDistributionPoints: []string{params.CRLDistributionPoint},
		ExtraExtensions: []pkix.Extension{
			sanExt,
			policiesExt,
			aiaExt,
		},
	}

	// Sign certificate with ca-wrpac-v1
	certDER, err := x509.CreateCertificate(rand.Reader, &template, ca.Certificate, pubKey, ca.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("creating x509 certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("parsing generated certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate.Raw})
	chainPEM := append(certPEM, caPEM...)

	var privKeyPEM []byte
	if privKey != nil {
		privKeyPEM, err = EncodeECPrivateKeyToPEM(privKey)
		if err != nil {
			return nil, fmt.Errorf("encoding private key: %w", err)
		}
	}

	return &WRPACCertificateResult{
		SerialHex:     serialHex,
		Certificate:   cert,
		PrivateKey:    privKey,
		CertPEM:       certPEM,
		ChainPEM:      chainPEM,
		PrivateKeyPEM: privKeyPEM,
	}, nil
}

// buildSANExtension builds the SubjectAlternativeName extension as specified in RFC 5280 §4.2.1.6.
func buildSANExtension(dnsNames, uris, emails, phones []string, critical bool) (pkix.Extension, error) {
	var gns []asn1.RawValue

	for _, d := range dnsNames {
		if d != "" {
			gns = append(gns, asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        2,
				Bytes:      []byte(d),
				IsCompound: false,
			})
		}
	}

	for _, e := range emails {
		if e != "" {
			gns = append(gns, asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        1,
				Bytes:      []byte(e),
				IsCompound: false,
			})
		}
	}

	for _, u := range uris {
		if u != "" {
			gns = append(gns, asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        6,
				Bytes:      []byte(u),
				IsCompound: false,
			})
		}
	}

	for _, p := range phones {
		if p != "" {
			phoneRaw, err := asn1.MarshalWithParams(p, "printable")
			if err != nil {
				phoneRaw, err = asn1.MarshalWithParams(p, "ia5")
				if err != nil {
					return pkix.Extension{}, err
				}
			}

			explicitValue := asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				Bytes:      phoneRaw,
				IsCompound: true,
			}
			explicitBytes, err := asn1.Marshal(explicitValue)
			if err != nil {
				return pkix.Extension{}, err
			}

			type otherNameStruct struct {
				TypeID asn1.ObjectIdentifier
				Value  asn1.RawValue
			}
			on := otherNameStruct{
				TypeID: OIDTelephoneNumber,
				Value: asn1.RawValue{
					FullBytes: explicitBytes,
				},
			}
			onBytes, err := asn1.Marshal(on)
			if err != nil {
				return pkix.Extension{}, err
			}

			// In GeneralName CHOICE, otherName [0] replaces SEQUENCE 0x30 with 0xa0
			if len(onBytes) > 0 && onBytes[0] == 0x30 {
				onBytes[0] = 0xa0
			}

			gns = append(gns, asn1.RawValue{
				FullBytes: onBytes,
			})
		}
	}

	if len(gns) == 0 {
		return pkix.Extension{}, errors.New("empty SAN entries")
	}

	der, err := asn1.Marshal(gns)
	if err != nil {
		return pkix.Extension{}, err
	}

	return pkix.Extension{
		Id:       OIDExtensionSubjectAltName,
		Critical: critical,
		Value:    der,
	}, nil
}

// buildCertificatePoliciesExtension encodes CertificatePolicies with CPS qualifier.
func buildCertificatePoliciesExtension(policyOIDs []asn1.ObjectIdentifier, cpsURIs []string, critical bool) (pkix.Extension, error) {
	type policyQualifierInfo struct {
		PolicyQualifierID asn1.ObjectIdentifier
		Qualifier         asn1.RawValue
	}
	type policyInfo struct {
		Policy     asn1.ObjectIdentifier
		Qualifiers []policyQualifierInfo `asn1:"optional"`
	}

	var policies []policyInfo
	for _, oid := range policyOIDs {
		pi := policyInfo{Policy: oid}
		for _, cps := range cpsURIs {
			if cps != "" {
				cpsRaw, err := asn1.MarshalWithParams(cps, "ia5")
				if err != nil {
					return pkix.Extension{}, err
				}
				pi.Qualifiers = append(pi.Qualifiers, policyQualifierInfo{
					PolicyQualifierID: OIDCpsQualifier,
					Qualifier: asn1.RawValue{
						FullBytes: cpsRaw,
					},
				})
			}
		}
		policies = append(policies, pi)
	}

	der, err := asn1.Marshal(policies)
	if err != nil {
		return pkix.Extension{}, err
	}

	return pkix.Extension{
		Id:       OIDExtensionCertificatePolicies,
		Critical: critical,
		Value:    der,
	}, nil
}

// buildAIAExtension encodes AuthorityInfoAccess with caIssuers and optional OCSP.
func buildAIAExtension(caIssuerURIs, ocspURIs []string, critical bool) (pkix.Extension, error) {
	type accessDescription struct {
		AccessMethod   asn1.ObjectIdentifier
		AccessLocation asn1.RawValue
	}

	var descriptions []accessDescription
	for _, uri := range caIssuerURIs {
		if uri != "" {
			descriptions = append(descriptions, accessDescription{
				AccessMethod: OIDAIACAIssuers,
				AccessLocation: asn1.RawValue{
					Class:      asn1.ClassContextSpecific,
					Tag:        6, // URI
					Bytes:      []byte(uri),
					IsCompound: false,
				},
			})
		}
	}

	der, err := asn1.Marshal(descriptions)
	if err != nil {
		return pkix.Extension{}, err
	}

	return pkix.Extension{
		Id:       OIDExtensionAuthorityInfoAccess,
		Critical: critical,
		Value:    der,
	}, nil
}

func ellipticMarshalPublicKey(pub *ecdsa.PublicKey) []byte {
	// P-256 uncompressed point
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	ret := make([]byte, 1+2*byteLen)
	ret[0] = 4 // uncompressed
	pub.X.FillBytes(ret[1 : 1+byteLen])
	pub.Y.FillBytes(ret[1+byteLen : 1+2*byteLen])
	return ret
}

func hasOrgPrefix(id string) bool {
	return len(id) > 6 && (id[0:3] == "NTR" || id[0:3] == "VAT" || id[0:3] == "PAS")
}

func contains(arr []string, s string) bool {
	for _, v := range arr {
		if v == s {
			return true
		}
	}
	return false
}

// WRPACContentDigest returns a digest of everything an access certificate would certify for the
// organisation (subject, subject alternative names). Links built from the registrar's own URL
// are left out. Two states with the same digest produce certificates with the same content.
func WRPACContentDigest(wrp *model.WalletRelyingParty) string {
	params := ExtractWRPACParams(wrp, "")
	params.CPSURL, params.CAIssuerURL, params.CRLDistributionPoint = "", "", ""
	// Subject alternative names are sorted, so that their order does not matter.
	sorted := func(in []string) []string {
		out := append([]string{}, in...)
		sort.Strings(out)
		return out
	}
	params.SANDNS = sorted(params.SANDNS)
	params.SANURIs = sorted(params.SANURIs)
	params.SANEmails = sorted(params.SANEmails)
	params.SANPhones = sorted(params.SANPhones)
	raw, _ := json.Marshal(params)
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// WRPACCertifiesBeyond reports whether an access certificate certifies something that the record no
// longer holds: a domain name, an address or a URI in its subject alternative names that the record
// would not put there now. The telephone numbers are not read. The registry's own address of the
// organisation is not compared, whatever the address of the registrar was when it was issued.
func WRPACCertifiesBeyond(cert *x509.Certificate, wrp *model.WalletRelyingParty) bool {
	if cert == nil || wrp == nil {
		return false
	}
	params := ExtractWRPACParams(wrp, "")
	for _, d := range cert.DNSNames {
		if !contains(params.SANDNS, strings.ToLower(d)) {
			return true
		}
	}
	emails := make(map[string]bool, len(params.SANEmails))
	for _, e := range params.SANEmails {
		emails[strings.ToLower(e)] = true
	}
	for _, e := range cert.EmailAddresses {
		if !emails[strings.ToLower(e)] {
			return true
		}
	}
	uris := make(map[string]bool, len(params.SANURIs))
	for _, raw := range params.SANURIs {
		if u, err := url.Parse(raw); err == nil {
			uris[u.String()] = true
		}
	}
	for _, u := range cert.URIs {
		if strings.HasSuffix(u.Path, "/wrp/"+wrp.Identifier) || uris[u.String()] {
			continue
		}
		return true
	}
	return false
}
