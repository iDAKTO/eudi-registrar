// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"sort"

	"eudi-registrar/pkg/model"
)

// WRPACSerialHex returns the serial number of a certificate as the registrar stores and
// publishes it: lower-case hexadecimal, padded to 32 digits.
func WRPACSerialHex(cert *x509.Certificate) string {
	return fmt.Sprintf("%032x", cert.SerialNumber)
}

// VerifyIssuedWRPAC checks a certificate returned by a signer that is not trusted blindly: it
// must chain to the configured CA, certify the requested public key, and carry exactly the subject
// and subject alternative names that were requested for the organisation.
func VerifyIssuedWRPAC(cert *x509.Certificate, ca *x509.Certificate, wrp *model.WalletRelyingParty, publicURL string, requestedKey *ecdsa.PublicKey) error {
	if cert == nil {
		return errors.New("no certificate returned")
	}
	if ca == nil {
		return errors.New("no WRPAC CA certificate is configured to verify the issued certificate against")
	}
	if cert.IsCA {
		return errors.New("the issued certificate is a CA certificate")
	}
	if cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 {
		return errors.New("the issued certificate has no positive serial number")
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("the issued certificate does not chain to the configured WRPAC CA: %w", err)
	}

	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || requestedKey == nil || !pub.Equal(requestedKey) {
		return errors.New("the issued certificate does not certify the requested public key")
	}

	params := ExtractWRPACParams(wrp, publicURL)
	if !sameStrings(cert.Subject.Country, []string{params.Country}) {
		return fmt.Errorf("the issued certificate has country %v, requested %q", cert.Subject.Country, params.Country)
	}
	if !sameStrings(cert.Subject.Organization, []string{params.Org}) {
		return fmt.Errorf("the issued certificate has organization %v, requested %q", cert.Subject.Organization, params.Org)
	}
	if cert.Subject.CommonName != params.CN {
		return fmt.Errorf("the issued certificate has common name %q, requested %q", cert.Subject.CommonName, params.CN)
	}
	if got := subjectOrganizationIdentifier(cert.Subject); got != params.OrgID {
		return fmt.Errorf("the issued certificate has organizationIdentifier %q, requested %q", got, params.OrgID)
	}
	if !sameStrings(cert.DNSNames, params.SANDNS) {
		return fmt.Errorf("the issued certificate has DNS names %v, requested %v", cert.DNSNames, params.SANDNS)
	}
	var uris []string
	for _, u := range cert.URIs {
		uris = append(uris, u.String())
	}
	if !sameStrings(uris, params.SANURIs) {
		return fmt.Errorf("the issued certificate has URIs %v, requested %v", uris, params.SANURIs)
	}
	if !sameStrings(cert.EmailAddresses, params.SANEmails) {
		return fmt.Errorf("the issued certificate has e-mail addresses %v, requested %v", cert.EmailAddresses, params.SANEmails)
	}
	if len(cert.IPAddresses) > 0 {
		return errors.New("the issued certificate carries IP addresses that were not requested")
	}
	phones, err := sanTelephoneNumbers(cert)
	if err != nil {
		return err
	}
	if !sameStrings(phones, params.SANPhones) {
		return fmt.Errorf("the issued certificate has telephone numbers %v, requested %v", phones, params.SANPhones)
	}
	return nil
}

func subjectOrganizationIdentifier(name pkix.Name) string {
	for _, atv := range name.Names {
		if atv.Type.Equal(OIDOrganizationIdentifier) {
			if s, ok := atv.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

// sanTelephoneNumbers returns the telephone numbers (otherName entries) of the subject
// alternative names, which crypto/x509 does not expose.
func sanTelephoneNumbers(cert *x509.Certificate) ([]string, error) {
	var phones []string
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(OIDExtensionSubjectAltName) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &names); err != nil {
			return nil, fmt.Errorf("reading the subject alternative names of the issued certificate: %w", err)
		}
		for _, gn := range names {
			if gn.Class != asn1.ClassContextSpecific || gn.Tag != 0 {
				continue
			}
			var on struct {
				TypeID asn1.ObjectIdentifier
				Value  asn1.RawValue `asn1:"explicit,tag:0"`
			}
			// The otherName choice is a constructed [0]: read it as the SEQUENCE it stands for.
			seq := append([]byte{}, gn.FullBytes...)
			seq[0] = 0x30
			if _, err := asn1.Unmarshal(seq, &on); err != nil {
				return nil, errors.New("the issued certificate has an unreadable otherName in its subject alternative names")
			}
			if !on.TypeID.Equal(OIDTelephoneNumber) {
				return nil, fmt.Errorf("the issued certificate has an unexpected otherName %s", on.TypeID)
			}
			phones = append(phones, string(on.Value.Bytes))
		}
	}
	return phones, nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string{}, a...)
	y := append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}
