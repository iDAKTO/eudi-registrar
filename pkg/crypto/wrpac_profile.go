// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
)

// wrpacClockSkew is the tolerance between the registrar's clock and the signer's when the validity
// period of an issued certificate is checked.
const wrpacClockSkew = 10 * time.Minute

// wrpacLengthTolerance is how far the end of the validity period may be from the one asked for
// (the signer may round to a day).
const wrpacLengthTolerance = 24 * time.Hour

// allowedWRPACExtensions are the extensions a WRPAC may carry: the ones the registrar's own issuer
// puts on it, plus the qualified-certificate statements (RFC 3739, ETSI EN 319 412-5).
var allowedWRPACExtensions = []asn1.ObjectIdentifier{
	{2, 5, 29, 19},              // basic constraints
	{2, 5, 29, 15},              // key usage
	{2, 5, 29, 14},              // subject key identifier
	{2, 5, 29, 35},              // authority key identifier
	{2, 5, 29, 31},              // CRL distribution points
	{2, 5, 29, 17},              // subject alternative name
	{2, 5, 29, 32},              // certificate policies
	{1, 3, 6, 1, 5, 5, 7, 1, 1}, // authority information access
	{1, 3, 6, 1, 5, 5, 7, 1, 3}, // qualified-certificate statements
}

// VerifyIssuedWRPACProfile checks what VerifyIssuedWRPAC does not: that a certificate returned by a
// signer that is not trusted blindly has the validity period that was asked for, the key usage and
// extensions of a WRPAC (digital signature only, no extended key usage, the WRPAC policy, the
// issuer and CRL locations of the registrar), and a P-256 key. validityDays is the period asked for;
// the end of the period is also bounded by the CA certificate.
func VerifyIssuedWRPACProfile(cert, ca *x509.Certificate, params WRPACParams, validityDays int, now time.Time) error {
	if cert == nil || ca == nil {
		return errors.New("no certificate to check")
	}
	if validityDays <= 0 {
		validityDays = 365
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return errors.New("the issued certificate does not carry a P-256 key")
	}

	if cert.NotBefore.After(now.Add(wrpacClockSkew)) {
		return fmt.Errorf("the issued certificate is not valid before %s", cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if cert.NotBefore.Before(now.Add(-time.Hour)) {
		return fmt.Errorf("the issued certificate starts at %s, long before it was asked for", cert.NotBefore.UTC().Format(time.RFC3339))
	}
	want := now.AddDate(0, 0, validityDays)
	if want.After(ca.NotAfter) {
		want = ca.NotAfter
	}
	if cert.NotAfter.After(want.Add(wrpacLengthTolerance)) {
		return fmt.Errorf("the issued certificate ends at %s, later than the %d days asked for", cert.NotAfter.UTC().Format(time.RFC3339), validityDays)
	}
	if cert.NotAfter.Before(want.Add(-wrpacLengthTolerance)) {
		return fmt.Errorf("the issued certificate ends at %s, much earlier than the %d days asked for", cert.NotAfter.UTC().Format(time.RFC3339), validityDays)
	}
	if cert.NotAfter.After(ca.NotAfter) {
		return errors.New("the issued certificate outlives its issuer")
	}

	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		return fmt.Errorf("the issued certificate has key usage %d, want digital signature only", cert.KeyUsage)
	}
	if len(cert.ExtKeyUsage) > 0 || len(cert.UnknownExtKeyUsage) > 0 {
		return errors.New("the issued certificate carries an extended key usage")
	}
	if !cert.BasicConstraintsValid || cert.IsCA || cert.MaxPathLen > 0 {
		return errors.New("the issued certificate does not state that it is an end-entity certificate")
	}
	if len(cert.Policies) != 1 || !cert.Policies[0].EqualASN1OID(OIDPolicyQCPLEudiWRP) {
		return fmt.Errorf("the issued certificate has certificate policies %v, want only %v", cert.Policies, OIDPolicyQCPLEudiWRP)
	}
	if !sameStrings(cert.IssuingCertificateURL, []string{params.CAIssuerURL}) {
		return fmt.Errorf("the issued certificate has issuer locations %v, requested %v", cert.IssuingCertificateURL, params.CAIssuerURL)
	}
	if !sameStrings(cert.CRLDistributionPoints, []string{params.CRLDistributionPoint}) {
		return fmt.Errorf("the issued certificate has CRL distribution points %v, requested %v", cert.CRLDistributionPoints, params.CRLDistributionPoint)
	}
	if len(cert.OCSPServer) > 0 {
		return errors.New("the issued certificate carries an OCSP location that was not requested")
	}
	for _, ext := range cert.Extensions {
		allowed := false
		for _, oid := range allowedWRPACExtensions {
			if ext.Id.Equal(oid) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("the issued certificate carries an unexpected extension %s", ext.Id)
		}
	}
	return nil
}
