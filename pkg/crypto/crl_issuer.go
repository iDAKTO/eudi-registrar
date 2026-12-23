// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"
)

// RevokedCertRecord represents a revoked certificate entry to include in the CRL.
type RevokedCertRecord struct {
	SerialNumber   *big.Int
	RevocationTime time.Time
	ReasonCode     int       // RFC 5280 reason code (e.g. 1 = keyCompromise, 4 = superseded, 5 = cessationOfOperation)
	ExpiresAt      time.Time // Certificate validity expiration (notAfter)
}

// CRLGenerationResult holds the generated CRL in DER and PEM formats.
type CRLGenerationResult struct {
	CRLNumber *big.Int
	DER       []byte
	PEM       []byte
}

// GenerateWRPACCRL generates and signs an X.509 v2 CRL for the ca-wrpac CA using current time.
func GenerateWRPACCRL(ca *CAEntity, revokedEntries []RevokedCertRecord, crlNumber int64) (*CRLGenerationResult, error) {
	return GenerateWRPACCRLAt(ca, revokedEntries, crlNumber, time.Now().UTC())
}

// GenerateWRPACCRLAt generates and signs an X.509 v2 CRL for the ca-wrpac CA at the specified timestamp.
//
// The list carries no expiredCertsOnCRL extension (RFC 5280 §5.2.6): the registrar removes an entry
// once its certificate has expired (buildMonotonicCRLEntries), and the extension would say the
// opposite.
func GenerateWRPACCRLAt(ca *CAEntity, revokedEntries []RevokedCertRecord, crlNumber int64, now time.Time) (*CRLGenerationResult, error) {
	if ca == nil || ca.Certificate == nil || ca.PrivateKey == nil {
		return nil, errors.New("ca-wrpac-v1 entity with private key is required")
	}

	now = now.UTC().Truncate(time.Second)
	thisUpdate := now
	nextUpdate := now.Add(24 * time.Hour) // Published at least every 24h

	var entries []x509.RevocationListEntry
	for _, rec := range revokedEntries {
		if rec.SerialNumber == nil {
			continue
		}
		reason := rec.ReasonCode
		if reason <= 0 {
			reason = 5 // cessationOfOperation
		}
		entry := x509.RevocationListEntry{
			SerialNumber:   rec.SerialNumber,
			RevocationTime: rec.RevocationTime,
			ReasonCode:     reason,
		}
		entries = append(entries, entry)
	}

	if crlNumber <= 0 {
		crlNumber = 1
	}
	num := big.NewInt(crlNumber)

	template := x509.RevocationList{
		SignatureAlgorithm:        x509.ECDSAWithSHA256,
		RevokedCertificateEntries: entries,
		Number:                    num,
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
	}

	crlDER, err := x509.CreateRevocationList(rand.Reader, &template, ca.Certificate, ca.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("creating revocation list: %w", err)
	}

	crlPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "X509 CRL",
		Bytes: crlDER,
	})

	return &CRLGenerationResult{
		CRLNumber: num,
		DER:       crlDER,
		PEM:       crlPEM,
	}, nil
}
