// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"bytes"
	"compress/zlib"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/model"
)

func testCADir(t *testing.T) string {
	t.Helper()
	return testpki.Dir(t)
}

func TestWRPAC_And_WRPRC_IssuanceAndCompliance(t *testing.T) {
	caDir := testCADir(t)
	cfg := &config.Config{
		Paths: config.PathsConfig{
			CADir: caDir,
		},
		PKI: config.PKIConfig{
			RegisterSignerName:   "registrar-signer-v1",
			WRPACCAName:          "ca-wrpac-v1",
			WRPRCSignerName:      "wrprc-signer-v2",
			StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
	}

	loader, err := NewCALoader(cfg)
	if err != nil {
		t.Fatalf("Failed to initialize CALoader: %v", err)
	}

	publicURL := "https://registrar.example.org"

	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "National Demo Bank SA",
		TradeName:  "Demo Online Bank",
		Country:    "FR",
		URL:        "https://www.banquedemo.example",
		IsPSB:      false,
		Contact: &model.ElectronicAddress{
			Email: "contact@banquedemo.example",
			Phone: "+33 1 99 00 00 00",
			URI:   "https://www.banquedemo.example/contact",
		},
		RegistryURI: publicURL + "/wrp/FR-SIREN-000000018",
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-onboarding-01",
				ServiceTradeName:  "Ouverture de compte en ligne",
				SupportURI:        "https://www.banquedemo.example/support",
				Entitlements: []string{
					"Service_Provider",
				},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "use-kyc-01",
						Purpose: []model.LanguageString{
							{Lang: "en", Value: "Identity verification for account opening"},
						},
						PrivacyPolicy: model.Policy{
							PolicyURI: "https://www.banquedemo.example/privacy",
						},
						Credentials: []model.Credential{
							{
								Format: "dc+sd-jwt",
								Claims: []model.Claim{
									{Path: []any{"family_name"}},
									{Path: []any{"given_name"}},
									{Path: []any{"birth_date"}},
								},
							},
						},
						Status: "ACTIVE",
					},
				},
			},
		},
	}

	// 1. Test WRPAC Issuance
	wrpacRes, err := IssueWRPAC(loader.WRPACCA, wrp, publicURL, 365)
	if err != nil {
		t.Fatalf("IssueWRPAC failed: %v", err)
	}

	cert := wrpacRes.Certificate
	if cert == nil {
		t.Fatal("Certificate is nil")
	}

	// Compliance checks on WRPAC:
	// A. CN = TradeName, O = LegalName, C = Country
	if cert.Subject.CommonName != wrp.TradeName {
		t.Errorf("Expected CN=%s, got %s", wrp.TradeName, cert.Subject.CommonName)
	}
	if len(cert.Subject.Organization) == 0 || cert.Subject.Organization[0] != wrp.LegalName {
		t.Errorf("Expected O=%s, got %v", wrp.LegalName, cert.Subject.Organization)
	}
	if len(cert.Subject.Country) == 0 || cert.Subject.Country[0] != "FR" {
		t.Errorf("Expected C=FR, got %v", cert.Subject.Country)
	}

	// B. organizationIdentifier present (OID 2.5.4.97)
	hasOrgID := false
	for _, n := range cert.Subject.Names {
		if n.Type.Equal(OIDOrganizationIdentifier) {
			hasOrgID = true
			if !strings.Contains(n.Value.(string), "000000018") {
				t.Errorf("organizationIdentifier does not contain SIREN: %v", n.Value)
			}
		}
	}
	if !hasOrgID {
		t.Error("Missing organizationIdentifier in WRPAC Subject")
	}

	// C. KeyUsage: digitalSignature critical
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("KeyUsage must be digitalSignature, got %v", cert.KeyUsage)
	}

	// D. No QCStatements
	for _, ext := range cert.Extensions {
		// 1.3.6.1.5.5.7.1.3 is qcStatements
		if ext.Id.String() == "1.3.6.1.5.5.7.1.3" {
			t.Error("WRPAC standard must NOT contain qcStatements extension")
		}
	}

	// E. SAN contains registryURI, WRP URL, Support URL
	hasRegistryURI := false
	hasWRPURL := false
	hasSupportURI := false
	for _, u := range cert.URIs {
		if u.String() == publicURL+"/wrp/FR-SIREN-000000018" {
			hasRegistryURI = true
		}
		if u.String() == "https://www.banquedemo.example" {
			hasWRPURL = true
		}
		if u.String() == "https://www.banquedemo.example/support" {
			hasSupportURI = true
		}
	}
	if !hasRegistryURI {
		t.Error("SAN missing registryURI (Annex IV §3(k))")
	}
	if !hasWRPURL {
		t.Error("SAN missing official WRP URL (Annex I point 5)")
	}
	if !hasSupportURI {
		t.Error("SAN missing Support URL (Annex I point 7(c))")
	}

	// F. CRL DP and AIA
	if len(cert.CRLDistributionPoints) == 0 || !strings.Contains(cert.CRLDistributionPoints[0], "/crl/ca-wrpac.crl") {
		t.Errorf("Expected CRL Distribution Point pointing to /crl/ca-wrpac.crl, got %v", cert.CRLDistributionPoints)
	}

	// G. Cryptographic verify up to ca-root-wrpac-v1
	roots := x509.NewCertPool()
	roots.AddCert(loader.WRPACCA.RootCert)
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: x509.NewCertPool(),
	}
	opts.Intermediates.AddCert(loader.WRPACCA.Certificate)

	if _, err := cert.Verify(opts); err != nil {
		t.Fatalf("WRPAC cryptographic verification up to root failed: %v", err)
	}

	// 2. Test WRPRC Issuance
	service := &wrp.Services[0]
	intendedUse := &service.IntendedUses[0]

	wrprcJWT, err := IssueWRPRC(loader.WRPRCSigner, wrp, service, intendedUse, 0, publicURL, cert, nil, "wrprc-test-01")
	if err != nil {
		t.Fatalf("IssueWRPRC failed: %v", err)
	}

	// Verify WRPRC structure
	parts := strings.Split(wrprcJWT, ".")
	if len(parts) != 3 {
		t.Fatalf("Expected 3 parts in JWS token, got %d", len(parts))
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("Decoding header: %v", err)
	}
	var header JAdESHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatalf("Unmarshalling header: %v", err)
	}

	if header.Typ != "rc-wrp+jwt" {
		t.Errorf("Expected typ 'rc-wrp+jwt', got '%s'", header.Typ)
	}
	if header.Alg != "ES256" {
		t.Errorf("Expected alg 'ES256', got '%s'", header.Alg)
	}
	if header.SigT == "" {
		t.Error("Missing sigT in JAdES header")
	}
	if header.X5tS256 == "" {
		t.Error("Missing x5t#S256 in JAdES header")
	}
	if len(header.X5c) < 2 {
		t.Errorf("Expected x5c with at least 2 certs (signer + intermediate), got %d", len(header.X5c))
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("Decoding payload: %v", err)
	}
	var payload WRPRCPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("Unmarshalling payload: %v", err)
	}

	expectedSub := wrp.ComputeOrganizationIdentifier()
	if payload.Sub != expectedSub {
		t.Errorf("Expected sub '%s', got '%s'", expectedSub, payload.Sub)
	}
	if payload.ID != "wrprc-test-01" {
		t.Errorf("Expected id 'wrprc-test-01', got '%s'", payload.ID)
	}
	if payload.PublicBody != wrp.IsPSB {
		t.Errorf("Expected public_body %v, got %v", wrp.IsPSB, payload.PublicBody)
	}
	if payload.GeneralAccessPolicy != publicURL+"/policies/general-access" {
		t.Errorf("Expected general_access_policy, got '%s'", payload.GeneralAccessPolicy)
	}
	if payload.Status.Idx != "0" {
		t.Errorf("Expected status index '0', got '%s'", payload.Status.Idx)
	}
	if !strings.HasPrefix(payload.Status.URI, publicURL) {
		t.Errorf("Expected status URI starting with publicURL, got '%s'", payload.Status.URI)
	}

	// 3. Test WRPRC without valid WRPAC -> MUST FAIL
	_, err = IssueWRPRC(loader.WRPRCSigner, wrp, service, intendedUse, 0, publicURL, nil, nil, "")
	if err == nil {
		t.Fatal("Expected IssueWRPRC to fail when WRPAC is nil, but succeeded")
	}

	// 4. Test CRL Generation
	revokedEntries := []RevokedCertRecord{
		{
			SerialNumber:   cert.SerialNumber,
			RevocationTime: time.Now().UTC(),
			ReasonCode:     5, // cessationOfOperation
		},
	}
	crlRes, err := GenerateWRPACCRL(loader.WRPACCA, revokedEntries, 1)
	if err != nil {
		t.Fatalf("GenerateWRPACCRL failed: %v", err)
	}

	parsedCRL, err := x509.ParseRevocationList(crlRes.DER)
	if err != nil {
		t.Fatalf("Parsing generated CRL: %v", err)
	}

	if err := parsedCRL.CheckSignatureFrom(loader.WRPACCA.Certificate); err != nil {
		t.Fatalf("CRL signature check failed: %v", err)
	}

	if len(parsedCRL.RevokedCertificateEntries) != 1 {
		t.Errorf("Expected 1 revoked entry, got %d", len(parsedCRL.RevokedCertificateEntries))
	}

	// The list does not say that expired certificates are kept: entries are removed when their
	// certificate expires, and the extension (2.5.29.60, GeneralizedTime) would say the opposite.
	for _, ext := range parsedCRL.Extensions {
		if ext.Id.String() == "2.5.29.60" {
			t.Error("the CRL carries an expiredCertsOnCRL extension although expired entries are removed")
		}
	}
	// Every extension of the CRL parses: the two the registrar sets are the number and the authority key.
	if parsedCRL.Number == nil || parsedCRL.Number.Int64() != 1 {
		t.Errorf("CRL number = %v, want 1", parsedCRL.Number)
	}

	// 5. Test Token Status List
	slToken, err := GenerateTokenStatusList(loader.WRPRCStatusSigner, publicURL, []int{0, 42})
	if err != nil {
		t.Fatalf("GenerateTokenStatusList failed: %v", err)
	}

	slParts := strings.Split(slToken, ".")
	if len(slParts) != 3 {
		t.Fatalf("Expected 3 parts in Status List JWT, got %d", len(slParts))
	}
	slPayloadBytes, err := base64.RawURLEncoding.DecodeString(slParts[1])
	if err != nil {
		t.Fatalf("Decoding SL payload: %v", err)
	}
	var slPayload StatusListPayload
	if err := json.Unmarshal(slPayloadBytes, &slPayload); err != nil {
		t.Fatalf("Unmarshalling SL payload: %v", err)
	}
	if slPayload.StatusList.Bits != 1 {
		t.Errorf("Expected bits=1, got %d", slPayload.StatusList.Bits)
	}
	if slPayload.StatusList.Lst == "" {
		t.Fatal("Empty lst bitstring")
	}

	// Verify ZLIB decompression and revoked bits
	deflatedBytes, err := base64.RawURLEncoding.DecodeString(slPayload.StatusList.Lst)
	if err != nil {
		t.Fatalf("base64 decode of lst: %v", err)
	}
	zlibReader, err := zlib.NewReader(bytes.NewReader(deflatedBytes))
	if err != nil {
		t.Fatalf("zlib reader creation: %v", err)
	}
	rawBits, err := io.ReadAll(zlibReader)
	zlibReader.Close()
	if err != nil {
		t.Fatalf("reading zlib stream: %v", err)
	}

	bit0 := (rawBits[0/8] >> (0 % 8)) & 1
	bit42 := (rawBits[42/8] >> (42 % 8)) & 1
	bit1 := (rawBits[1/8] >> (1 % 8)) & 1
	if bit0 != 1 {
		t.Errorf("expected bit 0 to be 1 (revoked), got %d", bit0)
	}
	if bit42 != 1 {
		t.Errorf("expected bit 42 to be 1 (revoked), got %d", bit42)
	}
	if bit1 != 0 {
		t.Errorf("expected bit 1 to be 0 (valid), got %d", bit1)
	}
}

func TestIssueWRPRC_DCQLCredentials(t *testing.T) {
	caDir := testCADir(t)
	cfg := &config.Config{
		Paths: config.PathsConfig{
			CADir: caDir,
		},
		PKI: config.PKIConfig{
			RegisterSignerName:   "registrar-signer-v1",
			WRPACCAName:          "ca-wrpac-v1",
			WRPRCSignerName:      "wrprc-signer-v2",
			StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
	}
	loader, err := NewCALoader(cfg)
	if err != nil {
		t.Fatalf("NewCALoader failed: %v", err)
	}

	publicURL := "https://registrar.example.org"

	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "National Demo Bank SA",
		TradeName:  "Demo Online Bank",
		Country:    "FR",
		URL:        "https://www.banquedemo.example",
		IsPSB:      false,
	}

	wrpacRes, err := IssueWRPAC(loader.WRPACCA, wrp, publicURL, 365)
	if err != nil {
		t.Fatalf("IssueWRPAC failed: %v", err)
	}

	// 1. Test PID mdoc: path = ["eu.europa.ec.eudi.pid.1", "family_name"]
	t.Run("PID_mdoc", func(t *testing.T) {
		service := &model.WalletRelyingPartyService{
			ServiceIdentifier: "srv-pid-mdoc",
			ServiceTradeName:  "Service PID mdoc",
			Entitlements:      []string{"Service_Provider"},
		}
		intendedUse := &model.IntendedUse{
			IntendedUseID: "use-pid-mdoc",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "mdoc identity verification"}},
			Credentials: []model.Credential{
				{
					Format: "mso_mdoc",
					Type:   "eu.europa.ec.eudi.pid.1",
					Claims: []model.Claim{
						{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name"}},
					},
				},
			},
		}

		wrprcJWT, err := IssueWRPRC(loader.WRPRCSigner, wrp, service, intendedUse, 1, publicURL, wrpacRes.Certificate, nil, "wrprc-mdoc-01")
		if err != nil {
			t.Fatalf("IssueWRPRC failed for mdoc: %v", err)
		}

		parts := strings.Split(wrprcJWT, ".")
		if len(parts) != 3 {
			t.Fatalf("expected 3 parts in JWT, got %d", len(parts))
		}
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatalf("base64 decoding payload: %v", err)
		}

		// Verify raw JSON structure for meta
		var rawPayload map[string]any
		if err := json.Unmarshal(payloadBytes, &rawPayload); err != nil {
			t.Fatalf("unmarshalling raw payload: %v", err)
		}
		credsRaw, ok := rawPayload["credentials"].([]any)
		if !ok || len(credsRaw) != 1 {
			t.Fatalf("expected 1 credential in raw payload, got: %v", rawPayload["credentials"])
		}
		cred0Raw := credsRaw[0].(map[string]any)
		if cred0Raw["format"] != "mso_mdoc" {
			t.Errorf("expected format 'mso_mdoc', got %v", cred0Raw["format"])
		}
		metaRaw, ok := cred0Raw["meta"].(map[string]any)
		if !ok {
			t.Fatalf("expected meta object in credential, got: %v", cred0Raw["meta"])
		}
		if metaRaw["doctype_value"] != "eu.europa.ec.eudi.pid.1" {
			t.Errorf("expected doctype_value 'eu.europa.ec.eudi.pid.1', got %v", metaRaw["doctype_value"])
		}
		if _, exists := metaRaw["vct_values"]; exists {
			t.Errorf("vct_values should NOT be present in mdoc meta: %v", metaRaw)
		}

		// Verify decoded WRPRCPayload and claims path
		var payload WRPRCPayload
		if err := json.Unmarshal(payloadBytes, &payload); err != nil {
			t.Fatalf("unmarshalling WRPRCPayload: %v", err)
		}
		if len(payload.Credentials) != 1 {
			t.Fatalf("expected 1 credential, got %d", len(payload.Credentials))
		}
		cred := payload.Credentials[0]
		if len(cred.Claims) != 1 {
			t.Fatalf("expected 1 claim, got %d", len(cred.Claims))
		}
		expectedPath := []any{"eu.europa.ec.eudi.pid.1", "family_name"}
		if !reflect.DeepEqual(cred.Claims[0].Path, expectedPath) {
			t.Errorf("expected path %v, got %v", expectedPath, cred.Claims[0].Path)
		}
	})

	// 2. Test PID SD-JWT: path = ["address", "locality"]
	t.Run("PID_sdjwt", func(t *testing.T) {
		service := &model.WalletRelyingPartyService{
			ServiceIdentifier: "srv-pid-sdjwt",
			ServiceTradeName:  "Service PID SD-JWT",
			Entitlements:      []string{"Service_Provider"},
		}
		intendedUse := &model.IntendedUse{
			IntendedUseID: "use-pid-sdjwt",
			Purpose:       []model.LanguageString{{Lang: "en", Value: "SD-JWT address verification"}},
			Credentials: []model.Credential{
				{
					Format: "dc+sd-jwt",
					Type:   "urn:eu.europa.ec.eudi:pid:1",
					Claims: []model.Claim{
						{Path: []any{"address", "locality"}},
					},
				},
			},
		}

		wrprcJWT, err := IssueWRPRC(loader.WRPRCSigner, wrp, service, intendedUse, 2, publicURL, wrpacRes.Certificate, nil, "wrprc-sdjwt-01")
		if err != nil {
			t.Fatalf("IssueWRPRC failed for SD-JWT: %v", err)
		}

		parts := strings.Split(wrprcJWT, ".")
		if len(parts) != 3 {
			t.Fatalf("expected 3 parts in JWT, got %d", len(parts))
		}
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatalf("base64 decoding payload: %v", err)
		}

		// Verify raw JSON structure for meta
		var rawPayload map[string]any
		if err := json.Unmarshal(payloadBytes, &rawPayload); err != nil {
			t.Fatalf("unmarshalling raw payload: %v", err)
		}
		credsRaw, ok := rawPayload["credentials"].([]any)
		if !ok || len(credsRaw) != 1 {
			t.Fatalf("expected 1 credential in raw payload, got: %v", rawPayload["credentials"])
		}
		cred0Raw := credsRaw[0].(map[string]any)
		if cred0Raw["format"] != "dc+sd-jwt" {
			t.Errorf("expected format 'dc+sd-jwt', got %v", cred0Raw["format"])
		}
		metaRaw, ok := cred0Raw["meta"].(map[string]any)
		if !ok {
			t.Fatalf("expected meta object in credential, got: %v", cred0Raw["meta"])
		}
		vctsRaw, ok := metaRaw["vct_values"].([]any)
		if !ok || len(vctsRaw) != 1 || vctsRaw[0] != "urn:eu.europa.ec.eudi:pid:1" {
			t.Errorf("expected vct_values ['urn:eu.europa.ec.eudi:pid:1'], got %v", metaRaw["vct_values"])
		}
		if _, exists := metaRaw["doctype_value"]; exists {
			t.Errorf("doctype_value should NOT be present in SD-JWT meta: %v", metaRaw)
		}

		// Verify decoded WRPRCPayload and claims path
		var payload WRPRCPayload
		if err := json.Unmarshal(payloadBytes, &payload); err != nil {
			t.Fatalf("unmarshalling WRPRCPayload: %v", err)
		}
		if len(payload.Credentials) != 1 {
			t.Fatalf("expected 1 credential, got %d", len(payload.Credentials))
		}
		cred := payload.Credentials[0]
		if len(cred.Claims) != 1 {
			t.Fatalf("expected 1 claim, got %d", len(cred.Claims))
		}
		expectedPath := []any{"address", "locality"}
		if !reflect.DeepEqual(cred.Claims[0].Path, expectedPath) {
			t.Errorf("expected path %v, got %v", expectedPath, cred.Claims[0].Path)
		}
	})
}
