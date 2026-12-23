// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package dcqlcheck_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func TestProduceAndVerifyVector002_PIDProvider(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "registration-vector-002-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	caDir := os.Getenv("REGISTRAR_CA_DIR")
	if caDir == "" {
		t.Skip("REGISTRAR_CA_DIR not set, test vector 002 skipped (no default relative path)")
	}
	if _, err := os.Stat(caDir); err != nil {
		t.Skipf("REGISTRAR_CA_DIR directory (%s) not found, test vector 002 skipped: %v", caDir, err)
	}

	cfg := &config.Config{
		Paths: config.PathsConfig{
			DataDir: tempDir,
			CADir:   caDir,
		},
		Server: config.ServerConfig{
			PublicURL: "https://registrar.example.org",
		},
		Security: config.SecurityConfig{
			KEKSecret:        "test-kek-passphrase-32bytes-secret!",
			KeyRetentionDays: 7,
		},
		PKI: config.PKIConfig{
			RegisterSignerName:   "registrar-signer-v1",
			WRPACCAName:          "ca-wrpac-v1",
			WRPRCSignerName:      "wrprc-signer-v2",
			StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
	}

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("failed to load CA: %v", err)
	}

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("failed to create repository: %v", err)
	}

	svc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("failed to create issuance service: %v", err)
	}

	// 1. Definition of the PID Provider WRP & Request (DEMO PID Provider)
	pidWRP := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000067",
		LegalName:  "DEMO PID Provider",
		TradeName:  "DEMO PID Provider",
		Country:    "FR",
		URL:        "https://pid-provider.demo.example",
		Status:     model.WRPStatusRegistered,
		IsPSB:      false,
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000067"},
		},
		Contact: &model.ElectronicAddress{
			Email: "contact@pid-provider.demo.example",
			Phone: "+33 1 00 00 00 00",
			URI:   "https://pid-provider.demo.example/contact",
		},
		LegalRepresentative: &model.LegalRepresentative{
			Name:  "Demo Director",
			Role:  "Legal representative",
			Email: "contact@pid-provider.demo.example",
			Phone: "+33 1 00 00 00 00",
		},
		SupervisoryAuthority: model.SupervisoryAuthority{
			Name:    "Demo Data Protection Authority (DPA)",
			Country: "FR",
			URI:     "https://dpa.demo.example",
			Contact: &model.ElectronicAddress{
				Email: "dpo@demo.example",
			},
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-demo-pid-provider",
				ServiceTradeName:  "DEMO PID Provider",
				ServiceDescription: []model.LanguageString{
					{
						Lang:  "fr",
						Value: "Délivrance de l'attestation PID de démonstration (Person Identification Data) pour le portefeuille européen d'identité numérique (EUDI Wallet)",
					},
					{
						Lang:  "en",
						Value: "Issuance of demonstration PID (Person Identification Data) attestation for the European Digital Identity Wallet (EUDI Wallet)",
					},
				},
				Status: "ACTIVE",
				Entitlements: []string{
					"PID_Provider",
				},
				ProvidesAttestations: []model.ProvidedAttestation{
					{
						Format: "mso_mdoc",
						Type:   "eu.europa.ec.eudi.pid.1",
					},
					{
						Format: "dc+sd-jwt",
						Type:   "urn:eudi:pid:1",
					},
				},
				IntendedUses: nil, // Issuer only: no verifier intended uses or credentials
			},
		},
	}

	submissionDate := time.Date(2026, 10, 22, 8, 0, 0, 0, time.UTC)
	requestReq := &model.Request{
		RequestID:     "req-vector-002-pid-provider",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: pidWRP.Identifier,
		Status:        model.ReqStatusAccepted,
		SubmittedBy:   "declarant_demo",
		SubmittedAt:   &submissionDate,
		Proposed:      *pidWRP,
	}

	// 2. Issuance workflow execution
	if err := svc.ApplyAcceptedRequest(requestReq, "operator_audit"); err != nil {
		t.Fatalf("ApplyAcceptedRequest failed: %v", err)
	}

	savedWRP, err := repo.GetWRP(pidWRP.Identifier)
	if err != nil {
		t.Fatalf("GetWRP failed: %v", err)
	}

	var wrprcID string
	var wrpacSerial string
	for _, c := range savedWRP.Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			wrprcID = c.ID
		}
		if c.Type == "WRPAC" && c.Status == "VALID" {
			wrpacSerial = c.SerialHex
		}
	}
	if wrprcID == "" {
		t.Fatalf("no valid WRPRC found in saved WRP")
	}
	if wrpacSerial == "" {
		t.Fatalf("no valid WRPAC found in saved WRP")
	}

	wrprcJWTBytes, err := repo.GetWRPRCJWS(pidWRP.Identifier, wrprcID)
	if err != nil {
		t.Fatalf("failed to read WRPRC JWS: %v", err)
	}
	wrprcJWTStr := string(wrprcJWTBytes)

	wrpacPEM, err := repo.GetWRPACCert(pidWRP.Identifier, wrpacSerial)
	if err != nil {
		t.Fatalf("failed to read WRPAC PEM: %v", err)
	}

	// Build WRPAC full chain (entity + intermediate + root)
	var wrpacChainBuf bytes.Buffer
	wrpacChainBuf.Write(wrpacPEM)
	if !bytes.HasSuffix(wrpacPEM, []byte("\n")) {
		wrpacChainBuf.WriteByte('\n')
	}
	if loader.WRPACCA != nil && loader.WRPACCA.Certificate != nil {
		_ = pem.Encode(&wrpacChainBuf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: loader.WRPACCA.Certificate.Raw,
		})
	}
	if loader.WRPACCA != nil && loader.WRPACCA.RootCert != nil {
		_ = pem.Encode(&wrpacChainBuf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: loader.WRPACCA.RootCert.Raw,
		})
	}

	// Parse and format JWT payload
	jwtParts := strings.Split(wrprcJWTStr, ".")
	if len(jwtParts) != 3 {
		t.Fatalf("invalid JWT structure: expected 3 parts, got %d", len(jwtParts))
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(jwtParts[1])
	if err != nil {
		t.Fatalf("failed to base64url decode payload: %v", err)
	}
	var payloadMap map[string]any
	if err := json.Unmarshal(payloadRaw, &payloadMap); err != nil {
		t.Fatalf("failed to parse payload JSON: %v", err)
	}
	payloadPretty, err := json.MarshalIndent(payloadMap, "", "  ")
	if err != nil {
		t.Fatalf("failed to pretty print payload: %v", err)
	}

	// Format OpenID4VCI issuer_info.json snippet
	issuerInfo := map[string]string{
		"format": "registration_cert",
		"data":   wrprcJWTStr,
	}
	issuerInfoBytes, err := json.MarshalIndent(issuerInfo, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal issuer_info: %v", err)
	}

	// Format request.json
	requestBytes, err := json.MarshalIndent(requestReq, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal request.json: %v", err)
	}

	vectorDir := "../../testvectors/registration/002-pid-provider"

	if shouldUpdateVectors() {
		if err := os.MkdirAll(vectorDir, 0755); err != nil {
			t.Fatalf("failed to create vector dir: %v", err)
		}

		if err := os.WriteFile(filepath.Join(vectorDir, "request.json"), append(requestBytes, '\n'), 0644); err != nil {
			t.Fatalf("failed to write request.json: %v", err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "wrprc.jwt"), []byte(wrprcJWTStr), 0644); err != nil {
			t.Fatalf("failed to write wrprc.jwt: %v", err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "wrprc.payload.json"), append(payloadPretty, '\n'), 0644); err != nil {
			t.Fatalf("failed to write wrprc.payload.json: %v", err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "issuer_info.json"), append(issuerInfoBytes, '\n'), 0644); err != nil {
			t.Fatalf("failed to write issuer_info.json: %v", err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "chain.pem"), wrpacChainBuf.Bytes(), 0644); err != nil {
			t.Fatalf("failed to write chain.pem: %v", err)
		}

		readmeContent := `# Test vector 002: PID Provider (attestation issuer)

## 1. Context and role
This vector documents and validates the registration and issuance of a **WRPRC** (Wallet Relying Party Registration Certificate) token for a demonstration **person identification data provider (PID Provider)**, within the meaning of Implementing Regulation (EU) 2025/848 and ETSI TS 119 475.

- **Legal entity**: DEMO PID Provider
- **NTR identifier**: NTRFR-000000067 (SIREN 000000067)
- **Public status**: public_body: false
- **Legal entitlement**: https://uri.etsi.org/19475/Entitlement/PID_Provider
- **Issued attestations (provides_attestations)**:
  1. mso_mdoc (ISO/IEC 18013-5): doctype_value = eu.europa.ec.eudi.pid.1
  2. dc+sd-jwt (IETF SD-JWT VC): vct_values = ["urn:eudi:pid:1"]

## 2. Rules of the specifications that this vector follows
- **ETSI TS 119 475 Table 7**: issuer token containing **no** relying-party block (intended_use_id, purpose, credentials).
- **ETSI TS 119 475 Annex A.2**: entitlement given as a full canonical URI (https://uri.etsi.org/19475/Entitlement/PID_Provider).
- **OpenID4VP § 6.1 & Annex C**: attestation metadata (meta) as an object with doctype_value or vct_values.
- **OpenID4VCI**: issuer_info.json format ({"format": "registration_cert", "data": "<jwt>"}).

## 3. Vector files
- request.json: original registration request submitted by the declarant.
- wrprc.jwt: compact JWS token signed (JAdES B-B) by the registration authority.
- wrprc.payload.json: decoded JSON payload of the WRPRC token.
- issuer_info.json: OpenID4VCI snippet for the PID provider configuration.
- chain.pem: certification chain of the associated WRPAC certificate.

## 4. Automated verification
` + "```bash" + `
go test -v -count=1 -run TestProduceAndVerifyVector002_PIDProvider ./pkg/dcqlcheck
` + "```" + `
`
		if err := os.WriteFile(filepath.Join(vectorDir, "README.md"), []byte(readmeContent), 0644); err != nil {
			t.Fatalf("failed to write README.md: %v", err)
		}
	}

	// 3. Validation and assertions on vector files
	for _, fname := range []string{"request.json", "wrprc.jwt", "wrprc.payload.json", "issuer_info.json", "chain.pem", "README.md"} {
		path := filepath.Join(vectorDir, fname)
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("vector 002 file missing %s: %v", path, err)
		}
	}

	// Validate wrprc.payload.json conformance (ETSI TS 119 475 Table 7)
	payloadBytes, err := os.ReadFile(filepath.Join(vectorDir, "wrprc.payload.json"))
	if err != nil {
		t.Fatalf("failed to read wrprc.payload.json: %v", err)
	}
	var parsedPayload map[string]any
	if err := json.Unmarshal(payloadBytes, &parsedPayload); err != nil {
		t.Fatalf("failed to parse wrprc.payload.json: %v", err)
	}

	// Assert entitlements
	entitlements, ok := parsedPayload["entitlements"].([]any)
	if !ok || len(entitlements) != 1 {
		t.Fatalf("expected 1 entitlement, got: %v", parsedPayload["entitlements"])
	}
	expectedEntitlement := "https://uri.etsi.org/19475/Entitlement/PID_Provider"
	if entitlements[0] != expectedEntitlement {
		t.Errorf("expected entitlement %q, got %q", expectedEntitlement, entitlements[0])
	}

	// Assert provides_attestations
	provAtt, ok := parsedPayload["provides_attestations"].([]any)
	if !ok || len(provAtt) != 2 {
		t.Fatalf("expected 2 provides_attestations, got: %v", parsedPayload["provides_attestations"])
	}
	att0 := provAtt[0].(map[string]any)
	if att0["format"] != "mso_mdoc" {
		t.Errorf("att0 format expected mso_mdoc, got %v", att0["format"])
	}
	meta0 := att0["meta"].(map[string]any)
	if meta0["doctype_value"] != "eu.europa.ec.eudi.pid.1" {
		t.Errorf("att0 doctype_value expected eu.europa.ec.eudi.pid.1, got %v", meta0["doctype_value"])
	}

	att1 := provAtt[1].(map[string]any)
	if att1["format"] != "dc+sd-jwt" {
		t.Errorf("att1 format expected dc+sd-jwt, got %v", att1["format"])
	}
	meta1 := att1["meta"].(map[string]any)
	vctList := meta1["vct_values"].([]any)
	if len(vctList) != 1 || vctList[0] != "urn:eudi:pid:1" {
		t.Errorf("att1 vct_values expected ['urn:eudi:pid:1'], got %v", vctList)
	}

	// Assert STRICT ABSENCE of verifier claims in issuer WRPRC
	for _, forbidden := range []string{"credentials", "purpose", "intended_use_id"} {
		if val, exists := parsedPayload[forbidden]; exists && val != nil {
			t.Errorf("forbidden verifier claim %q present in issuer WRPRC: %v", forbidden, val)
		}
	}

	// Validate issuer_info.json
	issuerInfoRaw, err := os.ReadFile(filepath.Join(vectorDir, "issuer_info.json"))
	if err != nil {
		t.Fatalf("failed to read issuer_info.json: %v", err)
	}
	var parsedIssuerInfo map[string]string
	if err := json.Unmarshal(issuerInfoRaw, &parsedIssuerInfo); err != nil {
		t.Fatalf("failed to parse issuer_info.json: %v", err)
	}
	if parsedIssuerInfo["format"] != "registration_cert" {
		t.Errorf("issuer_info format expected 'registration_cert', got %q", parsedIssuerInfo["format"])
	}
	jwtInInfo := strings.TrimSpace(parsedIssuerInfo["data"])
	tokenFileContent, err := os.ReadFile(filepath.Join(vectorDir, "wrprc.jwt"))
	if err != nil {
		t.Fatalf("failed to read wrprc.jwt: %v", err)
	}
	if jwtInInfo != strings.TrimSpace(string(tokenFileContent)) {
		t.Errorf("issuer_info data does not match wrprc.jwt")
	}

	// Validate JWS signature of wrprc.jwt
	tokenParts := strings.Split(jwtInInfo, ".")
	if len(tokenParts) != 3 {
		t.Fatalf("wrprc.jwt does not have 3 parts")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(tokenParts[0])
	if err != nil {
		t.Fatalf("failed to decode JWS header: %v", err)
	}
	var headerMap map[string]any
	if err := json.Unmarshal(headerJSON, &headerMap); err != nil {
		t.Fatalf("failed to parse JWS header: %v", err)
	}
	if headerMap["typ"] != "rc-wrp+jwt" {
		t.Errorf("expected typ rc-wrp+jwt, got %v", headerMap["typ"])
	}
	if headerMap["alg"] != "ES256" {
		t.Errorf("expected alg ES256, got %v", headerMap["alg"])
	}
	x5c, ok := headerMap["x5c"].([]any)
	if !ok || len(x5c) == 0 {
		t.Fatalf("missing or invalid x5c header: %v", headerMap["x5c"])
	}
	leafCertDER, err := base64.StdEncoding.DecodeString(x5c[0].(string))
	if err != nil {
		t.Fatalf("failed to base64 decode leaf cert from x5c: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafCertDER)
	if err != nil {
		t.Fatalf("failed to parse leaf certificate: %v", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(tokenParts[2])
	if err != nil {
		t.Fatalf("failed to decode signature: %v", err)
	}
	if len(sigBytes) != 64 {
		t.Fatalf("expected 64 bytes JWS signature, got %d", len(sigBytes))
	}

	signedContent := tokenParts[0] + "." + tokenParts[1]
	hash := sha256.Sum256([]byte(signedContent))
	pubKey, ok := leafCert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("signer cert is not ECDSA: %T", leafCert.PublicKey)
	}
	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])
	if !ecdsa.Verify(pubKey, hash[:], r, s) {
		t.Errorf("WRPRC JWS signature verification failed")
	}

	// Validate chain.pem (WRPAC certificate chain)
	chainPEMBytes, err := os.ReadFile(filepath.Join(vectorDir, "chain.pem"))
	if err != nil {
		t.Fatalf("failed to read chain.pem: %v", err)
	}
	var chainCerts []*x509.Certificate
	rest := chainPEMBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatalf("failed to parse certificate in chain.pem: %v", err)
			}
			chainCerts = append(chainCerts, c)
		}
	}
	if len(chainCerts) < 2 {
		t.Errorf("expected at least 2 certificates in chain.pem, got %d", len(chainCerts))
	}

	t.Logf("✓ Verified Vector 002 (PID Provider): WRPRC JWS signature valid, Table 7 compliant, ETSI A.2 URI verified")
}
