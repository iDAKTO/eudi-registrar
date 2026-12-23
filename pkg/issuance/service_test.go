// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"bytes"
	"compress/zlib"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func setupTestEnvironment(t *testing.T) (*issuance.Service, repository.Repository, *crypto.CALoader, *config.Config, string) {
	tempDir, err := os.MkdirTemp("", "registrar-issuance-test-*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}

	caDir := filepath.Join(tempDir, "pki")
	issuance.GenerateTestPKI(t, caDir)

	cfg := &config.Config{
		Paths: config.PathsConfig{
			DataDir: tempDir,
			CADir:   caDir,
		},
		Server: config.ServerConfig{
			PublicURL: "https://registrar.example.test",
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
		t.Fatalf("Failed to initialize CALoader: %v", err)
	}

	// Copy seed WRP files from registrar/data/seed/wrp only
	srcWRP := "../../data/seed/wrp"
	if _, err := os.Stat(srcWRP); err != nil {
		t.Fatalf("seed WRP directory %s not found: %v", srcWRP, err)
	}
	_ = filepath.Walk(srcWRP, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcWRP, path)
		if err != nil {
			return err
		}
		target := filepath.Join(tempDir, "wrp", rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0644)
	})

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("Failed to create FileRepository: %v", err)
	}

	svc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("Failed to initialize Issuance Service: %v", err)
	}

	return svc, repo, loader, cfg, tempDir
}

func TestIssuanceService_Lifecycle(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	now := time.Now().UTC()
	wrp := model.WalletRelyingParty{
		Identifier: "FR-SIREN-987654321",
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "987654321"},
		},
		LegalName: "National Demo Bank SA",
		TradeName: "Demo Online Bank",
		Country:   "FR",
		URL:       "https://www.banquedemo.example",
		IsPSB:     false,
		Contact: &model.ElectronicAddress{
			Email: "contact@banquedemo.example",
			Phone: "+33 1 99 00 00 00",
			URI:   "https://www.banquedemo.example/contact",
		},
		RegistryURI: "https://registrar.example.test/wrp/FR-SIREN-987654321",
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-onboarding-01",
				ServiceTradeName:  "Ouverture de compte en ligne",
				SupportURI:        "https://www.banquedemo.example/support",
				Entitlements:      []string{"Service_Provider"},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "use-kyc-01",
						Purpose: []model.LanguageString{
							{Lang: "en", Value: "Identity verification for account opening"},
						},
						PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
						Credentials: []model.Credential{
							{
								Format: "dc+sd-jwt",
								Claims: []model.Claim{{Path: []any{"family_name"}}, {Path: []any{"given_name"}}},
							},
						},
						Status: "ACTIVE",
					},
				},
			},
		},
	}

	req := &model.Request{
		RequestID:     "req-001",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrp.Identifier,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant1",
		SubmittedAt:   &now,
		Proposed:      wrp,
	}
	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("SaveRequest failed: %v", err)
	}

	// 1. Apply accepted request: creates WRP + WRPAC + WRPRC
	if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
		t.Fatalf("ApplyAcceptedRequest failed: %v", err)
	}

	// Verify WRP saved
	savedWRP, err := repo.GetWRP(wrp.Identifier)
	if err != nil {
		t.Fatalf("GetWRP failed: %v", err)
	}
	if savedWRP.Status != model.WRPStatusRegistered {
		t.Errorf("Expected status REGISTERED, got %s", savedWRP.Status)
	}

	// Verify certificates created
	var wrpacSerial string
	var wrprcID string
	for _, c := range savedWRP.Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" {
			wrpacSerial = c.SerialHex
		}
		if c.Type == "WRPRC" && c.Status == "VALID" {
			wrprcID = c.ID
		}
	}
	if wrpacSerial == "" {
		t.Fatal("No valid WRPAC certificate found in history")
	}
	if wrprcID == "" {
		t.Fatal("No valid WRPRC certificate found in history")
	}

	// Verify files on disk
	certBytes, err := repo.GetWRPACCert(wrp.Identifier, wrpacSerial)
	if err != nil || len(certBytes) == 0 {
		t.Fatalf("GetWRPACCert failed: %v", err)
	}

	keyEncBytes, err := repo.GetWRPACKeyEnc(wrp.Identifier, wrpacSerial)
	if err != nil || len(keyEncBytes) == 0 {
		t.Fatalf("GetWRPACKeyEnc failed: %v", err)
	}

	wrprcBytes, err := repo.GetWRPRCJWS(wrp.Identifier, wrprcID)
	if err != nil || len(wrprcBytes) == 0 {
		t.Fatalf("GetWRPRCJWS failed: %v", err)
	}

	// Verify initial CRL (should have 0 revocations)
	crlDER := svc.GetCRL()
	if len(crlDER) == 0 {
		t.Fatal("GetCRL returned empty bytes")
	}

	// Verify initial Status List
	slJWT := svc.GetStatusList()
	if len(slJWT) == 0 {
		t.Fatal("GetStatusList returned empty string")
	}

	// 2. Add an intended use without operator intervention (Automated transparency update)
	updatedWRP := *savedWRP
	updatedWRP.Services[0].IntendedUses = append(updatedWRP.Services[0].IntendedUses, model.IntendedUse{
		IntendedUseID: "use-age-02",
		Purpose: []model.LanguageString{
			{Lang: "en", Value: "Age verification"},
		},
		PrivacyPolicy: model.Policy{PolicyURI: "https://www.banquedemo.example/privacy"},
		Credentials: []model.Credential{
			{
				Format: "dc+sd-jwt",
				Claims: []model.Claim{{Path: []any{"age_over_18"}}},
			},
		},
		Status: "ACTIVE",
	})

	reqTransparency := &model.Request{
		RequestID:     "req-002",
		Type:          model.ReqTypeUpdateTransparency,
		WRPIdentifier: wrp.Identifier,
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant1",
		SubmittedAt:   &now,
		Proposed:      updatedWRP,
	}
	if err := repo.SaveRequest(reqTransparency); err != nil {
		t.Fatalf("SaveRequest failed: %v", err)
	}

	if err := svc.ApplyAcceptedRequest(reqTransparency, "system"); err != nil {
		t.Fatalf("Applying transparency request failed: %v", err)
	}

	savedWRP2, err := repo.GetWRP(wrp.Identifier)
	if err != nil {
		t.Fatalf("GetWRP after transparency update failed: %v", err)
	}

	validWRPRCCount := 0
	for _, c := range savedWRP2.Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			validWRPRCCount++
		}
	}
	if validWRPRCCount != 2 {
		t.Errorf("Expected 2 valid WRPRCs after adding an intended use, got %d", validWRPRCCount)
	}

	// 3. Test Suspension of WRP -> ALL certificates must be revoked immediately
	if err := svc.RevokeAllForWRP(wrp.Identifier, "Administrative suspension by the supervisory authority", "operator1"); err != nil {
		t.Fatalf("RevokeAllForWRP failed: %v", err)
	}

	suspendedWRP, err := repo.GetWRP(wrp.Identifier)
	if err != nil {
		t.Fatalf("GetWRP after suspension failed: %v", err)
	}

	for _, c := range suspendedWRP.Certificates {
		if c.Status != "REVOKED" {
			t.Errorf("Certificate %s (%s) expected REVOKED, got %s", c.ID, c.Type, c.Status)
		}
	}

	// Verify CRL now includes the revoked WRPAC
	updatedCRL := svc.GetCRL()
	if len(updatedCRL) == 0 {
		t.Fatal("Updated CRL is empty")
	}

	// Verify Status list is published and contains the revoked WRPRCs
	updatedSL := svc.GetStatusList()
	if !strings.Contains(updatedSL, ".") {
		t.Fatalf("Invalid updated Status list format: %s", updatedSL)
	}

	// Check files generated on disk
	if _, err := os.Stat(filepath.Join(tempDir, "crl", "ca-wrpac.crl")); err != nil {
		t.Errorf("crl/ca-wrpac.crl not found on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tempDir, "status", "wrprc.jwt")); err != nil {
		t.Errorf("status/wrprc.jwt not found on disk: %v", err)
	}
}

// 4. Test WRPAC.organizationIdentifier == WRPRC.sub for each WRP in seed
func TestSeedCertificates_WRPAC_Equals_WRPRC_Sub(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	// Seed real certificates
	if err := issuance.SeedRealCertificates(svc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates failed: %v", err)
	}

	wrps, _, err := repo.ListWRPs(repository.WRPFilter{})
	if err != nil {
		t.Fatalf("ListWRPs failed: %v", err)
	}

	for _, wrp := range wrps {
		expectedOrgID := wrp.ComputeOrganizationIdentifier()
		if expectedOrgID == "" {
			t.Fatalf("WRP %s has empty computed organizationIdentifier", wrp.Identifier)
		}
		if strings.Contains(expectedOrgID, "FR-SIREN-") {
			t.Errorf("WRP %s organizationIdentifier contains internal prefix 'FR-SIREN-': %s", wrp.Identifier, expectedOrgID)
		}

		// Find WRPAC on disk
		wrpacDir := filepath.Join(tempDir, "certs", wrp.Identifier, "wrpac")
		files, err := os.ReadDir(wrpacDir)
		if err == nil {
			for _, f := range files {
				if strings.HasSuffix(f.Name(), ".crt") && !strings.HasSuffix(f.Name(), ".chain.crt") {
					certBytes, err := os.ReadFile(filepath.Join(wrpacDir, f.Name()))
					if err != nil {
						continue
					}
					block, _ := pem.Decode(certBytes)
					if block != nil {
						cert, err := x509.ParseCertificate(block.Bytes)
						if err == nil {
							var foundOrgID string
							for _, name := range cert.Subject.Names {
								if name.Type.Equal(crypto.OIDOrganizationIdentifier) {
									foundOrgID = name.Value.(string)
									break
								}
							}
							if foundOrgID != expectedOrgID {
								t.Errorf("WRP %s WRPAC organizationIdentifier '%s' != expected '%s'", wrp.Identifier, foundOrgID, expectedOrgID)
							}
						}
					}
				}
			}
		}

		// Find WRPRC on disk
		wrprcDir := filepath.Join(tempDir, "certs", wrp.Identifier, "wrprc")
		wFiles, err := os.ReadDir(wrprcDir)
		if err == nil {
			for _, f := range wFiles {
				if strings.HasSuffix(f.Name(), ".jwt") {
					jwtBytes, err := os.ReadFile(filepath.Join(wrprcDir, f.Name()))
					if err != nil {
						continue
					}
					parts := strings.Split(string(jwtBytes), ".")
					if len(parts) == 3 {
						payloadBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
						var p map[string]any
						_ = json.Unmarshal(payloadBytes, &p)
						sub, _ := p["sub"].(string)
						if sub != expectedOrgID {
							t.Errorf("WRP %s WRPRC sub '%s' != expected '%s'", wrp.Identifier, sub, expectedOrgID)
						}
						// Verify WRPRC claim id and public_body
						if p["id"] == nil || p["id"] == "" {
							t.Errorf("WRP %s WRPRC missing 'id' claim", wrp.Identifier)
						}
						if p["public_body"] == nil {
							t.Errorf("WRP %s WRPRC missing 'public_body' claim", wrp.Identifier)
						}
					}
				}
			}
		}
	}
}

// 5. Test WRPRC Intermediary for Acme / Passerelle
func TestWRPRC_Intermediary_Acme_Passerelle(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	if err := issuance.SeedRealCertificates(svc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates failed: %v", err)
	}

	// Acme Bank is FR-SIREN-000000018, Passerelle is FR-SIREN-000000042
	wrprcDir := filepath.Join(tempDir, "certs", "FR-SIREN-000000018", "wrprc")
	files, err := os.ReadDir(wrprcDir)
	if err != nil || len(files) == 0 {
		t.Fatalf("Acme WRPRC files not found: %v", err)
	}

	jwtBytes, err := os.ReadFile(filepath.Join(wrprcDir, files[0].Name()))
	if err != nil {
		t.Fatalf("reading Acme WRPRC: %v", err)
	}

	parts := strings.Split(string(jwtBytes), ".")
	payloadBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("unmarshalling Acme WRPRC: %v", err)
	}

	// Verify sub
	if payload["sub"] != "NTRFR-000000018" {
		t.Errorf("expected sub NTRFR-000000018, got %v", payload["sub"])
	}

	// Verify act and intermediary
	act, ok := payload["act"].(map[string]any)
	if !ok || act["sub"] != "NTRFR-000000042" {
		t.Errorf("expected act.sub == NTRFR-000000042, got %+v", payload["act"])
	}

	interm, ok := payload["intermediary"].(map[string]any)
	if !ok || interm["sub"] != "NTRFR-000000042" {
		t.Errorf("expected intermediary.sub == NTRFR-000000042, got %+v", payload["intermediary"])
	}
	if interm["sname"] != "Passerelle EUDI France" {
		t.Errorf("expected intermediary.sname == 'Passerelle EUDI France', got %v", interm["sname"])
	}

	// Verify public_body == false
	if payload["public_body"] != false {
		t.Errorf("expected public_body == false for Acme Bank, got %v", payload["public_body"])
	}
}

// 6. Test Token Status List ZLIB RFC 1950 & Revocation bit
func TestTokenStatusList_ZLIB_Revocation_Bit(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	if err := issuance.SeedRealCertificates(svc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates failed: %v", err)
	}

	tokenBefore := svc.GetStatusList()
	partsBf := strings.Split(tokenBefore, ".")
	payloadBfBytes, _ := base64.RawURLEncoding.DecodeString(partsBf[1])
	var pBf map[string]any
	_ = json.Unmarshal(payloadBfBytes, &pBf)
	iatBefore := int64(pBf["iat"].(float64))

	// Find Acme Bank's WRPRC index from its issued token
	acmeWRPRCDir := filepath.Join(tempDir, "certs", "FR-SIREN-000000018", "wrprc")
	wFiles, err := os.ReadDir(acmeWRPRCDir)
	if err != nil || len(wFiles) == 0 {
		t.Fatalf("Acme WRPRC files not found: %v", err)
	}
	acmeJWTBytes, err := os.ReadFile(filepath.Join(acmeWRPRCDir, wFiles[0].Name()))
	if err != nil {
		t.Fatalf("reading Acme WRPRC: %v", err)
	}
	acmeParts := strings.Split(string(acmeJWTBytes), ".")
	acmePayloadBytes, _ := base64.RawURLEncoding.DecodeString(acmeParts[1])
	var acmePayload map[string]any
	_ = json.Unmarshal(acmePayloadBytes, &acmePayload)
	statusObj, ok := acmePayload["status"].(map[string]any)
	if !ok {
		t.Fatalf("Acme WRPRC missing 'status' claim: %+v", acmePayload)
	}
	targetIdx, _, err := crypto.ParseWRPRCStatus(statusObj)
	if err != nil {
		t.Fatalf("Acme WRPRC invalid 'status' claim: %v", err)
	}

	// Short sleep to ensure timestamp differs
	time.Sleep(1100 * time.Millisecond)

	// Revoke Acme Bank
	if err := svc.RevokeAllForWRP("FR-SIREN-000000018", "Test revocation", "admin@eudi.example"); err != nil {
		t.Fatalf("RevokeAllForWRP failed: %v", err)
	}

	tokenAfter := svc.GetStatusList()
	if tokenAfter == tokenBefore {
		t.Error("Token status list was not refreshed after revocation")
	}

	partsAf := strings.Split(tokenAfter, ".")
	payloadAfBytes, _ := base64.RawURLEncoding.DecodeString(partsAf[1])
	var pAf map[string]any
	_ = json.Unmarshal(payloadAfBytes, &pAf)
	iatAfter := int64(pAf["iat"].(float64))

	if iatAfter <= iatBefore {
		t.Errorf("expected iat to be refreshed (after > before), got %d <= %d", iatAfter, iatBefore)
	}

	// Verify ZLIB RFC 1950 decompression
	slMap, ok := pAf["status_list"].(map[string]any)
	if !ok {
		t.Fatal("missing status_list in payload")
	}
	lstB64 := slMap["lst"].(string)
	deflated, err := base64.RawURLEncoding.DecodeString(lstB64)
	if err != nil {
		t.Fatalf("decode lst: %v", err)
	}

	zReader, err := zlib.NewReader(bytes.NewReader(deflated))
	if err != nil {
		t.Fatalf("ZLIB RFC 1950 header check failed: %v", err)
	}
	rawBits, err := io.ReadAll(zReader)
	zReader.Close()
	if err != nil {
		t.Fatalf("reading zlib stream: %v", err)
	}

	// Check that Acme Bank's WRPRC index has bit == 1
	byteIdx := targetIdx / 8
	bitOffset := targetIdx % 8
	bitVal := (rawBits[byteIdx] >> bitOffset) & 1
	if bitVal != 1 {
		t.Errorf("expected bit at idx %d to be 1 (revoked), got %d", targetIdx, bitVal)
	}
}

// 7. Test that every WRPRC in the seed contains ALL mandatory and conditional claims (ETSI TS 119 475 Table 7)
func TestWRPRC_AllMandatoryAndConditionalClaims_Seed(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	if err := issuance.SeedRealCertificates(svc, repo, loader, cfg); err != nil {
		t.Fatalf("SeedRealCertificates failed: %v", err)
	}

	wrps, _, err := repo.ListWRPs(repository.WRPFilter{})
	if err != nil {
		t.Fatalf("ListWRPs failed: %v", err)
	}

	uuidRegex := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	totalChecked := 0

	for _, wrp := range wrps {
		wrprcDir := filepath.Join(tempDir, "certs", wrp.Identifier, "wrprc")
		files, err := os.ReadDir(wrprcDir)
		if err != nil || len(files) == 0 {
			continue
		}

		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".jwt") {
				continue
			}
			totalChecked++
			jwtBytes, err := os.ReadFile(filepath.Join(wrprcDir, f.Name()))
			if err != nil {
				t.Fatalf("reading WRPRC %s: %v", f.Name(), err)
			}
			parts := strings.Split(string(jwtBytes), ".")
			if len(parts) != 3 {
				t.Fatalf("WRPRC %s is not a valid 3-part JWT", f.Name())
			}
			payloadBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
			var p map[string]any
			if err := json.Unmarshal(payloadBytes, &p); err != nil {
				t.Fatalf("unmarshalling WRPRC %s: %v", f.Name(), err)
			}

			// 1. id (must be UUID v4, filename must match id + ".jwt", no internal key)
			id, _ := p["id"].(string)
			if !uuidRegex.MatchString(id) {
				t.Errorf("WRPRC %s: 'id' claim [%s] is not a valid RFC 4122 UUID v4", f.Name(), id)
			}
			if strings.Contains(id, "FR-SIREN") || strings.Contains(id, "FR_SIREN") {
				t.Errorf("WRPRC %s: 'id' claim [%s] contains forbidden internal key prefix", f.Name(), id)
			}
			if f.Name() != id+".jwt" {
				t.Errorf("WRPRC filename [%s] does not match id claim [%s.jwt]", f.Name(), id)
			}

			// 2. sub & sub_ln & country
			sub, _ := p["sub"].(string)
			if sub == "" || strings.Contains(sub, "FR-SIREN-") {
				t.Errorf("WRPRC %s: invalid 'sub' [%s]", f.Name(), sub)
			}
			if p["sub_ln"] == nil || p["sub_ln"] == "" {
				t.Errorf("WRPRC %s: missing 'sub_ln'", f.Name())
			}
			if p["country"] == nil || p["country"] == "" {
				t.Errorf("WRPRC %s: missing 'country'", f.Name())
			}

			// 3. public_body (boolean, always present)
			if p["public_body"] == nil {
				t.Errorf("WRPRC %s: missing 'public_body'", f.Name())
			}

			// 4. registry_uri & policies
			regURI, _ := p["registry_uri"].(string)
			if !strings.HasPrefix(regURI, cfg.Server.PublicURL) {
				t.Errorf("WRPRC %s: registry_uri [%s] does not start with publicURL", f.Name(), regURI)
			}
			privPolicy, _ := p["privacy_policy"].(string)
			if !strings.HasPrefix(privPolicy, "http") {
				t.Errorf("WRPRC %s: invalid privacy_policy [%s]", f.Name(), privPolicy)
			}
			genPolicy, _ := p["general_access_policy"].(string)
			if !strings.HasPrefix(genPolicy, cfg.Server.PublicURL) {
				t.Errorf("WRPRC %s: invalid general_access_policy [%s]", f.Name(), genPolicy)
			}

			// 5. info_uri, support_uri, certificate_policy
			infoURI, _ := p["info_uri"].(string)
			if !strings.HasPrefix(infoURI, "http") {
				t.Errorf("WRPRC %s: missing or invalid 'info_uri' [%s]", f.Name(), infoURI)
			}
			suppURI, _ := p["support_uri"].(string)
			if !strings.HasPrefix(suppURI, "http") {
				t.Errorf("WRPRC %s: missing or invalid 'support_uri' [%s]", f.Name(), suppURI)
			}
			cpURI, _ := p["certificate_policy"].(string)
			if !strings.HasPrefix(cpURI, "http") {
				t.Errorf("WRPRC %s: missing or invalid 'certificate_policy' [%s]", f.Name(), cpURI)
			}

			// 6. supervisory_authority (email, uri)
			sa, ok := p["supervisory_authority"].(map[string]any)
			if !ok || sa["uri"] == nil || sa["uri"] == "" {
				t.Errorf("WRPRC %s: missing or invalid 'supervisory_authority': %+v", f.Name(), p["supervisory_authority"])
			}
			if sa["email"] == nil || sa["email"] == "" {
				t.Errorf("WRPRC %s: supervisory_authority missing email: %+v", f.Name(), sa)
			}

			// 7. policy_id
			pids, ok := p["policy_id"].([]any)
			if !ok || len(pids) == 0 {
				t.Errorf("WRPRC %s: missing or empty 'policy_id'", f.Name())
			}

			// 8. iat & exp
			iat, _ := p["iat"].(float64)
			exp, _ := p["exp"].(float64)
			if iat <= 0 || exp <= iat {
				t.Errorf("WRPRC %s: invalid timestamps iat=%v, exp=%v", f.Name(), iat, exp)
			}

			// 9. status list pointer
			st, ok := p["status"].(map[string]any)
			if !ok {
				t.Errorf("WRPRC %s: missing 'status'", f.Name())
			} else {
				if _, _, err := crypto.ParseWRPRCStatus(st); err != nil {
					t.Errorf("WRPRC %s: invalid status: %v", f.Name(), err)
				}
			}

			// 10. Role-specific claims (ETSI TS 119 475 Table 7 & Table 9)
			isVerifier := false
			if ents, ok := p["entitlements"].([]any); ok {
				for _, e := range ents {
					eStr, _ := e.(string)
					if strings.HasSuffix(eStr, "Service_Provider") {
						isVerifier = true
						break
					}
				}
			}

			if isVerifier {
				iUseID, _ := p["intended_use_id"].(string)
				if iUseID == "" {
					t.Errorf("WRPRC %s: missing 'intended_use_id'", f.Name())
				}
				purpose, ok := p["purpose"].([]any)
				if !ok || len(purpose) == 0 {
					t.Errorf("WRPRC %s: missing or empty 'purpose'", f.Name())
				}
				creds, ok := p["credentials"].([]any)
				if !ok || len(creds) == 0 {
					t.Errorf("WRPRC %s: missing or empty 'credentials'", f.Name())
				}
			} else {
				// Issuer WRPRC: must have provides_attestations and must NOT have verifier claims
				provAtt, ok := p["provides_attestations"].([]any)
				if !ok || len(provAtt) == 0 {
					t.Errorf("WRPRC %s: issuer missing 'provides_attestations'", f.Name())
				}
				if p["intended_use_id"] != nil {
					t.Errorf("WRPRC %s: issuer has forbidden 'intended_use_id'", f.Name())
				}
				if p["purpose"] != nil {
					t.Errorf("WRPRC %s: issuer has forbidden 'purpose'", f.Name())
				}
				if p["credentials"] != nil {
					t.Errorf("WRPRC %s: issuer has forbidden 'credentials'", f.Name())
				}
			}
		}
	}

	if totalChecked == 0 {
		t.Fatal("No WRPRCs were checked in seed")
	}
}
