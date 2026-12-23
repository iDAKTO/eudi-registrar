// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
)

// TestPureIssuer_AutoChecksAndSingleWRPRC verifies that:
//   - A service with ONLY PID_Provider (no Service_Provider), without purpose or requested credential,
//     passes automated checks (no blocking check failures).
//   - Applying the request produces exactly 1 WRPRC.
//   - That WRPRC has no purpose, no credentials, no intended_use_id, but contains provides_attestations.
func TestPureIssuer_AutoChecksAndSingleWRPRC(t *testing.T) {
	val, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("failed to create validator: %v", err)
	}

	orgID := "FR-SIREN-000000091" // PID provider
	pureIssuerWRP := &model.WalletRelyingParty{
		Identifier: orgID,
		LegalName:  "National Identity Agency",
		TradeName:  "National ID",
		Country:    "FR",
		URL:        "https://identity-agency.example",
		Contact: &model.ElectronicAddress{
			Email: "contact@identity-agency.example",
		},
		Status:  model.WRPStatusRegistered,
		Version: 1,
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000091"},
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-national-pid-issuer",
				ServiceTradeName:  "National PID Issuance",
				Entitlements:      []string{"PID_Provider"},
				ProvidesAttestations: []model.ProvidedAttestation{
					{
						Format: "mso_mdoc",
						Type:   "eu.europa.ec.eudi.pid.1",
					},
				},
				// Pure issuer: no IntendedUses, no Purpose, no PrivacyPolicy, no Credentials!
			},
		},
	}

	// 1. Validator checks
	checks := val.ValidateWRP(pureIssuerWRP)
	for _, c := range checks {
		if c.Blocking && c.Result == "FAIL" {
			t.Errorf("unexpected blocking FAIL for pure issuer: ID=%s Title=%s Detail=%s", c.ID, c.Title, c.Detail)
		}
	}

	// 2. Issuance Service execution
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	req := &model.Request{
		RequestID:     "req-pure-issuer",
		WRPIdentifier: orgID,
		Type:          model.ReqTypeCreate,
		Status:        model.ReqStatusUnderReview,
		CreatedAt:     time.Now().UTC(),
		Proposed:      *pureIssuerWRP,
	}

	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("SaveRequest failed: %v", err)
	}

	if err := svc.ApplyAcceptedRequest(req, "operator_test"); err != nil {
		t.Fatalf("ApplyAcceptedRequest failed: %v", err)
	}

	// Verify WRP in repo has exactly 1 WRPRC
	updatedWRP, err := repo.GetWRP(orgID)
	if err != nil {
		t.Fatalf("GetWRP failed: %v", err)
	}

	var wrprcCerts []model.CertificateHistoryEntry
	for _, c := range updatedWRP.Certificates {
		if c.Type == "WRPRC" {
			wrprcCerts = append(wrprcCerts, c)
		}
	}

	if len(wrprcCerts) != 1 {
		t.Fatalf("expected exactly 1 WRPRC issued for pure issuer, got %d", len(wrprcCerts))
	}

	wrprcCert := wrprcCerts[0]
	if wrprcCert.IUseID != "" {
		t.Errorf("WRPRC for pure issuer must NOT have IUseID, got %q", wrprcCert.IUseID)
	}

	// Retrieve JWT token for WRPRC and decode payload
	jwtBytes, err := repo.GetWRPRCJWS(orgID, wrprcCert.ID)
	if err != nil {
		t.Fatalf("GetWRPRCJWS failed: %v", err)
	}

	parts := strings.Split(string(jwtBytes), ".")
	if len(parts) != 3 {
		t.Fatalf("invalid JWT format, expected 3 parts, got %d", len(parts))
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("failed to decode JWT payload: %v", err)
	}

	var payload struct {
		Entitlements         []string `json:"entitlements"`
		ProvidesAttestations []any    `json:"provides_attestations"`
		IntendedUseID        string   `json:"intended_use_id"`
		Purpose              []any    `json:"purpose"`
		Credentials          []any    `json:"credentials"`
	}
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		t.Fatalf("failed to unmarshal JWT payload: %v", err)
	}

	if len(payload.Entitlements) != 1 || payload.Entitlements[0] != "https://uri.etsi.org/19475/Entitlement/PID_Provider" {
		t.Errorf("expected entitlements ['https://uri.etsi.org/19475/Entitlement/PID_Provider'], got %v", payload.Entitlements)
	}
	if len(payload.ProvidesAttestations) != 1 {
		t.Errorf("expected 1 provides_attestations in token, got %d", len(payload.ProvidesAttestations))
	}
	if payload.IntendedUseID != "" {
		t.Errorf("expected empty intended_use_id in token, got %q", payload.IntendedUseID)
	}
	if len(payload.Purpose) != 0 {
		t.Errorf("expected empty purpose in token, got %v", payload.Purpose)
	}
	if len(payload.Credentials) != 0 {
		t.Errorf("expected empty credentials in token, got %v", payload.Credentials)
	}
}
