// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// TestMixedService_TokensSeparation verifies that for a mixed service (Service_Provider + issuer entitlement):
// - Usage WRPRC (with intendedUse) has only Service_Provider entitlement, credentials, purpose, intended_use_id, and NO provides_attestations.
// - Issuer WRPRC (without intendedUse) has only issuer entitlement, provides_attestations, and NO Service_Provider, credentials, purpose, nor intended_use_id.
func TestMixedService_TokensSeparation(t *testing.T) {
	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Mixed Bank and Identity SA",
		Country:    "FR",
	}

	mixedService := &model.WalletRelyingPartyService{
		ServiceIdentifier: "srv-mixed",
		ServiceTradeName:  "Service Mixte Verifier et Issuer",
		Entitlements:      []string{"Service_Provider", "PID_Provider"},
		ProvidesAttestations: []model.ProvidedAttestation{
			{
				Format: "mso_mdoc",
				Type:   "eu.europa.ec.eudi.pid.1",
			},
		},
		IntendedUses: []model.IntendedUse{
			{
				IntendedUseID: "use-verify-01",
				Purpose: []model.LanguageString{
					{Lang: "en", Value: "Identity verification for account opening"},
				},
				Credentials: []model.Credential{
					{
						Format: "mso_mdoc",
						Type:   "eu.europa.ec.eudi.pid.1",
						Claims: []model.Claim{
							{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name"}},
						},
					},
				},
			},
		},
	}

	now := time.Now().UTC()

	// 1. Build Usage WRPRC (intendedUse != nil)
	usagePayload, err := BuildWRPRCPayload(wrp, mixedService, &mixedService.IntendedUses[0], 0, "https://registrar.example.org", "0.4.0.19475.3.1", nil, "wrprc-usage-01", now)
	if err != nil {
		t.Fatalf("BuildWRPRCPayload for usage WRPRC failed: %v", err)
	}

	if len(usagePayload.Entitlements) != 1 || usagePayload.Entitlements[0] != "https://uri.etsi.org/19475/Entitlement/Service_Provider" {
		t.Errorf("usage WRPRC expected entitlements = ['https://uri.etsi.org/19475/Entitlement/Service_Provider'], got %v", usagePayload.Entitlements)
	}
	if len(usagePayload.ProvidesAttestations) != 0 {
		t.Errorf("usage WRPRC must NOT have provides_attestations, got %v", usagePayload.ProvidesAttestations)
	}
	if usagePayload.IntendedUseID != "use-verify-01" {
		t.Errorf("usage WRPRC expected intended_use_id 'use-verify-01', got %q", usagePayload.IntendedUseID)
	}
	if len(usagePayload.Purpose) == 0 {
		t.Errorf("usage WRPRC expected purpose, got empty")
	}
	if len(usagePayload.Credentials) == 0 {
		t.Errorf("usage WRPRC expected credentials, got empty")
	}

	// 2. Build Issuer WRPRC (intendedUse == nil)
	issuerPayload, err := BuildWRPRCPayload(wrp, mixedService, nil, 1, "https://registrar.example.org", "0.4.0.19475.3.1", nil, "wrprc-issuer-01", now)
	if err != nil {
		t.Fatalf("BuildWRPRCPayload for issuer WRPRC failed: %v", err)
	}

	if len(issuerPayload.Entitlements) != 1 || issuerPayload.Entitlements[0] != "https://uri.etsi.org/19475/Entitlement/PID_Provider" {
		t.Errorf("issuer WRPRC expected entitlements = ['https://uri.etsi.org/19475/Entitlement/PID_Provider'], got %v", issuerPayload.Entitlements)
	}
	if len(issuerPayload.ProvidesAttestations) != 1 {
		t.Errorf("issuer WRPRC expected exactly 1 provides_attestations, got %d", len(issuerPayload.ProvidesAttestations))
	}
	if issuerPayload.IntendedUseID != "" {
		t.Errorf("issuer WRPRC must NOT have intended_use_id, got %q", issuerPayload.IntendedUseID)
	}
	if len(issuerPayload.Purpose) != 0 {
		t.Errorf("issuer WRPRC must NOT have purpose, got %v", issuerPayload.Purpose)
	}
	if len(issuerPayload.Credentials) != 0 {
		t.Errorf("issuer WRPRC must NOT have credentials, got %v", issuerPayload.Credentials)
	}
}
