// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"fmt"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/workflow"
)

func TestProcessSubmission_ServerSideTypeClassification(t *testing.T) {
	// Base registered WRP
	registered := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank & Trust S.A.",
		TradeName:  "Acme Bank",
		Country:    "FR",
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000018"},
			{Type: "VAT", Value: "FR000000018"},
		},
		Contact: &model.ElectronicAddress{
			Email: "contact@acme.example",
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-01",
				ServiceTradeName:  "Acme Service",
				Entitlements:      []string{"Service_Provider"},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "iuse-01",
						Purpose:       []model.LanguageString{{Lang: "fr", Value: "Ouverture de compte"}},
						PrivacyPolicy: model.Policy{PolicyURI: "https://acme.example/privacy"},
						Credentials: []model.Credential{
							{
								Format: "dc+sd-jwt",
								Type:   "urn:eudi:pid:1",
								Claims: []model.Claim{{Path: []any{"family_name"}}},
							},
						},
						Status: "ACTIVE",
					},
				},
			},
		},
		Version:      1,
		Status:       model.WRPStatusRegistered,
		RegisteredAt: time.Now().Add(-30 * 24 * time.Hour),
		UpdatedAt:    time.Now().Add(-30 * 24 * time.Hour),
	}

	idCounter := 100
	idGen := func() string {
		idCounter++
		return fmt.Sprintf("req-%d", idCounter)
	}

	// 1. Test: A request changing SIREN while client claims it's UPDATE_TRANSPARENCY
	// Must be forced to UPDATE_IDENTITY and routed to UNDER_REVIEW (ReqStatusUnderReview).
	t.Run("siren_change_forced_to_update_identity_under_review", func(t *testing.T) {
		proposed := *registered
		proposed.Identifiers = []model.Identifier{
			{Type: "SIREN", Value: "000000034"}, // SIREN changed!
			{Type: "VAT", Value: "FR000000018"},
		}

		// Notice: ProcessSubmission computes the type server-side from diff
		applied, pending, resultingWRP, err := workflow.ProcessSubmission(
			registered,
			&proposed,
			"declarant@acme.example",
			[]model.EvidenceEntry{{Kind: "other", Ref: "https://kbis.example/doc.pdf"}},
			idGen,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if applied != nil {
			t.Errorf("expected no automatically applied request for SIREN change, got: %+v", applied)
		}
		if pending == nil {
			t.Fatalf("expected pending request routed to instruction, got nil")
		}

		if pending.Type != model.ReqTypeUpdateIdentity {
			t.Errorf("expected request type %s, got %s", model.ReqTypeUpdateIdentity, pending.Type)
		}
		if pending.Status != model.ReqStatusUnderReview {
			t.Errorf("expected status %s (UNDER_REVIEW), got %s", model.ReqStatusUnderReview, pending.Status)
		}
		if resultingWRP.Identifiers[0].Value != "000000018" {
			t.Errorf("resulting WRP should not have changed SIREN before review, got %s", resultingWRP.Identifiers[0].Value)
		}
	})

	// 2. Test: Mixed request touching both Transparency (contact/purpose) and Identity (Entitlement or URL/LegalName)
	// Must be cleanly SPLIT into two requests:
	// - Transparency part applied immediately (status APPLIED)
	// - Identity part sent to operator review (status UNDER_REVIEW)
	t.Run("mixed_request_split_into_two", func(t *testing.T) {
		proposed := *registered
		// A. Transparency changes
		newServices := make([]model.WalletRelyingPartyService, len(registered.Services))
		copy(newServices, registered.Services)
		newServices[0].IntendedUses = changedPurpose(newServices[0].IntendedUses)
		// B. Identity changes
		newServices[0].Entitlements = []string{"Service_Provider", "PID_Provider"} // Added entitlement!
		newServices[0].ProvidesAttestations = []model.ProvidedAttestation{
			{Format: "mso_mdoc", Type: "eu.europa.ec.eudi.pid.1"},
		}
		proposed.Services = newServices

		applied, pending, resultingWRP, err := workflow.ProcessSubmission(
			registered,
			&proposed,
			"declarant@acme.example",
			[]model.EvidenceEntry{{Kind: "power_of_attorney", Ref: "https://docs.example/mandat.pdf"}},
			idGen,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if applied == nil {
			t.Fatalf("expected transparency request to be applied immediately, got nil")
		}
		if pending == nil {
			t.Fatalf("expected identity request to be created for operator review, got nil")
		}

		// Verify Applied Request (Transparency)
		if applied.Type != model.ReqTypeUpdateTransparency {
			t.Errorf("expected applied request type %s, got %s", model.ReqTypeUpdateTransparency, applied.Type)
		}
		if applied.Status != model.ReqStatusApplied {
			t.Errorf("expected applied request status %s, got %s", model.ReqStatusApplied, applied.Status)
		}
		if applied.Proposed.Services[0].IntendedUses[0].Purpose[0].Value != "Changed purpose" {
			t.Errorf("applied request did not contain the new purpose")
		}
		// In the applied intermediate WRP, the identity field (entitlements) must NOT yet be applied
		if len(applied.Proposed.Services[0].Entitlements) != 1 || applied.Proposed.Services[0].Entitlements[0] != "Service_Provider" {
			t.Errorf("applied transparency request leaked identity changes: %+v", applied.Proposed.Services[0].Entitlements)
		}

		// Verify Pending Request (Identity)
		if pending.Type != model.ReqTypeUpdateIdentity {
			t.Errorf("expected pending request type %s, got %s", model.ReqTypeUpdateIdentity, pending.Type)
		}
		if pending.Status != model.ReqStatusUnderReview {
			t.Errorf("expected pending request status %s, got %s", model.ReqStatusUnderReview, pending.Status)
		}
		if len(pending.Proposed.Services[0].Entitlements) != 2 {
			t.Errorf("pending identity request should contain proposed entitlements")
		}

		// Verify resulting WRP state immediately after submission
		if resultingWRP.Services[0].IntendedUses[0].Purpose[0].Value != "Changed purpose" {
			t.Errorf("resulting WRP should have updated transparency fields immediately")
		}
		if resultingWRP.Version != 2 {
			t.Errorf("resulting WRP version should be incremented to 2, got %d", resultingWRP.Version)
		}
	})

	// 3. Test: Pure transparency change applied immediately with 0 pending
	t.Run("pure_transparency_applied_immediately", func(t *testing.T) {
		proposed := *registered
		proposed.Services = make([]model.WalletRelyingPartyService, len(registered.Services))
		copy(proposed.Services, registered.Services)
		proposed.Services[0].IntendedUses = changedPurpose(proposed.Services[0].IntendedUses)

		applied, pending, resultingWRP, err := workflow.ProcessSubmission(
			registered,
			&proposed,
			"declarant@acme.example",
			nil,
			idGen,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if applied == nil || applied.Status != model.ReqStatusApplied {
			t.Errorf("expected applied request with status APPLIED")
		}
		if pending != nil {
			t.Errorf("expected nil pending request for pure transparency, got: %+v", pending)
		}
		if resultingWRP.Services[0].IntendedUses[0].Purpose[0].Value != "Changed purpose" {
			t.Errorf("purpose not updated on resulting WRP")
		}
	})

	// 4. Test: An existing service changes ProvidesAttestations from [] to [{mso_mdoc, eu.europa.ec.eudi.pid.1}]
	// Must be classified as IDENTITY and NOT auto-applied.
	t.Run("provides_attestations_change_classified_as_identity", func(t *testing.T) {
		proposed := *registered
		proposed.Services = []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-01",
				ServiceTradeName:  "Acme Service",
				Entitlements:      []string{"Service_Provider", "PID_Provider"},
				IntendedUses:      registered.Services[0].IntendedUses,
				ProvidesAttestations: []model.ProvidedAttestation{
					{
						Format: "mso_mdoc",
						Type:   "eu.europa.ec.eudi.pid.1",
					},
				},
			},
		}

		applied, pending, resultingWRP, err := workflow.ProcessSubmission(
			registered,
			&proposed,
			"declarant@acme.example",
			nil,
			idGen,
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if applied != nil {
			t.Errorf("expected no auto-applied request for ProvidesAttestations change, got: %+v", applied)
		}
		if pending == nil {
			t.Fatalf("expected pending request routed to instruction, got nil")
		}

		if pending.Type != model.ReqTypeUpdateIdentity {
			t.Errorf("expected request type %s, got %s", model.ReqTypeUpdateIdentity, pending.Type)
		}
		if pending.Status != model.ReqStatusUnderReview {
			t.Errorf("expected status %s (UNDER_REVIEW), got %s", model.ReqStatusUnderReview, pending.Status)
		}
		if len(resultingWRP.Services[0].ProvidesAttestations) != 0 {
			t.Errorf("resulting WRP should not have updated ProvidesAttestations before operator review, got: %+v", resultingWRP.Services[0].ProvidesAttestations)
		}
	})
}
