// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
)

// mockCountingIssuer counts how many times SignWRPRC is called (total, usage, issuer)
type mockCountingIssuer struct {
	baseIssuer      issuanceTestIssuer
	issueWPACCalls  int32
	signWRPRCTotal  int32
	signWRPRCUsage  int32
	signWRPRCIssuer int32
	signSLCalls     int32
}

type issuanceTestIssuer interface {
	IssueWRPAC(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int) (*crypto.WRPACCertificateResult, error)
	SignWRPRC(ctx context.Context, wrp *model.WalletRelyingParty, service *model.WalletRelyingPartyService, intendedUse *model.IntendedUse, statusIndex int, publicURL string, validWRPACCert *x509.Certificate, intermediary *model.WalletRelyingParty, wrprcID string) (string, error)
	SignStatusList(ctx context.Context, publicURL string, revokedIndices []int) (string, error)
}

func (m *mockCountingIssuer) IssueWRPAC(ctx context.Context, wrp *model.WalletRelyingParty, publicURL string, durationDays int) (*crypto.WRPACCertificateResult, error) {
	atomic.AddInt32(&m.issueWPACCalls, 1)
	return m.baseIssuer.IssueWRPAC(ctx, wrp, publicURL, durationDays)
}

func (m *mockCountingIssuer) SignWRPRC(ctx context.Context, wrp *model.WalletRelyingParty, service *model.WalletRelyingPartyService, intendedUse *model.IntendedUse, statusIndex int, publicURL string, validWRPACCert *x509.Certificate, intermediary *model.WalletRelyingParty, wrprcID string) (string, error) {
	atomic.AddInt32(&m.signWRPRCTotal, 1)
	if intendedUse == nil {
		atomic.AddInt32(&m.signWRPRCIssuer, 1)
	} else {
		atomic.AddInt32(&m.signWRPRCUsage, 1)
	}
	return m.baseIssuer.SignWRPRC(ctx, wrp, service, intendedUse, statusIndex, publicURL, validWRPACCert, intermediary, wrprcID)
}

func (m *mockCountingIssuer) SignStatusList(ctx context.Context, publicURL string, revokedIndices []int) (string, error) {
	atomic.AddInt32(&m.signSLCalls, 1)
	return m.baseIssuer.SignStatusList(ctx, publicURL, revokedIndices)
}

func TestValidator_And_Issuance_Regression(t *testing.T) {
	// 1. Validator checks:
	val, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("failed to create validator: %v", err)
	}

	invalidWRP := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Service Provider Only",
		Country:    "FR",
		Identifiers: []model.Identifier{
			{Type: "VAT", Value: "FR000000018"},
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-sp-invalid",
				ServiceTradeName:  "Service Provider With Provided Attestations",
				Entitlements:      []string{"Service_Provider"},
				ProvidesAttestations: []model.ProvidedAttestation{
					{Format: "mso_mdoc", Type: "eu.europa.ec.eudi.pid.1"},
				},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "use-01",
						Purpose:       []model.LanguageString{{Lang: "en", Value: "Verification"}},
						Credentials: []model.Credential{
							{Format: "mso_mdoc", Type: "eu.europa.ec.eudi.pid.1"},
						},
					},
				},
			},
		},
	}

	checks := val.ValidateWRP(invalidWRP)
	var foundProvidedCheck *model.CheckResult
	for i := range checks {
		if checks[i].ID == "provided_attestations_entitlement" {
			foundProvidedCheck = &checks[i]
			break
		}
	}

	if foundProvidedCheck == nil {
		t.Fatalf("expected check 'provided_attestations_entitlement', got nil")
	}
	if foundProvidedCheck.Result != "FAIL" || !foundProvidedCheck.Blocking {
		t.Errorf("expected blocking FAIL for Service_Provider with provides_attestations, got %s (blocking=%v)", foundProvidedCheck.Result, foundProvidedCheck.Blocking)
	}

	// 2. Issuance Service check:
	// Verify that if such a service is passed to ApplyAcceptedRequest:
	// It should NOT issue an issuer WRPRC (0 calls to SignWRPRC for issuer token).
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)

	mockIss := &mockCountingIssuer{
		baseIssuer: svc.Issuer(),
	}
	svc.SetIssuer(mockIss)

	req := &model.Request{
		RequestID:     "req-service-provider-attestations",
		WRPIdentifier: invalidWRP.Identifier,
		Type:          model.ReqTypeCreate,
		Status:        model.ReqStatusUnderReview,
		CreatedAt:     time.Now().UTC(),
		Proposed:      *invalidWRP,
	}

	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("SaveRequest failed: %v", err)
	}

	if err := svc.ApplyAcceptedRequest(req, "test-actor"); err != nil {
		t.Fatalf("ApplyAcceptedRequest failed: %v", err)
	}

	if mockIss.signWRPRCIssuer != 0 {
		t.Errorf("expected 0 calls to SignWRPRC for issuer token, got %d", mockIss.signWRPRCIssuer)
	}
	if mockIss.signWRPRCUsage != 1 {
		t.Errorf("expected 1 call to SignWRPRC for usage token, got %d", mockIss.signWRPRCUsage)
	}
}
