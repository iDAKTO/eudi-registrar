// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// A verifier certificate is only built for a service that holds Service_Provider: nothing
// is added by default, and a provider certificate is not built for a pure verifier.
func TestBuildWRPRCPayload_EntitlementSelection(t *testing.T) {
	wrp := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", LegalName: "Acme", Country: "FR"}
	use := model.IntendedUse{
		IntendedUseID: "use-1",
		Purpose:       []model.LanguageString{{Lang: "en", Value: "Verification"}},
		Credentials:   []model.Credential{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}}},
	}
	provider := &model.WalletRelyingPartyService{
		ServiceIdentifier: "srv-provider", Entitlements: []string{"PID_Provider"},
		ProvidesAttestations: []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1"}},
		IntendedUses:         []model.IntendedUse{use},
	}
	verifier := &model.WalletRelyingPartyService{
		ServiceIdentifier: "srv-verifier", Entitlements: []string{"Service_Provider"},
		IntendedUses: []model.IntendedUse{use},
	}
	now := time.Now().UTC()
	build := func(srv *model.WalletRelyingPartyService, iu *model.IntendedUse) error {
		_, err := BuildWRPRCPayload(wrp, srv, iu, 0, "https://registrar.example.org", "0.4.0.19475.3.1", nil, "id", now)
		return err
	}

	if err := build(provider, &provider.IntendedUses[0]); err == nil {
		t.Error("a verifier certificate must not be built for a service without the Service_Provider entitlement")
	}
	if err := build(verifier, nil); err == nil {
		t.Error("a provider certificate must not be built for a service without a provider entitlement")
	}
	if err := build(verifier, &verifier.IntendedUses[0]); err != nil {
		t.Errorf("a verifier certificate for a Service_Provider service must be built: %v", err)
	}
	if err := build(provider, nil); err != nil {
		t.Errorf("a provider certificate for a provider service must be built: %v", err)
	}
}

func TestBuildStatusListPayloadSized_BoundsAndSize(t *testing.T) {
	now := time.Now().UTC()
	if _, err := BuildStatusListPayloadSized("https://registrar.example.org", []int{20000}, now, LegacyStatusListSize); !errors.Is(err, ErrStatusIndexOutOfRange) {
		t.Errorf("an index outside the list must be an error, got %v", err)
	}
	if _, err := BuildStatusListPayloadSized("https://registrar.example.org", []int{-1}, now, LegacyStatusListSize); !errors.Is(err, ErrStatusIndexOutOfRange) {
		t.Errorf("a negative index must be an error, got %v", err)
	}
	if _, err := BuildStatusListPayload("https://registrar.example.org", []int{20000}, now); err != nil {
		t.Errorf("the default list holds index 20000: %v", err)
	}
	if _, err := BuildStatusListPayloadSized("https://registrar.example.org", nil, now, 100); err == nil {
		t.Errorf("a list below the minimum size must be refused")
	}
	if _, err := BuildStatusListPayloadSized("https://registrar.example.org", nil, now, MaxStatusListSize+8); err == nil {
		t.Errorf("a list above the maximum size must be refused")
	}
}

func TestWRPACSerialAndVerification_Mismatches(t *testing.T) {
	// The positive path and the negative cases through a signer are covered in the issuance tests;
	// here only the guard clauses.
	if err := VerifyIssuedWRPAC(nil, nil, &model.WalletRelyingParty{}, "https://registrar.example.org", nil); err == nil {
		t.Error("no certificate must be refused")
	}
}
