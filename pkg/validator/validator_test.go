// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/catalogclient"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
)

func TestVerifyLuhn(t *testing.T) {
	tests := []struct {
		siren string
		valid bool
	}{
		{"000000018", true},  // Acme Bank
		{"000000034", true},  // public body
		{"000000091", true},  // PID provider
		{"000000042", true},  // Passerelle EUDI
		{"000000075", true},  // QEAA provider
		{"123456789", false}, // Invalid Luhn
		{"12345", false},     // Invalid length
		{"ABCDEFGHI", false}, // Non digits
	}

	for _, tt := range tests {
		t.Run(tt.siren, func(t *testing.T) {
			got := validator.VerifyLuhn(tt.siren)
			if got != tt.valid {
				t.Errorf("VerifyLuhn(%q) = %v, want %v", tt.siren, got, tt.valid)
			}
		})
	}
}

func TestCountryPrefixes(t *testing.T) {
	val, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("failed to create validator: %v", err)
	}

	// 1. Greek organization requires "EL" prefix on VAT, EORI, TAX (Annex I §6)
	wrpGR := &model.WalletRelyingParty{
		Identifier: "GR-VAT-EL123456789",
		Country:    "GR",
		Identifiers: []model.Identifier{
			{Type: "VAT", Value: "EL123456789"}, // Correct prefix EL
			{Type: "EORI", Value: "EL123456789"},
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-gr-01",
				ServiceTradeName:  "Greek Service",
				Entitlements:      []string{"Service_Provider"},
			},
		},
	}
	checksGR := val.ValidateWRP(wrpGR)
	for _, c := range checksGR {
		if (c.ID == "vat_country_prefix" || c.ID == "eori_country_prefix") && c.Result == "FAIL" {
			t.Errorf("unexpected failure for valid Greek EL prefix: %s", c.Detail)
		}
	}

	// 2. Greek organization with invalid "GR" prefix should FAIL
	wrpGRInvalid := *wrpGR
	wrpGRInvalid.Identifiers = []model.Identifier{
		{Type: "VAT", Value: "GR123456789"}, // Must be EL!
	}
	checksGRInvalid := val.ValidateWRP(&wrpGRInvalid)
	foundPrefixErr := false
	for _, c := range checksGRInvalid {
		if c.ID == "vat_country_prefix" && c.Result == "FAIL" {
			foundPrefixErr = true
			break
		}
	}
	if !foundPrefixErr {
		t.Errorf("expected FAIL for Greek VAT prefixed with GR instead of EL")
	}

	// 3. French organization requires FR prefix
	wrpFR := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		Country:    "FR",
		Identifiers: []model.Identifier{
			{Type: "VAT", Value: "DE000000018"}, // Wrong prefix DE for FR company
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-fr-01",
				ServiceTradeName:  "French Service",
				Entitlements:      []string{"Service_Provider"},
			},
		},
	}
	checksFR := val.ValidateWRP(wrpFR)
	foundFRPrefixErr := false
	for _, c := range checksFR {
		if c.ID == "vat_country_prefix" && c.Result == "FAIL" {
			foundFRPrefixErr = true
			break
		}
	}
	if !foundFRPrefixErr {
		t.Errorf("expected FAIL for French company with DE VAT prefix")
	}
}

func TestEntitlements_AnnexI_Section12(t *testing.T) {
	val, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("failed to create validator: %v", err)
	}

	allTen := []string{
		"Service_Provider",
		"QEAA_Provider",
		"Non_Q_EAA_Provider",
		"PUB_EAA_Provider",
		"PID_Provider",
		"QCert_for_ESeal_Provider",
		"QCert_for_ESig_Provider",
		"rQSigCDs_Provider",
		"rQSealCDs_Provider",
		"ESig_ESeal_Creation_Provider",
	}

	for _, ent := range allTen {
		wrp := &model.WalletRelyingParty{
			Identifier: "FR-TEST-" + ent,
			Country:    "FR",
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-" + ent,
					ServiceTradeName:  "Test " + ent,
					Entitlements:      []string{ent},
				},
			},
		}
		checks := val.ValidateWRP(wrp)
		for _, c := range checks {
			if c.ID == "entitlement_known" && c.Result == "FAIL" {
				t.Errorf("valid Annex I §12 entitlement %s was rejected: %s", ent, c.Detail)
			}
		}
	}

	// Invalid entitlement like "Public_Sector_Body" or "Intermediary" must fail
	wrpInvalid := &model.WalletRelyingParty{
		Identifier: "FR-TEST-INVALID",
		Country:    "FR",
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-invalid",
				ServiceTradeName:  "Test Invalid",
				Entitlements:      []string{"Public_Sector_Body"},
			},
		},
	}
	checksInvalid := val.ValidateWRP(wrpInvalid)
	foundInvalid := false
	for _, c := range checksInvalid {
		if c.ID == "entitlement_known" && c.Result == "FAIL" {
			foundInvalid = true
			break
		}
	}
	if !foundInvalid {
		t.Errorf("expected FAIL for invalid entitlement 'Public_Sector_Body'")
	}
}

func TestSensitiveClaims_NonBlocking_AutomaticWorkflow(t *testing.T) {
	schemaPath, _ := filepath.Abs("../../spec/ts5/data-model.schema.json")
	val, err := validator.NewValidator(schemaPath)
	if err != nil {
		t.Fatalf("failed to create validator: %v", err)
	}

	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank & Trust S.A.",
		TradeName:  "Acme Bank",
		URL:        "https://www.acme-bank.example",
		Country:    "FR",
		Contact: &model.ElectronicAddress{
			Email: "contact@acme-bank.example",
		},
		Identifiers: []model.Identifier{
			{Type: "SIREN", Value: "000000018"},
			{Type: "VAT", Value: "FR000000018"},
		},
		RegistryURI: "http://localhost:8080/wrp/FR-SIREN-000000018",
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-acme-onboarding",
				ServiceTradeName:  "Acme Bank Onboarding Digital",
				Entitlements:      []string{"Service_Provider"},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "iuse-01",
						Purpose: []model.LanguageString{
							{Lang: "en", Value: "Identity verification for account opening"},
						},
						PrivacyPolicy: model.Policy{PolicyURI: "https://www.acme-bank.example/privacy"},
						Credentials: []model.Credential{
							{
								Format: "dc+sd-jwt",
								Type:   "urn:eu.europa.ec.eudi:pid:1",
								Claims: []model.Claim{
									{
										Path: []any{"national_id_number"},
										DisplayName: []model.LanguageString{
											{Lang: "en", Value: "National identity number"},
										},
									},
								},
							},
						},
						Status: "ACTIVE",
					},
				},
				Status: "ACTIVE",
			},
		},
		Status: model.WRPStatusRegistered,
	}

	// 1. Validate WRP: sensitive claim is flagged for surveillance, but is NON-BLOCKING
	checks := val.ValidateWRP(wrp)
	foundSensitive := false
	for _, c := range checks {
		if c.ID == "sensitive_claims_surveillance" {
			foundSensitive = true
			if c.Blocking {
				t.Errorf("sensitive claim check MUST NOT be blocking under CIR 2025/848 art. 6(3a)")
			}
			if c.Block != "transparency" {
				t.Errorf("sensitive claim check must belong to block 'transparency', got %s", c.Block)
			}
		}
		if c.Result == "FAIL" && c.Blocking {
			t.Errorf("unexpected blocking failure: %s - %s", c.ID, c.Detail)
		}
	}
	if !foundSensitive {
		t.Errorf("expected sensitive_claims_surveillance check to be triggered")
	}

	// 2. Request circuit verification: an UPDATE_TRANSPARENCY request with national_id_number
	// is applied automatically without operator review (art. 6(3a))
	req := &model.Request{
		RequestID:     "req-transparency-001",
		Type:          model.ReqTypeUpdateTransparency,
		WRPIdentifier: wrp.Identifier,
		Proposed:      *wrp,
	}
	if !req.IsAutomatic() {
		t.Errorf("UPDATE_TRANSPARENCY request with sensitive claims must have IsAutomatic() == true")
	}
}

func TestAddressSanitization(t *testing.T) {
	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank",
		PostalAddress: &model.PostalAddress{
			StreetAddress:   "5 Rue de l'Exemple",
			PostalCode:      "75002",
			Locality:        "Paris",
			StateOrProvince: "Île-de-France",
			Country:         "FR",
		},
	}

	pub := wrp.ToPublic()
	if pub.PostalAddress == nil {
		t.Fatalf("expected non-nil PostalAddress in public view")
	}
	if pub.PostalAddress.StreetAddress != "" {
		t.Errorf("StreetAddress leaked in ToPublic: %s", pub.PostalAddress.StreetAddress)
	}
	if pub.PostalAddress.PostalCode != "" {
		t.Errorf("PostalCode leaked in ToPublic: %s", pub.PostalAddress.PostalCode)
	}
	if pub.PostalAddress.Locality != "" {
		t.Errorf("Locality leaked in ToPublic: %s", pub.PostalAddress.Locality)
	}
	if pub.PostalAddress.StateOrProvince != "" {
		t.Errorf("StateOrProvince leaked in ToPublic: %s", pub.PostalAddress.StateOrProvince)
	}
	if pub.PostalAddress.Country != "FR" {
		t.Errorf("Country missing or modified: got %s, want FR", pub.PostalAddress.Country)
	}
}

func TestOtherNationalIdentifierPrefix(t *testing.T) {
	val, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("failed to create validator: %v", err)
	}

	// French organization with OTHER identifier must have FR prefix
	wrpValid := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		Country:    "FR",
		Identifiers: []model.Identifier{
			{Type: "OTHER", Value: "FR-CUSTOM-12345"},
		},
		Services: []model.WalletRelyingPartyService{
			{ServiceIdentifier: "srv-01", ServiceTradeName: "Srv", Entitlements: []string{"Service_Provider"}},
		},
	}
	checksValid := val.ValidateWRP(wrpValid)
	for _, c := range checksValid {
		if c.ID == "other_id_country_prefix" && c.Result == "FAIL" {
			t.Errorf("unexpected failure for valid FR prefix on OTHER identifier: %s", c.Detail)
		}
	}

	wrpInvalid := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		Country:    "FR",
		Identifiers: []model.Identifier{
			{Type: "OTHER", Value: "CUSTOM-WITHOUT-PREFIX-12345"},
		},
		Services: []model.WalletRelyingPartyService{
			{ServiceIdentifier: "srv-01", ServiceTradeName: "Srv", Entitlements: []string{"Service_Provider"}},
		},
	}
	checksInvalid := val.ValidateWRP(wrpInvalid)
	foundErr := false
	for _, c := range checksInvalid {
		if c.ID == "other_id_country_prefix" && c.Result == "FAIL" {
			foundErr = true
			if !c.Blocking || c.Block != "identity" {
				t.Errorf("expected blocking check on identity block for OTHER id country prefix")
			}
		}
	}
	if !foundErr {
		t.Errorf("expected FAIL for OTHER identifier lacking country prefix")
	}
}

func TestValidateIntermediaries_BidirectionalConsistency(t *testing.T) {
	val, err := validator.NewValidator("")
	if err != nil {
		t.Fatalf("failed to create validator: %v", err)
	}

	acmeID := "FR-SIREN-000000018"
	acmeSrvID := "srv-acme-onboarding"
	passerelleID := "FR-SIREN-000000042"
	passerelleSrvID := "srv-passerelle-hub"

	acmeWRP := &model.WalletRelyingParty{
		Identifier:         acmeID,
		LegalName:          "Acme Bank",
		UsesIntermediaries: []string{passerelleID},
		Services: []model.WalletRelyingPartyService{
			{ServiceIdentifier: acmeSrvID, ServiceTradeName: "Acme Onboarding", Entitlements: []string{"Service_Provider"}},
		},
	}

	passerelleWRP := &model.WalletRelyingParty{
		Identifier:     passerelleID,
		LegalName:      "Passerelle Hub SAS",
		IsIntermediary: true,
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: passerelleSrvID,
				ServiceTradeName:  "Passerelle Hub",
				Entitlements:      []string{"Service_Provider"},
				ServedWRPServices: []string{acmeSrvID},
			},
		},
	}

	registry := map[string]*model.WalletRelyingParty{
		acmeID:       acmeWRP,
		passerelleID: passerelleWRP,
	}

	getWRP := func(id string) (*model.WalletRelyingParty, error) {
		return registry[id], nil
	}
	findWRPByService := func(sID string) (*model.WalletRelyingParty, error) {
		for _, w := range registry {
			for _, s := range w.Services {
				if s.ServiceIdentifier == sID {
					return w, nil
				}
			}
		}
		return nil, nil
	}

	// 1. Both valid: Acme lists Passerelle, Passerelle lists Acme's service
	checksAcme := val.ValidateIntermediaries(acmeWRP, getWRP, findWRPByService)
	for _, c := range checksAcme {
		if c.Result == "FAIL" {
			t.Errorf("unexpected failure for valid Acme intermediary declaration: %s", c.Detail)
		}
	}

	checksPasserelle := val.ValidateIntermediaries(passerelleWRP, getWRP, findWRPByService)
	for _, c := range checksPasserelle {
		if c.Result == "FAIL" {
			t.Errorf("unexpected failure for valid Passerelle served services declaration: %s", c.Detail)
		}
	}

	// 2. Inconsistency 1: Acme lists an unknown intermediary
	acmeBrokenInter := *acmeWRP
	acmeBrokenInter.UsesIntermediaries = []string{"FR-UNKNOWN-999"}
	checksUnknown := val.ValidateIntermediaries(&acmeBrokenInter, getWRP, findWRPByService)
	foundUnknown := false
	for _, c := range checksUnknown {
		if c.ID == "intermediary_exists_FR-UNKNOWN-999" && c.Result == "FAIL" && c.Blocking {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Errorf("expected blocking FAIL for unknown intermediary")
	}

	// 3. Inconsistency 2: Passerelle does NOT list Acme's service
	passerelleNoAcme := *passerelleWRP
	passerelleNoAcme.Services = []model.WalletRelyingPartyService{
		{
			ServiceIdentifier: passerelleSrvID,
			ServedWRPServices: []string{"other-service"},
		},
	}
	getWRPNoAcme := func(id string) (*model.WalletRelyingParty, error) {
		if id == passerelleID {
			return &passerelleNoAcme, nil
		}
		return registry[id], nil
	}
	checksMismatch := val.ValidateIntermediaries(acmeWRP, getWRPNoAcme, findWRPByService)
	foundMismatch := false
	for _, c := range checksMismatch {
		if c.ID == "intermediary_bidirectional_match_"+passerelleID && c.Result == "FAIL" && c.Blocking {
			foundMismatch = true
		}
	}
	if !foundMismatch {
		t.Errorf("expected blocking FAIL when intermediary does not list delegator's service")
	}

	// 4. Inconsistency 3: Passerelle lists Acme's service, but Acme does NOT declare Passerelle
	acmeNoPasserelle := *acmeWRP
	acmeNoPasserelle.UsesIntermediaries = nil
	findWRPNoPasserelle := func(sID string) (*model.WalletRelyingParty, error) {
		if sID == acmeSrvID {
			return &acmeNoPasserelle, nil
		}
		return nil, nil
	}
	checksPasserelleMismatch := val.ValidateIntermediaries(passerelleWRP, getWRP, findWRPNoPasserelle)
	foundDelegatorMismatch := false
	for _, c := range checksPasserelleMismatch {
		if c.ID == "served_service_bidirectional_match_"+acmeSrvID && c.Result == "FAIL" && c.Blocking {
			foundDelegatorMismatch = true
		}
	}
	if !foundDelegatorMismatch {
		t.Errorf("expected blocking FAIL when delegator does not declare intermediary")
	}
}

type mockCatalogValidator struct {
	fn     func(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error)
	listFn func(ctx context.Context) (*catalogclient.AttestationListResponse, error)
}

func (m *mockCatalogValidator) Validate(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
	if m.fn != nil {
		return m.fn(ctx, req)
	}
	return nil, nil
}

func (m *mockCatalogValidator) ListAttestations(ctx context.Context) (*catalogclient.AttestationListResponse, error) {
	if m.listFn != nil {
		return m.listFn(ctx)
	}
	return nil, nil
}

func TestValidator_CatalogDecisionRules(t *testing.T) {
	schemaPath, _ := filepath.Abs("../../spec/ts5/data-model.schema.json")
	val, err := validator.NewValidator(schemaPath)
	if err != nil {
		t.Fatalf("NewValidator error: %v", err)
	}

	buildWRP := func(cred model.Credential) *model.WalletRelyingParty {
		return &model.WalletRelyingParty{
			Identifier:   "FR-SIREN-000000018",
			LegalName:    "Demo EUDI Bank SA",
			Country:      "FR",
			RegisteredAt: time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC),
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-test",
					ServiceTradeName:  "Test Srv",
					IntendedUses: []model.IntendedUse{
						{
							IntendedUseID: "iuse-01",
							Purpose:       []model.LanguageString{{Lang: "fr", Value: "Purpose"}},
							PrivacyPolicy: model.Policy{PolicyURI: "https://test.example/privacy"},
							Credentials:   []model.Credential{cred},
							Status:        "ACTIVE",
						},
					},
					Status: "ACTIVE",
				},
			},
			Status: model.WRPStatusRegistered,
		}
	}

	// 1. Catalogue unreachable -> blocking FAIL
	t.Run("Catalogue unreachable -> blocking FAIL", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			fn: func(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
				return nil, errors.New("connection refused")
			},
		})
		wrp := buildWRP(model.Credential{
			Format: "mso_mdoc",
			Type:   "eu.europa.ec.eudi.pid.1",
			Claims: []model.Claim{{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name"}}},
		})
		checks := val.ValidateWRP(wrp)
		var found *model.CheckResult
		for i := range checks {
			if checks[i].ID == "catalog_claims_validation" {
				found = &checks[i]
				break
			}
		}
		if found == nil || found.Result != "FAIL" || !found.Blocking {
			t.Fatalf("expected blocking FAIL for catalog unavailable, got: %v", found)
		}
	})

	// 2. Unknown attestation -> non-blocking WARN, empty catalog_version
	t.Run("Attestation absent from the catalogue -> non-blocking WARN", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			fn: func(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
				// verify DCQLMeta sends vct_values for sd-jwt, not doctype_value
				if len(req.Credentials) > 0 {
					if req.Credentials[0].Meta.DoctypeValue != "" {
						t.Errorf("expected empty DoctypeValue for sd-jwt, got %s", req.Credentials[0].Meta.DoctypeValue)
					}
					if len(req.Credentials[0].Meta.VctValues) != 1 || req.Credentials[0].Meta.VctValues[0] != "urn:unknown:custom:1" {
						t.Errorf("expected VctValues [urn:unknown:custom:1], got %v", req.Credentials[0].Meta.VctValues)
					}
				}
				return &catalogclient.ValidateResponse{
					CatalogVersion: "2026.10.15-v1",
					Valid:          false,
					Credentials: []catalogclient.ValidatedCredential{
						{
							ID:            "cred_0",
							Doctype:       "urn:unknown:custom:1",
							KnownDoctype:  false,
							FormatMatches: false,
							Claims:        []catalogclient.ValidatedClaim{{Path: []any{"custom_claim"}, Status: "unknown_claim"}},
						},
					},
				}, nil
			},
		})
		wrp := buildWRP(model.Credential{
			Format: "dc+sd-jwt",
			Type:   "urn:unknown:custom:1",
			Claims: []model.Claim{{Path: []any{"custom_claim"}}},
		})
		checks := val.ValidateWRP(wrp)
		var found *model.CheckResult
		for i := range checks {
			if checks[i].ID == "catalog_claims_validation" {
				found = &checks[i]
				break
			}
		}
		if found == nil || found.Result != "WARN" || found.Blocking {
			t.Fatalf("expected non-blocking WARN for unknown doctype, got: %v", found)
		}
		if wrp.Services[0].IntendedUses[0].CatalogVersion != "" {
			t.Errorf("catalog_version must remain empty when attestation is unknown, got %s", wrp.Services[0].IntendedUses[0].CatalogVersion)
		}
	})

	// 3. Format mismatch -> blocking FAIL
	t.Run("Format mismatch -> blocking FAIL", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			fn: func(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
				return &catalogclient.ValidateResponse{
					CatalogVersion: "2026.10.15-v1",
					Valid:          false,
					Credentials: []catalogclient.ValidatedCredential{
						{
							ID:            "cred_0",
							Doctype:       "eu.europa.ec.eudi.pid.1",
							KnownDoctype:  true,
							FormatMatches: false,
						},
					},
				}, nil
			},
		})
		wrp := buildWRP(model.Credential{
			Format: "dc+sd-jwt",
			Type:   "eu.europa.ec.eudi.pid.1",
			Claims: []model.Claim{{Path: []any{"family_name"}}},
		})
		checks := val.ValidateWRP(wrp)
		var found *model.CheckResult
		for i := range checks {
			if checks[i].ID == "catalog_claims_validation" {
				found = &checks[i]
				break
			}
		}
		if found == nil || found.Result != "FAIL" || !found.Blocking {
			t.Fatalf("expected blocking FAIL for format mismatch, got: %v", found)
		}
	})

	// 4. Unknown claim -> blocking FAIL with the path quoted
	t.Run("Unknown claim -> blocking FAIL with the path quoted", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			fn: func(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
				return &catalogclient.ValidateResponse{
					CatalogVersion: "2026.10.15-v1",
					Valid:          false,
					Credentials: []catalogclient.ValidatedCredential{
						{
							ID:            "cred_0",
							Doctype:       "eu.europa.ec.eudi.pid.1",
							KnownDoctype:  true,
							FormatMatches: true,
							Claims: []catalogclient.ValidatedClaim{
								{
									Path:   []any{"eu.europa.ec.eudi.pid.1", "nope"},
									Status: "unknown_claim",
								},
							},
						},
					},
				}, nil
			},
		})
		wrp := buildWRP(model.Credential{
			Format: "mso_mdoc",
			Type:   "eu.europa.ec.eudi.pid.1",
			Claims: []model.Claim{{Path: []any{"eu.europa.ec.eudi.pid.1", "nope"}}},
		})
		checks := val.ValidateWRP(wrp)
		var found *model.CheckResult
		for i := range checks {
			if checks[i].ID == "catalog_claims_validation" {
				found = &checks[i]
				break
			}
		}
		if found == nil || found.Result != "FAIL" || !found.Blocking {
			t.Fatalf("expected blocking FAIL for unknown claim, got: %v", found)
		}
		if !strings.Contains(found.Detail, "eu.europa.ec.eudi.pid.1 › nope") {
			t.Errorf("detail must cite the offending claim path, got: %s", found.Detail)
		}
	})

	// 5. Known attestation, all claims valid -> PASS and catalog_version set
	t.Run("Valid claims -> PASS and catalog_version set", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			fn: func(ctx context.Context, req *catalogclient.ValidateRequest) (*catalogclient.ValidateResponse, error) {
				return &catalogclient.ValidateResponse{
					CatalogVersion: "2026.10.15-v1",
					Valid:          true,
					Credentials: []catalogclient.ValidatedCredential{
						{
							ID:            "cred_0",
							Doctype:       "eu.europa.ec.eudi.pid.1",
							KnownDoctype:  true,
							FormatMatches: true,
							Claims: []catalogclient.ValidatedClaim{
								{
									Path:   []any{"eu.europa.ec.eudi.pid.1", "family_name"},
									Status: "ok",
								},
							},
						},
					},
				}, nil
			},
		})
		wrp := buildWRP(model.Credential{
			Format: "mso_mdoc",
			Type:   "eu.europa.ec.eudi.pid.1",
			Claims: []model.Claim{{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name"}}},
		})
		checks := val.ValidateWRP(wrp)
		var found *model.CheckResult
		for i := range checks {
			if checks[i].ID == "catalog_claims_validation" {
				found = &checks[i]
				break
			}
		}
		if found == nil || found.Result != "PASS" || found.Blocking {
			t.Fatalf("expected non-blocking PASS, got: %v", found)
		}
		if wrp.Services[0].IntendedUses[0].CatalogVersion != "2026.10.15-v1" {
			t.Errorf("expected catalog_version '2026.10.15-v1', got %s", wrp.Services[0].IntendedUses[0].CatalogVersion)
		}
	})
}

func TestValidator_CatalogProvidedAttestations(t *testing.T) {
	schemaPath, _ := filepath.Abs("../../spec/ts5/data-model.schema.json")
	val, err := validator.NewValidator(schemaPath)
	if err != nil {
		t.Fatalf("NewValidator error: %v", err)
	}

	catalogSample := &catalogclient.AttestationListResponse{
		CatalogVersion: "2026.10.22",
		Attestations: []catalogclient.AttestationSummary{
			{
				Doctype: "eu.europa.ec.eudi.pid.1",
				Format:  "mso_mdoc",
				Type:    "eu.europa.ec.eudi.pid.1",
				Label:   &catalogclient.AttestationLabel{FR: "Person identification data (PID)"},
			},
			{
				Doctype: "urn:eudi:pid:1",
				Format:  "dc+sd-jwt",
				Type:    "urn:eudi:pid:1",
				Label:   &catalogclient.AttestationLabel{FR: "PID SD-JWT"},
			},
		},
	}

	buildWRPWithProvided := func(pa model.ProvidedAttestation) *model.WalletRelyingParty {
		return &model.WalletRelyingParty{
			Identifier:   "FR-SIREN-000000018",
			LegalName:    "Demo EUDI Bank SA",
			Country:      "FR",
			RegisteredAt: time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC),
			Services: []model.WalletRelyingPartyService{
				{
					ServiceIdentifier: "srv-issuer-01",
					ServiceTradeName:  "PID Issuer Service",
					Entitlements:      []string{"PID_Provider"},
					ProvidesAttestations: []model.ProvidedAttestation{
						pa,
					},
				},
			},
		}
	}

	findCheck := func(checks []model.CheckResult) *model.CheckResult {
		for i := range checks {
			if checks[i].ID == "catalog_provided_attestations" {
				return &checks[i]
			}
		}
		return nil
	}

	// Case 1: (format, type) present in the catalogue -> PASS
	t.Run("format_and_type_present_in_catalog_pass", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			listFn: func(ctx context.Context) (*catalogclient.AttestationListResponse, error) {
				return catalogSample, nil
			},
		})

		wrp := buildWRPWithProvided(model.ProvidedAttestation{
			Format: "mso_mdoc",
			Type:   "eu.europa.ec.eudi.pid.1",
		})
		checks := val.ValidateWRP(wrp)
		chk := findCheck(checks)
		if chk == nil {
			t.Fatalf("expected check 'catalog_provided_attestations', none found")
		}
		if chk.Result != "PASS" {
			t.Errorf("expected result PASS, got %s: %s", chk.Result, chk.Detail)
		}
	})

	// Case 2: type present in the catalogue but with another format -> FAIL
	t.Run("type_present_with_different_format_fail", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			listFn: func(ctx context.Context) (*catalogclient.AttestationListResponse, error) {
				return catalogSample, nil
			},
		})

		// eu.europa.ec.eudi.pid.1 is registered as mso_mdoc, not dc+sd-jwt
		wrp := buildWRPWithProvided(model.ProvidedAttestation{
			Format: "dc+sd-jwt",
			Type:   "eu.europa.ec.eudi.pid.1",
		})
		checks := val.ValidateWRP(wrp)
		chk := findCheck(checks)
		if chk == nil {
			t.Fatalf("expected check 'catalog_provided_attestations', none found")
		}
		if chk.Result != "FAIL" || !chk.Blocking {
			t.Errorf("expected blocking FAIL, got %s (blocking: %v): %s", chk.Result, chk.Blocking, chk.Detail)
		}
		if !strings.Contains(chk.Detail, "differs from the catalogue") {
			t.Errorf("expected detail to say that the format differs from the catalogue, got: %s", chk.Detail)
		}
	})

	// Case 3: type absent from the catalogue -> WARN, with text saying it is outside the catalogue, visible to the operator
	t.Run("type_absent_from_catalog_warn_hors_catalogue", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			listFn: func(ctx context.Context) (*catalogclient.AttestationListResponse, error) {
				return catalogSample, nil
			},
		})

		wrp := buildWRPWithProvided(model.ProvidedAttestation{
			Format: "dc+sd-jwt",
			Type:   "urn:custom:diploma:1",
		})
		checks := val.ValidateWRP(wrp)
		chk := findCheck(checks)
		if chk == nil {
			t.Fatalf("expected check 'catalog_provided_attestations', none found")
		}
		if chk.Result != "WARN" || chk.Blocking {
			t.Errorf("expected non-blocking WARN, got %s (blocking: %v): %s", chk.Result, chk.Blocking, chk.Detail)
		}
		if !strings.Contains(chk.Detail, "off-catalogue") {
			t.Errorf("expected detail to mention 'off-catalogue', got: %s", chk.Detail)
		}
	})

	// Case 4: catalogue unreachable -> FAIL, same behaviour as catalog_claims_validation, no degraded validation
	t.Run("catalog_unreachable_fail_no_degraded_validation", func(t *testing.T) {
		val.SetCatalogValidator(&mockCatalogValidator{
			listFn: func(ctx context.Context) (*catalogclient.AttestationListResponse, error) {
				return nil, errors.New("connection refused")
			},
		})

		wrp := buildWRPWithProvided(model.ProvidedAttestation{
			Format: "mso_mdoc",
			Type:   "eu.europa.ec.eudi.pid.1",
		})
		checks := val.ValidateWRP(wrp)
		chk := findCheck(checks)
		if chk == nil {
			t.Fatalf("expected check 'catalog_provided_attestations', none found")
		}
		if chk.Result != "FAIL" || !chk.Blocking {
			t.Errorf("expected blocking FAIL, got %s (blocking: %v): %s", chk.Result, chk.Blocking, chk.Detail)
		}
		if !strings.Contains(chk.Detail, "catalogue unreachable") || !strings.Contains(chk.Detail, "no degraded validation") {
			t.Errorf("expected detail to mention 'catalogue unreachable' and 'no degraded validation', got: %s", chk.Detail)
		}
	})
}
