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

// The tests in this file guard the rule that nothing from the identity and
// rights block reaches the register before an operator has decided, whatever
// transparency change travels in the same submission.

func splitTestRegisteredWRP() *model.WalletRelyingParty {
	return &model.WalletRelyingParty{
		Identifier:  "FR-SIREN-000000018",
		LegalName:   "Acme Bank & Trust S.A.",
		TradeName:   "Acme Bank",
		Country:     "FR",
		Identifiers: []model.Identifier{{Type: "SIREN", Value: "000000018"}},
		Contact:     &model.ElectronicAddress{Email: "contact@acme.example"},
		SupervisoryAuthority: model.SupervisoryAuthority{
			Name:    "Data Protection Authority",
			Country: "FR",
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-01",
				ServiceTradeName:  "Acme Service",
				Entitlements:      []string{"Service_Provider"},
				DNSNames:          []string{"auth.acme.example"},
				IntendedUses: []model.IntendedUse{
					{
						IntendedUseID: "iuse-01",
						Purpose:       []model.LanguageString{{Lang: "en", Value: "Account opening"}},
						PrivacyPolicy: model.Policy{PolicyURI: "https://acme.example/privacy"},
						Credentials: []model.Credential{
							{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}},
						},
						Status: "ACTIVE",
					},
				},
				Status: "ACTIVE",
			},
		},
		Version:      3,
		Status:       model.WRPStatusRegistered,
		RegisteredAt: time.Now().Add(-30 * 24 * time.Hour),
		UpdatedAt:    time.Now().Add(-30 * 24 * time.Hour),
	}
}

func splitTestProposal(registered *model.WalletRelyingParty) *model.WalletRelyingParty {
	proposed := *registered
	proposed.Services = make([]model.WalletRelyingPartyService, len(registered.Services))
	copy(proposed.Services, registered.Services)
	return &proposed
}

func splitTestIDGen() func() string {
	n := 0
	return func() string {
		n++
		return fmt.Sprintf("req-split-%d", n)
	}
}

func issuerService() model.WalletRelyingPartyService {
	return model.WalletRelyingPartyService{
		ServiceIdentifier:    "srv-issuer",
		ServiceTradeName:     "Issuer service",
		Entitlements:         []string{"PID_Provider"},
		DNSNames:             []string{"victim-bank.example"},
		ProvidesAttestations: []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1"}},
		Status:               "ACTIVE",
	}
}

func findService(wrp *model.WalletRelyingParty, id string) *model.WalletRelyingPartyService {
	for i := range wrp.Services {
		if wrp.Services[i].ServiceIdentifier == id {
			return &wrp.Services[i]
		}
	}
	return nil
}

func TestSplit_NewServiceWithEntitlementsIsReviewedAsAWhole(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	proposed.Services = append(proposed.Services, issuerService())

	applied, pending, resulting, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
	if err != nil {
		t.Fatalf("ProcessSubmission: %v", err)
	}
	if applied != nil {
		t.Fatalf("nothing may be applied at once, got an applied request of type %s", applied.Type)
	}
	if pending == nil || pending.Status != model.ReqStatusUnderReview || pending.Type != model.ReqTypeUpdateIdentity {
		t.Fatalf("expected one identity request under review, got %+v", pending)
	}
	if resulting == nil || findService(resulting, "srv-issuer") != nil {
		t.Fatalf("the register must not contain the new service before the decision")
	}
	if resulting.Version != registered.Version {
		t.Errorf("the registered version must not change, got %d want %d", resulting.Version, registered.Version)
	}
	entry := pending.DomainValidations["victim-bank.example"]
	if entry == nil || entry.Status != "pending" {
		t.Errorf("the new domain must wait for validation, got %+v", entry)
	}
}

func TestSplit_MixedRequestHoldsBackTheNewService(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	proposed.Services[0].IntendedUses = changedPurpose(proposed.Services[0].IntendedUses)
	proposed.Services = append(proposed.Services, issuerService())

	applied, pending, resulting, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
	if err != nil {
		t.Fatalf("ProcessSubmission: %v", err)
	}
	if applied == nil || applied.Type != model.ReqTypeUpdateTransparency || applied.Status != model.ReqStatusApplied {
		t.Fatalf("expected the purpose change to be applied as a transparency request, got %+v", applied)
	}
	if got := findService(resulting, "srv-01"); got == nil || got.IntendedUses[0].Purpose[0].Value != "Changed purpose" {
		t.Errorf("the purpose change must be applied, got %+v", got)
	}
	for _, wrp := range []*model.WalletRelyingParty{resulting, &applied.Proposed} {
		if findService(wrp, "srv-issuer") != nil {
			t.Fatalf("the new service must not be part of what is applied at once")
		}
		for _, s := range wrp.Services {
			for _, d := range s.DNSNames {
				if d == "victim-bank.example" {
					t.Fatalf("an unvalidated domain reached the register through service %s", s.ServiceIdentifier)
				}
			}
		}
	}
	if pending == nil || pending.Status != model.ReqStatusUnderReview {
		t.Fatalf("expected the identity part under review, got %+v", pending)
	}
	if findService(&pending.Proposed, "srv-issuer") == nil {
		t.Errorf("the pending request must carry the new service for the operator")
	}
	if entry := pending.DomainValidations["victim-bank.example"]; entry == nil || entry.Status != "pending" {
		t.Errorf("the new domain must wait for validation, got %+v", entry)
	}
}

func TestSplit_ExistingServiceKeepsRegisteredIdentityAttributes(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	changed := proposed.Services[0]
	changed.ServiceTradeName = "Acme Service (renamed)"
	changed.Entitlements = []string{"Service_Provider", "QEAA_Provider"}
	changed.SubEntitlements = []string{"https://example.org/sub-entitlement"}
	changed.DNSNames = []string{"auth.acme.example", "victim-bank.example"}
	changed.ProvidesAttestations = []model.ProvidedAttestation{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1"}}
	changed.ServedWRPServices = []string{"FR-SIREN-000000042/srv-x"}
	proposed.Services[0] = changed

	applied, pending, resulting, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
	if err != nil {
		t.Fatalf("ProcessSubmission: %v", err)
	}
	if applied == nil || pending == nil {
		t.Fatalf("expected a split request, got applied=%v pending=%v", applied != nil, pending != nil)
	}
	got := findService(resulting, "srv-01")
	if got == nil {
		t.Fatal("service srv-01 missing from the register")
	}
	if got.ServiceTradeName != "Acme Service (renamed)" {
		t.Errorf("the trade name is a transparency attribute and must be applied, got %q", got.ServiceTradeName)
	}
	want := registered.Services[0]
	if fmt.Sprint(got.Entitlements) != fmt.Sprint(want.Entitlements) ||
		fmt.Sprint(got.SubEntitlements) != fmt.Sprint(want.SubEntitlements) ||
		fmt.Sprint(got.DNSNames) != fmt.Sprint(want.DNSNames) ||
		fmt.Sprint(got.ServedWRPServices) != fmt.Sprint(want.ServedWRPServices) ||
		fmt.Sprint(got.ProvidesAttestations) != fmt.Sprint(want.ProvidesAttestations) {
		t.Errorf("identity attributes were applied without review: %+v", got)
	}
}

func TestSplit_SupervisoryAuthorityChangeWaitsForReview(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	proposed.Services[0].IntendedUses = changedPurpose(proposed.Services[0].IntendedUses)
	proposed.SupervisoryAuthority = model.SupervisoryAuthority{Name: "Another Authority", Country: "BE"}

	applied, pending, resulting, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
	if err != nil {
		t.Fatalf("ProcessSubmission: %v", err)
	}
	if applied == nil || pending == nil {
		t.Fatalf("expected a split request, got applied=%v pending=%v", applied != nil, pending != nil)
	}
	if resulting.SupervisoryAuthority.Name != "Data Protection Authority" {
		t.Errorf("the supervisory authority changed without review: %+v", resulting.SupervisoryAuthority)
	}
	if pending.Proposed.SupervisoryAuthority.Name != "Another Authority" {
		t.Errorf("the pending request must carry the proposed authority")
	}
}

// changedPurpose returns a copy of the intended uses with a new purpose text,
// a transparency attribute that is applied without review.
func changedPurpose(uses []model.IntendedUse) []model.IntendedUse {
	out := make([]model.IntendedUse, len(uses))
	copy(out, uses)
	out[0].Purpose = []model.LanguageString{{Lang: "en", Value: "Changed purpose"}}
	return out
}

func newUseForVerifier(id string) model.IntendedUse {
	return model.IntendedUse{
		IntendedUseID: id, Status: "ACTIVE",
		Purpose:       []model.LanguageString{{Lang: "en", Value: "Verify the identity of a customer"}},
		PrivacyPolicy: model.Policy{PolicyURI: "https://acme.example/privacy"},
		Credentials:   []model.Credential{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}}},
	}
}

// A service that only holds PID_Provider asks for Service_Provider and, in the same request, for a
// new intended use. The entitlement waits for an operator, so the use must wait with it: it is not
// published, and no certificate could be issued for it.
func TestSplit_IntendedUseOfAServiceWhoseEntitlementsChangeWaitsForReview(t *testing.T) {
	registered := splitTestRegisteredWRP()
	registered.Services = []model.WalletRelyingPartyService{issuerService()}

	t.Run("nothing else changes: the whole request is reviewed", func(t *testing.T) {
		proposed := splitTestProposal(registered)
		s := proposed.Services[0]
		s.Entitlements = []string{"PID_Provider", "Service_Provider"}
		s.IntendedUses = []model.IntendedUse{newUseForVerifier("iuse-x")}
		proposed.Services[0] = s

		applied, pending, resulting, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
		if err != nil {
			t.Fatal(err)
		}
		if applied != nil {
			t.Fatalf("nothing may be applied at once, got %+v", findService(&applied.Proposed, "srv-issuer"))
		}
		if pending == nil || pending.Status != model.ReqStatusUnderReview || len(findService(&pending.Proposed, "srv-issuer").IntendedUses) != 1 {
			t.Fatalf("the operator must receive the whole request, got %+v", pending)
		}
		if len(findService(resulting, "srv-issuer").IntendedUses) != 0 {
			t.Errorf("the register must not hold the intended use before the decision")
		}
	})

	t.Run("another transparency change is applied, the use is held back", func(t *testing.T) {
		proposed := splitTestProposal(registered)
		s := proposed.Services[0]
		s.Entitlements = []string{"PID_Provider", "Service_Provider"}
		s.IntendedUses = []model.IntendedUse{newUseForVerifier("iuse-x")}
		s.ServiceTradeName = "Issuer service (renamed)"
		proposed.Services[0] = s

		applied, pending, _, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
		if err != nil {
			t.Fatal(err)
		}
		if applied == nil {
			t.Fatalf("the rename must still be applied at once: pending=%v failures=%v", pending.Status, blockingFailures(pending))
		}
		got := findService(&applied.Proposed, "srv-issuer")
		if got.ServiceTradeName != "Issuer service (renamed)" {
			t.Errorf("the rename was not applied: %q", got.ServiceTradeName)
		}
		if len(got.IntendedUses) != 0 || len(got.Entitlements) != 1 {
			t.Errorf("the applied part must keep the registered entitlements and no intended use, got %v and %d use(s)", got.Entitlements, len(got.IntendedUses))
		}
		if pending == nil || len(findService(&pending.Proposed, "srv-issuer").IntendedUses) != 1 {
			t.Fatalf("the pending request must carry the use for the operator")
		}
	})
}
