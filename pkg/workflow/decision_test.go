// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow

import (
	"errors"
	"testing"

	"eudi-registrar/pkg/model"
)

func allTicked(string) bool { return true }

func noneTicked(string) bool { return false }

func tickedOnly(names ...string) func(string) bool {
	set := map[string]bool{}
	for _, n := range names {
		set[n] = true
	}
	return func(c string) bool { return set[c] }
}

func newCreation(domains ...string) *model.Request {
	return &model.Request{
		RequestID:   "req-1",
		Type:        model.ReqTypeCreate,
		Status:      model.ReqStatusUnderReview,
		SubmittedBy: "alice",
		Proposed: model.WalletRelyingParty{
			Identifier: "FR-SIREN-000000018",
			LegalName:  "Example SAS",
			Services:   []model.WalletRelyingPartyService{{ServiceIdentifier: "srv-1", DNSNames: domains, Entitlements: []string{"Service_Provider"}}},
		},
	}
}

func TestCheckAcceptance_Preconditions(t *testing.T) {
	t.Run("only a request under review", func(t *testing.T) {
		for _, st := range []model.RequestStatus{model.ReqStatusSubmitted, model.ReqStatusApplied, model.ReqStatusRefused, model.ReqStatusNeedsSupplement} {
			req := newCreation()
			req.Status = st
			if _, err := CheckAcceptance(nil, req, "claire", allTicked); !errors.Is(err, ErrNotUnderReview) {
				t.Errorf("status %s: got %v, want ErrNotUnderReview", st, err)
			}
		}
	})

	t.Run("nobody decides their own request", func(t *testing.T) {
		if _, err := CheckAcceptance(nil, newCreation(), "alice", allTicked); !errors.Is(err, ErrOwnRequest) {
			t.Fatalf("got %v, want ErrOwnRequest", err)
		}
	})

	t.Run("a creation is refused for an organisation registered since", func(t *testing.T) {
		registered := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", Version: 1}
		if _, err := CheckAcceptance(registered, newCreation(), "claire", allTicked); !errors.Is(err, ErrAlreadyRegistered) {
			t.Fatalf("got %v, want ErrAlreadyRegistered", err)
		}
	})

	t.Run("an older request cannot revert a newer registered version", func(t *testing.T) {
		req := newCreation()
		req.Type = model.ReqTypeUpdateIdentity
		req.BaseVersion = 2
		registered := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", Version: 3}
		if _, err := CheckAcceptance(registered, req, "claire", allTicked); !errors.Is(err, ErrVersionConflict) {
			t.Fatalf("got %v, want ErrVersionConflict", err)
		}
	})

	t.Run("a base version above the registered one is lowered and reported", func(t *testing.T) {
		req := newCreation()
		req.Type = model.ReqTypeUpdateTransparency
		req.BaseVersion = 5
		registered := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", Version: 2, Services: req.Proposed.Services}
		res, err := CheckAcceptance(registered, req, "claire", allTicked)
		if err != nil {
			t.Fatal(err)
		}
		if !res.BaseVersionAdjusted || req.BaseVersion != 2 {
			t.Fatalf("base version %d, adjusted=%v", req.BaseVersion, res.BaseVersionAdjusted)
		}
	})
}

func TestCheckAcceptance_ReviewGrid(t *testing.T) {
	identity := []string{CheckLegalName, CheckIdentifiers, CheckURL, CheckMandate, CheckEntitlements, CheckIntermediary, CheckNoOtherReg}

	t.Run("a new organisation needs the whole grid", func(t *testing.T) {
		for _, missing := range identity {
			var ticked []string
			for _, c := range identity {
				if c != missing {
					ticked = append(ticked, c)
				}
			}
			_, err := CheckAcceptance(nil, newCreation(), "claire", tickedOnly(ticked...))
			var ce *CriterionMissingError
			if !errors.As(err, &ce) || ce.Criterion != missing || !ce.FullGrid {
				t.Errorf("without %s: got %v", missing, err)
			}
		}
		res, err := CheckAcceptance(nil, newCreation(), "claire", tickedOnly(identity...))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range identity {
			if !res.ReviewGrid[c] {
				t.Errorf("criterion %s missing from the recorded grid", c)
			}
		}
	})

	t.Run("a transparency change needs the two transparency criteria only", func(t *testing.T) {
		req := newCreation()
		req.Type = model.ReqTypeUpdateTransparency
		req.BaseVersion = 1
		registered := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", Version: 1, Services: req.Proposed.Services}
		if _, err := CheckAcceptance(registered, req, "claire", noneTicked); err == nil {
			t.Fatal("no criterion ticked must be refused")
		}
		res, err := CheckAcceptance(registered, req, "claire", tickedOnly(CheckEntitlements, CheckIntermediary))
		if err != nil {
			t.Fatal(err)
		}
		if !res.ReviewGrid[CheckLegalName] || !res.ReviewGrid[CheckMandate] {
			t.Error("the identity criteria are recorded as validated for a transparency change")
		}
	})

	t.Run("an Annex III entitlement needs the status check", func(t *testing.T) {
		req := newCreation()
		req.Proposed.Services[0].Entitlements = []string{"PID_Provider"}
		_, err := CheckAcceptance(nil, req, "claire", tickedOnly(identity...))
		var ce *CriterionMissingError
		if !errors.As(err, &ce) || ce.Criterion != CheckAnnexIIIStatus {
			t.Fatalf("got %v, want the Annex III criterion", err)
		}
		if _, err := CheckAcceptance(nil, req, "claire", tickedOnly(append(identity, CheckAnnexIIIStatus)...)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestCheckAcceptance_Domains(t *testing.T) {
	// A request whose domain validations were never initialised is not validated by default.
	req := newCreation("example.org")
	req.DomainValidations = nil
	_, err := CheckAcceptance(nil, req, "claire", allTicked)
	var de *DomainsNotValidatedError
	if !errors.As(err, &de) || len(de.Domains) != 1 || de.Domains[0] != "example.org" {
		t.Fatalf("got %v, want the unvalidated domain", err)
	}

	// An operator override validates it.
	req.DomainValidations["example.org"].Status = "manual_override"
	if _, err := CheckAcceptance(nil, req, "claire", allTicked); err != nil {
		t.Fatalf("a validated domain must pass: %v", err)
	}

	// A name the registered record already holds counts as validated.
	req2 := newCreation("known.example.org")
	req2.Type = model.ReqTypeUpdateTransparency
	req2.BaseVersion = 1
	registered := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", Version: 1, Services: req2.Proposed.Services}
	if _, err := CheckAcceptance(registered, req2, "claire", allTicked); err != nil {
		t.Fatalf("a registered domain must pass: %v", err)
	}
}
