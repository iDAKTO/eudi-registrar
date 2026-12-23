// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"errors"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/workflow"
)

// heldTransparencyRequest is a change that adds an intended use, applied at first without review
// and held for an operator, filed on the base record.
func heldTransparencyRequest(base *model.WalletRelyingParty) *model.Request {
	prop := splitTestProposal(base)
	prop.Services[0].IntendedUses = append([]model.IntendedUse{}, base.Services[0].IntendedUses...)
	u := base.Services[0].IntendedUses[0]
	u.IntendedUseID = "iuse-new"
	prop.Services[0].IntendedUses = append(prop.Services[0].IntendedUses, u)
	req := &model.Request{
		RequestID: "req-held", Type: model.ReqTypeUpdateTransparency, WRPIdentifier: base.Identifier,
		Status: model.ReqStatusUnderReview, SubmittedBy: "alice", Proposed: *prop,
	}
	req.SetBase(base)
	workflow.HoldForReview(req, "the daily limit was reached", base.UpdatedAt, 10)
	return req
}

// A held transparency request that went stale is brought onto the current record: its change is
// kept and what the register changed meanwhile stays.
func TestRebase_BringsAHeldTransparencyRequestOntoTheCurrentRecord(t *testing.T) {
	base := splitTestRegisteredWRP()
	req := heldTransparencyRequest(base)
	current := *base
	current.LegalName = "Acme Renamed Meanwhile" // an identity change accepted meanwhile
	current.Version = base.Version + 1

	if err := workflow.Rebase(base, &current, req, "operator"); err != nil {
		t.Fatalf("a held request that went stale must be rebased: %v", err)
	}
	if req.Type != model.ReqTypeUpdateTransparency || req.Status != model.ReqStatusUnderReview {
		t.Errorf("type %s, status %s", req.Type, req.Status)
	}
	if req.Proposed.LegalName != "Acme Renamed Meanwhile" {
		t.Errorf("the later change was lost: %q", req.Proposed.LegalName)
	}
	if uses := req.Proposed.Services[0].IntendedUses; len(uses) != 2 || uses[1].IntendedUseID != "iuse-new" {
		t.Errorf("the intended use of the request must be carried over, got %+v", uses)
	}
	if !req.BaseIsCurrent(&current) {
		t.Error("the rebased request must be based on the current record")
	}
	if req.HeldReason == "" {
		t.Error("the request stays held until an operator decides")
	}
	held := false
	for _, c := range req.Checks {
		held = held || c.ID == "held_for_review"
	}
	if !held {
		t.Error("the hold must stay among the checks")
	}
	if _, err := workflow.CheckAcceptance(&current, req, "operator2", func(string) bool { return true }); err != nil {
		t.Errorf("the rebased request must be acceptable: %v", err)
	}
}

// A change the register made to the same thing since the base is a conflict the operator sees.
func TestRebase_ReportsAConflictOnAHeldTransparencyRequest(t *testing.T) {
	base := splitTestRegisteredWRP()
	req := heldTransparencyRequest(base)
	current := *base
	current.Services = append([]model.WalletRelyingPartyService{}, base.Services...)
	current.Services[0].IntendedUses = append([]model.IntendedUse{}, base.Services[0].IntendedUses...)
	clash := base.Services[0].IntendedUses[0]
	clash.IntendedUseID = "iuse-new"
	clash.Purpose = []model.LanguageString{{Lang: "en", Value: "Something else"}}
	current.Services[0].IntendedUses = append(current.Services[0].IntendedUses, clash)
	current.Version = base.Version + 1

	if err := workflow.Rebase(base, &current, req, "operator"); !errors.Is(err, workflow.ErrRebaseConflict) {
		t.Fatalf("expected a conflict, got %v", err)
	}
	// A request that the register already satisfies has nothing to carry over.
	same := *base
	same.Services = append([]model.WalletRelyingPartyService{}, req.Proposed.Services...)
	same.Version = base.Version + 1
	if err := workflow.Rebase(base, &same, req, "operator"); !errors.Is(err, workflow.ErrNothingToRebase) {
		t.Fatalf("expected nothing to rebase, got %v", err)
	}
}

// A rebase that would drop a newer value of an identity field is a conflict: the register changed
// the name since the base, and the request gives it another value.
func TestRebase_ReportsAConflictWhenTheRegisterChangedTheSameIdentityField(t *testing.T) {
	base := splitTestRegisteredWRP()
	req := identityRequest(base, func(w *model.WalletRelyingParty) { w.LegalName = "Acme Renamed By The Request" })
	current := *base
	current.LegalName = "Acme Renamed Meanwhile"
	current.Version = base.Version + 1

	if err := workflow.Rebase(base, &current, req, "operator"); !errors.Is(err, workflow.ErrRebaseConflict) {
		t.Fatalf("the newer name must not be dropped without a conflict, got %v", err)
	}
	if req.Proposed.LegalName != "Acme Renamed By The Request" || req.BaseVersion != base.Version {
		t.Error("a refused rebase must leave the request as it was")
	}
	// The register reached the value the request wants: nothing is in conflict.
	current.LegalName = "Acme Renamed By The Request"
	current.URL = "https://other.example"
	req2 := identityRequest(base, func(w *model.WalletRelyingParty) {
		w.LegalName = "Acme Renamed By The Request"
		w.TradeName = "New trade"
	})
	if err := workflow.Rebase(base, &current, req2, "operator"); err != nil {
		t.Fatalf("a field the register already holds as the request wants is not a conflict: %v", err)
	}
}

// The identity part of a mixed request is filed on the registered record, and stays current
// whether the transparency part was applied or held: it can be accepted and rebased either way.
func TestSplit_TheIdentityPartIsCurrentWhetherTheTransparencyPartIsAppliedOrHeld(t *testing.T) {
	registered := splitTestRegisteredWRP()
	proposed := splitTestProposal(registered)
	proposed.Services[0].IntendedUses = changedPurpose(proposed.Services[0].IntendedUses)
	proposed.Services = append(proposed.Services, issuerService())

	applied, pending, resulting, err := workflow.ProcessSubmission(registered, proposed, "alice", nil, splitTestIDGen())
	if err != nil || applied == nil || pending == nil {
		t.Fatalf("ProcessSubmission: %v %v %v", err, applied, pending)
	}
	if pending.BaseVersion != registered.Version {
		t.Errorf("the base version must be one the register has: %d, registered %d", pending.BaseVersion, registered.Version)
	}
	if !pending.BaseIsCurrent(registered) {
		t.Error("the identity part must be current when the transparency part was held (register unchanged)")
	}
	if !pending.BaseIsCurrent(resulting) {
		t.Error("the identity part must be current once the transparency part was applied")
	}
	// A held transparency part leaves the register as it was: the identity part is acceptable.
	if _, err := workflow.CheckAcceptance(registered, pending, "operator", func(string) bool { return true }); err != nil {
		var dv *workflow.DomainsNotValidatedError
		if !errors.As(err, &dv) {
			t.Errorf("the identity part must not be stale, got %v", err)
		}
	}
	// A real change in between still makes it stale, and rebasing it works: its base version exists.
	other := *registered
	other.LegalName = "Changed by someone else"
	other.Version = registered.Version + 1
	if pending.BaseIsCurrent(&other) {
		t.Error("a change of the registered content must make the identity part stale")
	}
	// The application of the transparency part is not recorded before it happens.
	for _, h := range applied.History {
		if h.To == model.ReqStatusApplied {
			t.Errorf("the history must not say the change was applied before it is: %+v", h)
		}
	}
}
