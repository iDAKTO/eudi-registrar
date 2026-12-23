// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow_test

import (
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/workflow"
)

// currentWithNewUse is the registered record after a transparency change added an intended use.
func currentWithNewUse(base *model.WalletRelyingParty) *model.WalletRelyingParty {
	cur := *base
	cur.Services = append([]model.WalletRelyingPartyService{}, base.Services...)
	cur.Services[0].IntendedUses = append([]model.IntendedUse{}, base.Services[0].IntendedUses...)
	u := base.Services[0].IntendedUses[0]
	u.IntendedUseID = "added-later"
	cur.Services[0].IntendedUses = append(cur.Services[0].IntendedUses, u)
	cur.Version = base.Version + 1
	return &cur
}

func identityRequest(base *model.WalletRelyingParty, mutate func(*model.WalletRelyingParty)) *model.Request {
	prop := splitTestProposal(base)
	mutate(prop)
	req := &model.Request{
		RequestID: "req-identity", Type: model.ReqTypeUpdateIdentity, WRPIdentifier: base.Identifier,
		Status: model.ReqStatusUnderReview, SubmittedBy: "alice", Proposed: *prop,
	}
	req.SetBase(base)
	return req
}

// A version raised by a write that does not change the registered content does not make a
// request unacceptable; a change of the content does.
func TestCheckAcceptance_ComparesTheRegisteredContent(t *testing.T) {
	base := splitTestRegisteredWRP()
	req := identityRequest(base, func(w *model.WalletRelyingParty) { w.LegalName = "Acme Renamed" })

	delivered := *base
	delivered.Version = base.Version + 3
	now := time.Now()
	delivered.Certificates = []model.CertificateHistoryEntry{{ID: "c1", Type: "WRPAC", KeyDeliveredAt: &now}}
	delivered.StatusHistory = []model.StatusHistoryEntry{{Timestamp: now, NotifiedWRPAt: &now}}
	if _, err := workflow.CheckAcceptance(&delivered, req, "operator", func(string) bool { return true }); err != nil {
		t.Fatalf("a delivery date raises the version only: the request stays acceptable, got %v", err)
	}

	if _, err := workflow.CheckAcceptance(currentWithNewUse(base), req, "operator", func(string) bool { return true }); !errors.Is(err, workflow.ErrVersionConflict) {
		t.Fatalf("a change of the registered content makes the request stale, got %v", err)
	}

	// A request filed before the digest existed keeps the version rule.
	legacy := identityRequest(base, func(w *model.WalletRelyingParty) { w.LegalName = "Acme Renamed" })
	legacy.BaseContent = ""
	if _, err := workflow.CheckAcceptance(&delivered, legacy, "operator", func(string) bool { return true }); !errors.Is(err, workflow.ErrVersionConflict) {
		t.Fatalf("a legacy request on an older version is refused, got %v", err)
	}
}

// "synchronise the version" carries the identity changes of the request over to the current
// record. It never copies the version number and writes the old proposal over newer changes.
func TestRebase_KeepsTheLaterChangeAndTheIdentityChanges(t *testing.T) {
	base := splitTestRegisteredWRP()
	req := identityRequest(base, func(w *model.WalletRelyingParty) { w.LegalName = "Acme Renamed" })
	current := currentWithNewUse(base)

	if err := workflow.Rebase(base, current, req, "operator"); err != nil {
		t.Fatal(err)
	}
	if req.Proposed.LegalName != "Acme Renamed" {
		t.Errorf("the identity change was lost: %q", req.Proposed.LegalName)
	}
	if len(req.Proposed.Services[0].IntendedUses) != 2 {
		t.Fatalf("the intended use added meanwhile must stay: %d use(s)", len(req.Proposed.Services[0].IntendedUses))
	}
	if req.BaseVersion != current.Version || req.BaseContent != current.ContentDigest() {
		t.Errorf("the request is not based on the current record: %d %q", req.BaseVersion, req.BaseContent)
	}
	if req.Type != model.ReqTypeUpdateIdentity || req.Status != model.ReqStatusUnderReview {
		t.Errorf("type %s status %s", req.Type, req.Status)
	}
	if n := len(req.History); n == 0 || req.History[n-1].By != "operator" {
		t.Errorf("the rebase must be in the history: %+v", req.History)
	}
	if _, err := workflow.CheckAcceptance(current, req, "operator2", func(string) bool { return true }); err != nil {
		t.Errorf("the rebased request must be acceptable: %v", err)
	}
	// What the old proposal said outside the identity block does not travel: the register's newer
	// state of it stays.
	if req.Proposed.Services[0].IntendedUses[1].IntendedUseID != "added-later" {
		t.Errorf("unexpected use order: %+v", req.Proposed.Services[0].IntendedUses)
	}
}

func TestRebase_DoesNotRevertALaterIdentityChange(t *testing.T) {
	base := splitTestRegisteredWRP()
	// The request changes the URL; meanwhile another request renamed the organisation.
	req := identityRequest(base, func(w *model.WalletRelyingParty) { w.URL = "https://new.acme.example" })
	current := *base
	current.LegalName = "Acme Renamed Meanwhile"
	current.Version = base.Version + 1

	if err := workflow.Rebase(base, &current, req, "operator"); err != nil {
		t.Fatal(err)
	}
	if req.Proposed.LegalName != "Acme Renamed Meanwhile" || req.Proposed.URL != "https://new.acme.example" {
		t.Errorf("expected both changes, got name %q url %q", req.Proposed.LegalName, req.Proposed.URL)
	}
}

func TestRebase_Refusals(t *testing.T) {
	base := splitTestRegisteredWRP()
	current := currentWithNewUse(base)
	mk := func() *model.Request {
		return identityRequest(base, func(w *model.WalletRelyingParty) { w.LegalName = "Acme Renamed" })
	}

	decided := mk()
	decided.Status = model.ReqStatusApplied
	if err := workflow.Rebase(base, current, decided, "operator"); !errors.Is(err, workflow.ErrNotUnderReview) {
		t.Errorf("only a request under review is rebased, got %v", err)
	}
	if err := workflow.Rebase(nil, current, mk(), "operator"); !errors.Is(err, workflow.ErrRebaseBaseUnavailable) {
		t.Errorf("without the base version the changes cannot be told apart, got %v", err)
	}

	already := *current
	already.LegalName = "Acme Renamed"
	if err := workflow.Rebase(base, &already, mk(), "operator"); !errors.Is(err, workflow.ErrNothingToRebase) {
		t.Errorf("a change the register already holds leaves nothing to carry over, got %v", err)
	}

	transparency := mk()
	transparency.Proposed = *splitTestProposal(base)
	transparency.Proposed.Services[0].ServiceTradeName = "Renamed service"
	// A transparency request is rebased too (see held_rebase_test.go); one without any change is not.
	if err := workflow.Rebase(base, current, transparency, "operator"); err != nil {
		t.Errorf("a transparency request is carried onto the current record, got %v", err)
	}
	unchanged := mk()
	unchanged.Proposed = *splitTestProposal(base)
	if err := workflow.Rebase(base, current, unchanged, "operator"); !errors.Is(err, workflow.ErrNothingToRebase) {
		t.Errorf("a request without any change is not rebased, got %v", err)
	}

	invalid := mk()
	invalid.Proposed.LegalName = "<script>alert(1)</script>"
	var bad *workflow.RebaseInvalidError
	if err := workflow.Rebase(base, current, invalid, "operator"); !errors.As(err, &bad) {
		t.Errorf("a rebased request that fails a blocking check is refused, got %v", err)
	}
}

func TestRebase_CarriesANewServiceWithItsEntitlements(t *testing.T) {
	base := splitTestRegisteredWRP()
	req := identityRequest(base, func(w *model.WalletRelyingParty) {
		w.Services = append(w.Services, issuerService())
	})
	current := currentWithNewUse(base)
	if err := workflow.Rebase(base, current, req, "operator"); err != nil {
		t.Fatal(err)
	}
	if findService(&req.Proposed, "srv-issuer") == nil || len(req.Proposed.Services[0].IntendedUses) != 2 {
		t.Errorf("expected the new service and the later use, got %+v", req.Proposed.Services)
	}
	if entry := req.DomainValidations["victim-bank.example"]; entry == nil || entry.Status != "pending" {
		t.Errorf("the new domain must wait for validation, got %+v", entry)
	}

	// The service was added to the register meanwhile: the change cannot be carried over.
	conflicting := *current
	conflicting.Services = append(append([]model.WalletRelyingPartyService{}, current.Services...), issuerService())
	if err := workflow.Rebase(base, &conflicting, identityRequest(base, func(w *model.WalletRelyingParty) {
		w.Services = append(w.Services, issuerService())
	}), "operator"); !errors.Is(err, workflow.ErrRebaseConflict) {
		t.Errorf("expected ErrRebaseConflict, got %v", err)
	}
}

func TestHoldForReview(t *testing.T) {
	req := &model.Request{
		RequestID: "r1", Type: model.ReqTypeUpdateTransparency, Status: model.ReqStatusUnderReview,
		Decision: &model.Decision{DecidedBy: "system", Outcome: "ACCEPTED"},
	}
	workflow.HoldForReview(req, "the daily limit was reached", time.Now(), 10)
	if req.Status != model.ReqStatusUnderReview || req.Decision != nil || req.HeldReason == "" || req.ResponseDueAt == nil {
		t.Fatalf("unexpected held request: %+v", req)
	}
	if n := len(req.History); n == 0 || req.History[n-1].By != "system" {
		t.Errorf("the hold must be in the history")
	}
	if !workflow.HasHeldRequest([]*model.Request{{Status: model.ReqStatusApplied}, req}) {
		t.Error("a held request must be recognised")
	}
	if workflow.HasHeldRequest([]*model.Request{{Status: model.ReqStatusUnderReview}}) {
		t.Error("an ordinary request under review is not held")
	}
}
