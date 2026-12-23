// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// autoApply files and applies a change the way the registrar applies a transparency change without
// review: the request carries the decision of the system.
func autoApply(t *testing.T, svc *issuance.Service, repo repository.Repository, reqID, wrpID string, mutate func(*model.WalletRelyingParty)) error {
	t.Helper()
	reg, err := repo.GetWRP(wrpID)
	if err != nil {
		t.Fatal(err)
	}
	prop := *reg
	prop.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
	for i := range prop.Services {
		prop.Services[i].IntendedUses = append([]model.IntendedUse{}, reg.Services[i].IntendedUses...)
	}
	mutate(&prop)
	req := regressionRequest(t, repo, reqID, prop)
	req.Type = model.ReqTypeUpdateTransparency
	req.SetBase(reg)
	req.Decision = &model.Decision{DecidedBy: "system", Outcome: "ACCEPTED", DecidedAt: time.Now()}
	return svc.ApplyAcceptedRequest(req, "declarant1")
}

// renameUse changes the identifier of the first intended use of the first service.
func renameUse(to string) func(*model.WalletRelyingParty) {
	return func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses[0].IntendedUseID = to }
}

// addUse adds the intended use of the test organisation to its first service under the given
// identifier.
func addUse(id string) func(*model.WalletRelyingParty) {
	return func(w *model.WalletRelyingParty) {
		u := regressionWRP("000000109", "Org", false).Services[0].IntendedUses[0]
		u.IntendedUseID = id
		w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
	}
}

func registerWithRevokedUse(t *testing.T) (*issuance.Service, repository.Repository, string, string, func()) {
	t.Helper()
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	withdrawn := validWRPRCs(t, repo, wrp.Identifier)
	if len(withdrawn) != 1 {
		t.Fatalf("want 1 certificate, got %d", len(withdrawn))
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn[0].ID, "abuse of the intended use", "operator1"); err != nil {
		t.Fatal(err)
	}
	return svc, repo, wrp.Identifier, withdrawn[0].ID, func() { os.RemoveAll(tempDir) }
}

// A change applied without review never issues a certificate for an intended use that is new on a
// service where an operator withdrew a certificate: declaring the same use under another identifier
// does not bring the withdrawn certificate back. The change is reported for holding.
func TestNewUseUnderOperatorMeasure_IsHeldForReview(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerWithRevokedUse(t)
	defer cleanup()

	// The scenario: the use is declared again as "shared-use-b" (the old one is replaced).
	err := autoApply(t, svc, repo, "req-b", id, renameUse("shared-use-b"))
	if !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("expected ErrNewUseUnderOperatorMeasure, got %v", err)
	}
	if got := validUseIDs(t, repo, id); len(got) != 0 {
		t.Fatalf("a certificate was issued by the refused change: %v", got)
	}
	reg, _ := repo.GetWRP(id)
	if reg.Services[0].IntendedUses[0].IntendedUseID != "shared-use" {
		t.Error("the refused change reached the register")
	}

	// Adding the use next to the withdrawn one is held too.
	if err := autoApply(t, svc, repo, "req-b2", id, addUse("shared-use-b")); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("expected ErrNewUseUnderOperatorMeasure, got %v", err)
	}

	// Removing the withdrawn use issues nothing. Adding it again under its own identifier is held
	// (lifting the measure would issue content that no operator saw), and the certificate stays withheld.
	if err := autoApply(t, svc, repo, "req-rm", id, func(w *model.WalletRelyingParty) { w.Services[0].IntendedUses = nil }); err != nil {
		t.Fatalf("removing a use is not a new certificate: %v", err)
	}
	if err := autoApply(t, svc, repo, "req-readd", id, addUse("shared-use")); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("re-adding the same identifier must be held, got %v", err)
	}
	if got := validUseIDs(t, repo, id); len(got) != 0 {
		t.Fatalf("the withdrawn certificate came back: %v", got)
	}
	// ... and a new identifier after the removal is held as well.
	if err := autoApply(t, svc, repo, "req-readd-b", id, addUse("shared-use-c")); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("expected ErrNewUseUnderOperatorMeasure after a removal, got %v", err)
	}
	if !entryByID(t, repo, id, withdrawn).OperatorHold {
		t.Error("the measure on the withdrawn certificate must stay")
	}
}

// An operator who accepts the held request consents to the new certificate: it is issued, and the
// withdrawn one stays withdrawn.
func TestNewUseUnderOperatorMeasure_OperatorAcceptanceIssues(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerWithRevokedUse(t)
	defer cleanup()

	if err := autoApply(t, svc, repo, "req-b", id, renameUse("shared-use-b")); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("expected the change to be held, got %v", err)
	}
	// The operator accepts the held request: no decision of the system. Without the explicit
	// confirmation of the use under the measure nothing is issued.
	if err := update(t, svc, repo, "req-b-unconfirmed", id, model.ReqTypeUpdateTransparency, renameUse("shared-use-b")); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("an acceptance that does not confirm the measure must be refused, got %v", err)
	}
	if got := validUseIDs(t, repo, id); len(got) != 0 {
		t.Fatalf("a certificate was issued without the confirmation: %v", got)
	}
	if err := updateConfirming(t, svc, repo, "req-b-accepted", id, model.ReqTypeUpdateTransparency, renameUse("shared-use-b")); err != nil {
		t.Fatalf("the operator's acceptance must issue the certificate: %v", err)
	}
	got := validUseIDs(t, repo, id)
	if !got["shared-use-b"] || got["shared-use"] {
		t.Fatalf("valid uses after acceptance: %v", got)
	}
	if !entryByID(t, repo, id, withdrawn).OperatorHold {
		t.Error("the withdrawn certificate must stay withheld")
	}
	// What the operator accepted does not open the door: while the measure stands, a later change
	// that changes the content of a certificate is held as well.
	if err := autoApply(t, svc, repo, "req-desc", id, func(w *model.WalletRelyingParty) {
		w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "described"}}
	}); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("a change of content under a measure must be held, got %v", err)
	}
}

// The history of a change applied without review says so when it is applied, not before: a change
// that is held instead does not claim to have been applied.
func TestAutoApply_TheHistoryEntryIsWrittenWhenTheChangeIsApplied(t *testing.T) {
	svc, repo, id, _, cleanup := registerWithRevokedUse(t)
	defer cleanup()
	applied := func(reqID string) bool {
		req, err := repo.GetRequest(reqID)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range req.History {
			if h.To == model.ReqStatusApplied {
				return true
			}
		}
		return false
	}
	if err := autoApply(t, svc, repo, "req-held", id, renameUse("shared-use-b")); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("expected the change to be held, got %v", err)
	}
	if applied("req-held") {
		t.Error("a change that was not applied must not have an application entry")
	}
	// A field that no certificate carries: applied at once even while a measure stands.
	if err := autoApply(t, svc, repo, "req-ok", id, func(w *model.WalletRelyingParty) {
		w.LegalRepresentative = &model.LegalRepresentative{Name: "A Representative", Email: "rep@org.example"}
	}); err != nil {
		t.Fatal(err)
	}
	if !applied("req-ok") {
		t.Error("a change applied without review must record its application")
	}
}

// A domain is validated when the stored request says so: a copy that the caller holds, with
// validations that were never stored, does not certify a name.
func TestApply_ReadsTheDomainValidationsFromTheStoredRequest(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	stored := regressionRequest(t, repo, "req-create", wrp) // stored with its domains pending

	caller := *stored
	caller.DomainValidations = map[string]*model.DomainValidationEntry{}
	for d, e := range stored.DomainValidations {
		cp := *e
		cp.Status, cp.VerifiedBy = "verified", "operator1"
		caller.DomainValidations[d] = &cp
	}
	if err := svc.ApplyAcceptedRequest(&caller, "operator1"); !errors.Is(err, issuance.ErrDomainsNotValidated) {
		t.Fatalf("validations that are not stored must not count, got %v", err)
	}
	if got, _ := repo.GetWRP(wrp.Identifier); got != nil {
		t.Error("the organisation was registered with a domain that was not validated")
	}
}

// lockProbe watches whether the issuance lock is free while the register is read.
type lockProbe struct {
	repository.Repository
	probe func() bool
	free  []bool
}

func (p *lockProbe) ListWRPs(f repository.WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	if p.probe != nil {
		p.free = append(p.free, p.probe())
	}
	return p.Repository.ListWRPs(f)
}

// The register is read for the uniqueness check without the issuance lock, which is held across
// signing (with a remote signer, for seconds).
func TestApply_DoesNotReadTheRegisterWhileHoldingTheIssuanceLock(t *testing.T) {
	_, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	probe := &lockProbe{Repository: repo}
	svc, err := issuance.NewService(probe, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	probe.probe = func() bool {
		done := make(chan struct{})
		go func() { svc.RemoveEntityFromRegistries("none"); close(done) }() // needs the lock
		select {
		case <-done:
			return true
		case <-time.After(time.Second):
			return false
		}
	}
	register(t, svc, repo, "req-create", regressionWRP("000000109", "Org", false, "auth.org.example"))
	if len(probe.free) == 0 {
		t.Fatal("the register was not read: the uniqueness check did not run")
	}
	for _, free := range probe.free {
		if !free {
			t.Error("the register was read while the issuance lock was held")
		}
	}
}
