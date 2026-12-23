// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// liftHold lifts a measure as the portal does: it asks for what would be signed and lifts with the
// digest of it.
func liftHold(t *testing.T, svc *issuance.Service, wrpID, certID, reason string) error {
	t.Helper()
	p, err := svc.PreviewCertificateHoldLift(wrpID, certID)
	if err != nil {
		if errors.Is(err, issuance.ErrNoHold) {
			return svc.LiftCertificateHold(wrpID, certID, reason, "operator1", "")
		}
		t.Fatalf("preview of the lift: %v", err)
	}
	return svc.LiftCertificateHold(wrpID, certID, reason, "operator1", p.Digest)
}

func editHeldUse(w *model.WalletRelyingParty) {
	for i := range w.Services[0].IntendedUses {
		u := &w.Services[0].IntendedUses[i]
		if u.IntendedUseID == "shared-use" {
			u.Purpose = []model.LanguageString{{Lang: "en", Value: "CHANGED WHILE WITHHELD"}}
			u.Credentials = append([]model.Credential{}, u.Credentials...)
			u.Credentials = append(u.Credentials, model.Credential{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"birthdate"}}}})
		}
	}
}

func holdOf(t *testing.T, repo repository.Repository, id, certID string) model.CertificateHistoryEntry {
	t.Helper()
	w, err := repo.GetWRP(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range w.Certificates {
		if c.ID == certID {
			return c
		}
	}
	t.Fatalf("certificate %s not found", certID)
	return model.CertificateHistoryEntry{}
}

// A change that touches only the use whose certificate is withdrawn issues nothing, but lifting
// the measure would issue its content: the change is held for an operator, and nothing of it
// reaches the register.
func TestMeasure_ChangeOfTheWithdrawnUseItselfIsHeld(t *testing.T) {
	svc, repo, id, _, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	if err := autoApply(t, svc, repo, "req-edit-held", id, editHeldUse); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("a change of the withdrawn use must be held for an operator, got %v", err)
	}
	reg, _ := repo.GetWRP(id)
	for _, u := range reg.Services[0].IntendedUses {
		if u.IntendedUseID == "shared-use" && strings.Contains(u.Purpose[0].Value, "CHANGED") {
			t.Fatal("the held change reached the register")
		}
	}
}

// The operator who accepts the held change confirms it as a changed use; the withdrawn certificate
// stays withdrawn, and the lift then shows and signs the new content.
func TestMeasure_ConfirmedChangeOfTheWithdrawnUseThenLiftSignsWhatWasShown(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	if err := update(t, svc, repo, "req-unconfirmed", id, model.ReqTypeUpdateTransparency, editHeldUse); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("an acceptance without the confirmation is refused, got %v", err)
	}
	if err := updateConfirming(t, svc, repo, "req-confirmed", id, model.ReqTypeUpdateTransparency, editHeldUse); err != nil {
		t.Fatalf("the confirmed change: %v", err)
	}
	if !holdOf(t, repo, id, withdrawn).OperatorHold {
		t.Fatal("the measure must stay after the confirmed change")
	}
	for _, c := range validWRPRCs(t, repo, id) {
		if c.IUseID == "shared-use" {
			t.Fatal("a certificate was issued for the withdrawn use by the change")
		}
	}
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if p.SameAsWithdrawn || p.NothingToSign || len(p.Targets) != 1 {
		t.Fatalf("the preview must say that the content differs from the withdrawn certificate: %+v", p)
	}
	changed := map[string]bool{}
	for _, f := range p.Targets[0].Fields {
		if f.Changed {
			changed[f.Key] = true
		}
	}
	if !changed["purpose"] || !changed["attributes"] || changed["entitlements"] {
		t.Fatalf("the purpose and the attributes differ, the entitlements do not: %v", changed)
	}
	if err := svc.LiftCertificateHold(id, withdrawn, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatal(err)
	}
}

// Three steps: a harmless use, a measure on the first one, an edit of the first
// one. The edit is held, and lifting the measure signs the content of the withdrawn certificate.
func TestMeasure_LiftAfterAHeldEditSignsTheWithdrawnContent(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	if err := autoApply(t, svc, repo, "req-edit-held", id, editHeldUse); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("held, got %v", err)
	}
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if !p.SameAsWithdrawn {
		t.Fatalf("the content to sign is the one of the withdrawn certificate and the page must say so: %+v", p)
	}
	if err := svc.LiftCertificateHold(id, withdrawn, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatal(err)
	}
	for _, c := range validWRPRCs(t, repo, id) {
		if c.IUseID == "shared-use" && c.ContentDigest == "" {
			t.Fatal("the new certificate has no recorded digest")
		}
	}
}

// The lift is bound to the content shown: a change made between the page and the lift is refused with
// nothing issued and the measure kept; the unchanged lift works.
func TestMeasure_LiftWithAStaleDigestIsRefused(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	// A change made after the page was built, by an operator's confirmed acceptance.
	if err := updateConfirming(t, svc, repo, "req-between", id, model.ReqTypeUpdateTransparency, editHeldUse); err != nil {
		t.Fatal(err)
	}
	before := validCertIDs(t, repo, id)
	if err := svc.LiftCertificateHold(id, withdrawn, "reviewed", "operator1", p.Digest); !errors.Is(err, issuance.ErrLiftContentChanged) {
		t.Fatalf("a lift for a content that is not the one to sign must be refused, got %v", err)
	}
	if !holdOf(t, repo, id, withdrawn).OperatorHold {
		t.Fatal("the measure was lifted by a refused lift")
	}
	if got := validCertIDs(t, repo, id); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("a certificate was issued by a refused lift: %v (was %v)", got, before)
	}
	if err := svc.LiftCertificateHold(id, withdrawn, "reviewed", "operator1", ""); !errors.Is(err, issuance.ErrLiftDigestRequired) {
		t.Fatalf("a lift without a digest must be refused, got %v", err)
	}
	if err := liftHold(t, svc, id, withdrawn, "reviewed"); err != nil {
		t.Fatalf("a lift with the digest of the current content works: %v", err)
	}
}

// A use removed while its certificate is withdrawn removes content and issues nothing: it is allowed.
// Declared again, with any content, it is held; the lift of the measure in the meantime issues nothing.
func TestMeasure_RemovedUseIsAllowedAndReturnsHeld(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	remove := func(w *model.WalletRelyingParty) {
		var kept []model.IntendedUse
		for _, u := range w.Services[0].IntendedUses {
			if u.IntendedUseID != "shared-use" {
				kept = append(kept, u)
			}
		}
		w.Services[0].IntendedUses = kept
	}
	if err := autoApply(t, svc, repo, "req-remove", id, remove); err != nil {
		t.Fatalf("removing the withdrawn use issues nothing and is applied: %v", err)
	}
	// The same use again, with other content, in a second change.
	readd := func(w *model.WalletRelyingParty) {
		u := w.Services[0].IntendedUses[0]
		u.IntendedUseID = "shared-use"
		u.Purpose = []model.LanguageString{{Lang: "en", Value: "BACK WITH OTHER CONTENT"}}
		w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
	}
	if err := autoApply(t, svc, repo, "req-readd", id, readd); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("the use declared again must be held, got %v", err)
	}
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if !p.NothingToSign {
		t.Fatalf("with the use removed, lifting issues nothing and says so: %+v", p)
	}
	if err := svc.LiftCertificateHold(id, withdrawn, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatal(err)
	}
	for _, c := range validWRPRCs(t, repo, id) {
		if c.IUseID == "shared-use" {
			t.Fatal("a certificate was issued for a use that is not in the record")
		}
	}
}

// A use made inactive, edited while inactive and made active again in a later change is held: the
// content a lift would sign was never reviewed.
func TestMeasure_InactiveUseEditedThenReactivatedIsHeld(t *testing.T) {
	svc, repo, id, _, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	setStatus := func(status string, edit bool) func(*model.WalletRelyingParty) {
		return func(w *model.WalletRelyingParty) {
			for i := range w.Services[0].IntendedUses {
				u := &w.Services[0].IntendedUses[i]
				if u.IntendedUseID == "shared-use" {
					u.Status = status
					if edit {
						u.Purpose = []model.LanguageString{{Lang: "en", Value: "EDITED WHILE INACTIVE"}}
					}
				}
			}
		}
	}
	if err := autoApply(t, svc, repo, "req-inactive", id, setStatus("INACTIVE", false)); err != nil {
		t.Fatalf("deactivating the withdrawn use issues nothing: %v", err)
	}
	if err := autoApply(t, svc, repo, "req-edit-inactive", id, setStatus("INACTIVE", true)); err != nil {
		t.Fatalf("editing an inactive use issues nothing: %v", err)
	}
	if err := autoApply(t, svc, repo, "req-reactivate", id, setStatus("ACTIVE", false)); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("reactivating the use must be held, got %v", err)
	}
}

// A change of a field of the service or of the organisation that every certificate carries alters
// the content of the withdrawn use as well: it is held even when the withdrawn use is the only
// thing it would touch.
func TestMeasure_ServiceAndOrganisationFieldsOfTheWithdrawnUseAreHeld(t *testing.T) {
	svc, repo, id, _, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	// Only the service description changes: the other use also changes, so this is held anyway; the
	// point of the test is the second change below, made on a record where the other use is gone.
	if err := autoApply(t, svc, repo, "req-service", id, func(w *model.WalletRelyingParty) {
		w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Another description"}}
	}); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("a change of the service description must be held, got %v", err)
	}
	if err := autoApply(t, svc, repo, "req-org", id, func(w *model.WalletRelyingParty) {
		w.URL = "https://changed.example"
	}); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("a change of the organisation fields must be held, got %v", err)
	}
}

// An organisation whose only use is the withdrawn one: a change of the service description issues
// nothing, and is held all the same.
func TestMeasure_ServiceChangeWhenEveryCertificateIsWithdrawnIsHeld(t *testing.T) {
	svc, repo, id, _, cleanup := registerWithRevokedUse(t)
	defer cleanup()
	if err := autoApply(t, svc, repo, "req-service", id, func(w *model.WalletRelyingParty) {
		w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "Another description"}}
	}); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("a change of the service description must be held, got %v", err)
	}
}

// Without a measure nothing changes: the same edit is applied without review.
func TestNoMeasure_EditOfAUseIsStillApplied(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	if err := autoApply(t, svc, repo, "req-edit", wrp.Identifier, editHeldUse); err != nil {
		t.Fatalf("without a measure the edit is applied: %v", err)
	}
}

// A certificate withdrawn before digests were recorded: the lift still shows the content and is
// bound to the digest computed for the page.
func TestMeasure_LegacyCertificateWithoutDigestLiftIsBoundToThePageDigest(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	reg, _ := repo.GetWRP(id)
	for i := range reg.Certificates {
		if reg.Certificates[i].ID == withdrawn {
			reg.Certificates[i].ContentDigest = ""
			reg.Certificates[i].ContentDigestVersion = 0
		}
	}
	if err := repo.SaveWRP(reg); err != nil {
		t.Fatal(err)
	}
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Targets) != 1 || len(p.Targets[0].Fields) == 0 || p.Digest == "" {
		t.Fatalf("the content to sign is shown: %+v", p)
	}
	if !p.SameAsWithdrawn || !p.WithdrawnShown {
		t.Fatalf("the stored token of the withdrawn certificate shows that nothing differs: %+v", p)
	}
	if err := updateConfirming(t, svc, repo, "req-between", id, model.ReqTypeUpdateTransparency, editHeldUse); err != nil {
		t.Fatal(err)
	}
	if err := svc.LiftCertificateHold(id, withdrawn, "reviewed", "operator1", p.Digest); !errors.Is(err, issuance.ErrLiftContentChanged) {
		t.Fatalf("a legacy lift is bound to the digest of the page, got %v", err)
	}
}
