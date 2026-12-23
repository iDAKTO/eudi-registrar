// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
)

// removeSharedUse takes the use "shared-use" out of the record, as a change applied without review
// does: nothing is issued for it, so lifting the measure on it issues nothing.
func removeSharedUse(w *model.WalletRelyingParty) {
	var kept []model.IntendedUse
	for _, u := range w.Services[0].IntendedUses {
		if u.IntendedUseID != "shared-use" {
			kept = append(kept, u)
		}
	}
	w.Services[0].IntendedUses = kept
}

// A lift that issues nothing (the use left the record) is bound to the digest of the page too: a wrong
// digest is refused, and the measure stays. Only the first check of the digest covers this path.
func TestLift_WrongDigestOnAMeasureWhoseUseLeftTheRecordIsRefused(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	if err := autoApply(t, svc, repo, "req-remove", id, removeSharedUse); err != nil {
		t.Fatalf("removing the withdrawn use issues nothing and is applied: %v", err)
	}
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if !p.NothingToSign {
		t.Fatalf("with the use removed, lifting issues nothing and the page says so: %+v", p)
	}
	for name, digest := range map[string]string{"another digest": "not-the-digest-of-the-page", "the digest of a page that shows a certificate": "x" + p.Digest} {
		if err := svc.LiftCertificateHold(id, withdrawn, "reviewed", "operator1", digest); !errors.Is(err, issuance.ErrLiftContentChanged) {
			t.Errorf("%s: want ErrLiftContentChanged, got %v", name, err)
		}
	}
	if !holdOf(t, repo, id, withdrawn).OperatorHold {
		t.Error("a lift with a wrong digest cleared the measure")
	}
	if rows := liftRows(t, repo, id); len(rows) != 0 {
		t.Errorf("a refused lift writes no row, got %d", len(rows))
	}
	if err := svc.LiftCertificateHold(id, withdrawn, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatalf("the lift with the digest of the page: %v", err)
	}
	if holdOf(t, repo, id, withdrawn).OperatorHold {
		t.Error("the measure must be cleared by the lift with the digest of the page")
	}
}

// A lift that issues nothing clears every measure that the page lists: the use is withheld through two
// intermediaries, left the record, and one lift clears both, with a row for each.
func TestLift_NothingToSignClearsEveryMeasureOfTheUse(t *testing.T) {
	svc, repo, id, certs, cleanup := twoIntermediaries(t)
	defer cleanup()
	if err := autoApply(t, svc, repo, "req-other", id, func(w *model.WalletRelyingParty) {
		u := w.Services[0].IntendedUses[0]
		u.IntendedUseID = "use-b"
		useBContent(&u)
		w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
	}); err != nil {
		t.Fatalf("a second use is applied before any measure: %v", err)
	}
	for _, c := range certs {
		if err := svc.RevokeCertificateWithReason(id, c, "cessationOfOperation", "withdrawn by the test", "operator1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := autoApply(t, svc, repo, "req-remove", id, removeSharedUse); err != nil {
		t.Fatalf("removing the withdrawn use issues nothing and is applied: %v", err)
	}
	p, err := svc.PreviewCertificateHoldLift(id, certs[0])
	if err != nil {
		t.Fatal(err)
	}
	if !p.NothingToSign || len(p.HeldThrough) != 2 {
		t.Fatalf("the page says that nothing is signed and that both measures are cleared: %+v", p)
	}
	if err := svc.LiftCertificateHold(id, certs[0], "reviewed", "operator1", p.Digest); err != nil {
		t.Fatal(err)
	}
	for _, c := range certs {
		if holdOf(t, repo, id, c).OperatorHold {
			t.Errorf("the measure on %s is still there after a lift that the page said clears both", c)
		}
	}
	if rows := liftRows(t, repo, id); len(rows) != 2 {
		t.Errorf("one row for each measure cleared, got %d", len(rows))
	}
}

// A lift issues the certificate of the use it lifts and no other: a use that has no certificate (it
// came with the record, nobody reviewed it) stays without one, whatever else is under a measure.
// The lift is the consent of the operator for the content of the page, not for the other uses.
func TestLift_ConfirmsTheLiftedUseOnly(t *testing.T) {
	svc, repo, id, withdrawnA, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	// The other use is withdrawn too: two measures stand.
	var withdrawnB string
	for _, c := range validWRPRCs(t, repo, id) {
		if c.IUseID == "use-b" {
			withdrawnB = c.ID
		}
	}
	if err := svc.RevokeCertificateWithReason(id, withdrawnB, "cessationOfOperation", "second use", "operator1"); err != nil {
		t.Fatal(err)
	}
	// A third use is in the record and has no certificate.
	cur := mustGet(t, repo, id).Clone()
	third := cur.Services[0].IntendedUses[0]
	third.IntendedUseID = "use-c"
	third.Purpose = []model.LanguageString{{Lang: "en", Value: "A use that nobody reviewed"}}
	cur.Services[0].IntendedUses = append(cur.Services[0].IntendedUses, third)
	if err := repo.SaveWRP(cur); err != nil {
		t.Fatal(err)
	}

	p, err := svc.PreviewCertificateHoldLift(id, withdrawnA)
	if err != nil {
		t.Fatal(err)
	}
	_ = svc.LiftCertificateHold(id, withdrawnA, "reviewed", "operator1", p.Digest)
	for _, c := range validWRPRCs(t, repo, id) {
		if c.IUseID == "use-c" {
			t.Errorf("the lift of one use issued a certificate for a use nobody reviewed: %s", c.ID)
		}
	}
}

// One use identifier under two services is two uses: the measure on the certificate of the use under
// one service is lifted without touching the measure on the same identifier under the other, and
// nothing is issued for the other.
func TestLift_ClearsTheMeasuresOfItsServiceAndUseOnly(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	second := wrp.Services[0]
	second.ServiceIdentifier = "srv-02"
	second.DNSNames = append([]string{}, wrp.Services[0].DNSNames...)
	second.IntendedUses = append([]model.IntendedUse{}, wrp.Services[0].IntendedUses...)
	wrp.Services = append(wrp.Services, second)
	register(t, svc, repo, "req-create", wrp)
	var first, other string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		switch c.ServiceID {
		case "srv-01":
			first = c.ID
		case "srv-02":
			other = c.ID
		}
	}
	if first == "" || other == "" {
		t.Fatalf("one certificate per service expected: %q, %q", first, other)
	}
	for _, c := range []string{first, other} {
		if err := svc.RevokeCertificateWithReason(wrp.Identifier, c, "cessationOfOperation", "withdrawn by the test", "operator1"); err != nil {
			t.Fatal(err)
		}
	}
	p, err := svc.PreviewCertificateHoldLift(wrp.Identifier, first)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.HeldThrough) != 0 {
		t.Errorf("the measure on the same identifier under another service is not part of this lift: %v", p.HeldThrough)
	}
	if err := svc.LiftCertificateHold(wrp.Identifier, first, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatal(err)
	}
	if holdOf(t, repo, wrp.Identifier, first).OperatorHold {
		t.Error("the measure that was lifted is still there")
	}
	if !holdOf(t, repo, wrp.Identifier, other).OperatorHold {
		t.Error("the lift cleared the measure on the same use identifier under another service")
	}
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.ServiceID == "srv-02" {
			t.Errorf("a certificate was issued for the use under the other service: %s", c.ID)
		}
	}
	if rows := liftRows(t, repo, wrp.Identifier); len(rows) != 1 {
		t.Errorf("one row for the one measure cleared, got %d", len(rows))
	}
}
