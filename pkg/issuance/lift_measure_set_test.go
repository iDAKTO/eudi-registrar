// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/repository"
)

// twoIntermediaries registers an organisation whose one use is certified through two intermediaries
// and returns the identifiers of its two registration certificates.
func twoIntermediaries(t *testing.T) (*issuance.Service, repository.Repository, string, [2]string, func()) {
	t.Helper()
	svc, repo, _, _, dir := setupTestEnvironment(t)
	ids := registerIntermediaries(t, svc, repo, "000000208", "000000216")
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.UsesIntermediaries = ids
	register(t, svc, repo, "req-create", wrp)
	valid := validWRPRCs(t, repo, wrp.Identifier)
	if len(valid) != 2 {
		t.Fatalf("one certificate per intermediary expected, got %d", len(valid))
	}
	return svc, repo, wrp.Identifier, [2]string{valid[0].ID, valid[1].ID}, func() { os.RemoveAll(dir) }
}

// A lift clears the measures that the page lists and nothing else. Another operator withdraws the
// certificate of the same use through the other intermediary after the page was drawn: the lift of the
// first operator, with the digest of the page, is refused, so that the second operator's decision and
// reason are not undone by someone who did not see them. The page drawn again lists both measures, and
// the lift with its digest clears both.
func TestLift_AMeasureTakenAfterThePageWasDrawnIsNotCleared(t *testing.T) {
	svc, repo, id, certs, cleanup := twoIntermediaries(t)
	defer cleanup()
	if err := svc.RevokeCertificateWithReason(id, certs[0], "cessationOfOperation", "first operator", "operatorA"); err != nil {
		t.Fatal(err)
	}
	page, err := svc.PreviewCertificateHoldLift(id, certs[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(page.HeldThrough) != 0 {
		t.Fatalf("the use is withheld through one intermediary when the page is drawn: %v", page.HeldThrough)
	}

	if err := svc.RevokeCertificateWithReason(id, certs[1], "keyCompromise", "second operator: key stolen", "operatorC"); err != nil {
		t.Fatal(err)
	}
	err = svc.LiftCertificateHold(id, certs[0], "reviewed", "operatorA", page.Digest)
	if !errors.Is(err, issuance.ErrLiftContentChanged) {
		t.Fatalf("a measure taken after the page was drawn: the lift with the digest of that page must be refused with ErrLiftContentChanged, got %v", err)
	}
	if held := issuance.OperatorHolds(mustGet(t, repo, id)); len(held) != 2 {
		t.Errorf("both measures stay, %d found", len(held))
	}
	if len(validWRPRCs(t, repo, id)) != 0 {
		t.Error("a refused lift issues nothing")
	}
	if rows := liftRows(t, repo, id); len(rows) != 0 {
		t.Errorf("a refused lift writes no row, got %d", len(rows))
	}

	again, err := svc.PreviewCertificateHoldLift(id, certs[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(again.HeldThrough) != 2 || again.Digest == page.Digest {
		t.Fatalf("the page drawn again lists both measures with a digest of its own: %v, digest changed %v", again.HeldThrough, again.Digest != page.Digest)
	}
	if err := svc.LiftCertificateHold(id, certs[0], "reviewed both", "operatorA", again.Digest); err != nil {
		t.Fatalf("the lift on the page that lists both measures: %v", err)
	}
	if held := issuance.OperatorHolds(mustGet(t, repo, id)); len(held) != 0 {
		t.Errorf("no measure is left, %d found", len(held))
	}
	if len(validWRPRCs(t, repo, id)) != 2 {
		t.Errorf("both certificates are issued, %d valid", len(validWRPRCs(t, repo, id)))
	}
}

// The measures that a lift clears are part of what the operator approves also on the path where the
// record is written: a measure that appears between the check and the write is not cleared.
func TestLift_AMeasureTakenBetweenTheCheckAndTheWriteIsNotCleared(t *testing.T) {
	_, inner, loader, cfg, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	hr := &hookedRepo{Repository: inner}
	svc, err := issuance.NewService(hr, loader, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	ids := registerIntermediaries(t, svc, hr, "000000208", "000000216")
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.UsesIntermediaries = ids
	register(t, svc, hr, "req-create", wrp)
	valid := validWRPRCs(t, hr, wrp.Identifier)
	if err := svc.RevokeCertificateWithReason(wrp.Identifier, valid[0].ID, "cessationOfOperation", "first operator", "operatorA"); err != nil {
		t.Fatal(err)
	}
	page, err := svc.PreviewCertificateHoldLift(wrp.Identifier, valid[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	// Another replica records a measure on the other certificate after the check of the lift.
	start := hr.calls[wrp.Identifier]
	hr.beforeGetWRP = func(id string, call int) {
		if id != wrp.Identifier || call != start+2 {
			return
		}
		cur, err := hr.Repository.GetWRP(id)
		if err != nil {
			t.Error(err)
			return
		}
		c := cur.Clone()
		for i := range c.Certificates {
			if c.Certificates[i].ID == valid[1].ID {
				c.Certificates[i].Status = "REVOKED"
				c.Certificates[i].OperatorHold = true
				c.Certificates[i].RevocationReasonCode = "keyCompromise"
				c.Certificates[i].RevocationReason = "second operator: key stolen"
			}
		}
		if err := hr.Repository.SaveWRP(c); err != nil {
			t.Error(err)
		}
	}
	err = svc.LiftCertificateHold(wrp.Identifier, valid[0].ID, "reviewed", "operatorA", page.Digest)
	hr.beforeGetWRP = nil
	if !errors.Is(err, issuance.ErrLiftContentChanged) {
		t.Fatalf("a measure that landed after the check: want ErrLiftContentChanged, got %v", err)
	}
	if held := issuance.OperatorHolds(mustGet(t, hr, wrp.Identifier)); len(held) != 2 {
		t.Errorf("both measures stay, %d found", len(held))
	}
}
