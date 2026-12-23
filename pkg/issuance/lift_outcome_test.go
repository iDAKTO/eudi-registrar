// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// expireStoredAccessCertificate ends the validity of the stored access certificate in the past, as
// happens when its year is over and nothing renews it in the background.
func expireStoredAccessCertificate(t *testing.T, repo repository.Repository, id string) {
	t.Helper()
	cur, err := repo.GetWRP(id)
	if err != nil {
		t.Fatal(err)
	}
	c := cur.Clone()
	for i := range c.Certificates {
		if c.Certificates[i].Type == "WRPAC" && c.Certificates[i].Status == "VALID" {
			c.Certificates[i].ExpiresAt = time.Now().Add(-time.Hour)
		}
	}
	if err := repo.SaveWRP(c); err != nil {
		t.Fatal(err)
	}
}

func liftRows(t *testing.T, repo repository.Repository, id string) []*model.AuditEntry {
	t.Helper()
	rows, err := repo.ListAudit(repository.AuditFilter{Action: "CERTIFICATE_HOLD_LIFTED"})
	if err != nil {
		t.Fatal(err)
	}
	var out []*model.AuditEntry
	for _, r := range rows {
		if r.Details["wrpId"] == id {
			out = append(out, r)
		}
	}
	return out
}

// A lift while the organisation has no valid access certificate cannot sign anything: it is refused,
// the measure stays, and the next change of the declarant is still held for an operator. The page
// says so before the operator tries.
func TestLift_WithoutAValidAccessCertificateIsRefusedAndTheMeasureStays(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	expireStoredAccessCertificate(t, repo, id)

	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if p.Blocked != issuance.BlockedNoAccessCertificate {
		t.Errorf("the page must say that the lift cannot be done without an access certificate, Blocked = %q", p.Blocked)
	}
	if _, err := svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest); !errors.Is(err, issuance.ErrLiftNeedsAccessCertificate) {
		t.Fatalf("the lift must be refused, got %v", err)
	}
	if !holdOf(t, repo, id, withdrawn).OperatorHold {
		t.Error("the measure was cleared by a lift that issued nothing")
	}
	if rows := liftRows(t, repo, id); len(rows) != 0 {
		t.Errorf("a refused lift writes no CERTIFICATE_HOLD_LIFTED row, got %d", len(rows))
	}
	// The measure still does its work: the declarant's next change of the use is held.
	if err := autoApply(t, svc, repo, "req-after-refused-lift", id, editHeldUse); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("a change of the withheld use must still be held, got %v", err)
	}
}

// A lift whose issuing fails leaves nothing half done: the measure stays, no row says it was lifted,
// and when the signer works again the same lift goes through.
func TestLift_WhenIssuingFailsTheMeasureStaysAndTheLiftCanBeDoneAgain(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	failing := &failingNthIssuer{Issuer: svc.Issuer(), failOn: 1}
	svc.SetIssuer(failing)
	_, err = svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest)
	if !errors.Is(err, issuance.ErrLiftNotIssued) {
		t.Fatalf("a lift that cannot issue is refused with ErrLiftNotIssued, got %v", err)
	}
	if !holdOf(t, repo, id, withdrawn).OperatorHold {
		t.Error("the measure was cleared although nothing was issued")
	}
	if rows := liftRows(t, repo, id); len(rows) != 0 {
		t.Errorf("no CERTIFICATE_HOLD_LIFTED row for a lift that did not happen, got %d", len(rows))
	}
	if err := autoApply(t, svc, repo, "req-after-failed-lift", id, editHeldUse); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("a change of the withheld use must still be held, got %v", err)
	}

	svc.SetIssuer(failing.Issuer)
	out, err := svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest)
	if err != nil {
		t.Fatalf("the lift goes through when the signer works: %v", err)
	}
	if len(out.Issued) != 1 {
		t.Fatalf("the lift issued one certificate, got %v", out.Issued)
	}
	if holdOf(t, repo, id, withdrawn).OperatorHold {
		t.Error("the measure must be cleared after the lift that issued")
	}
}

// A lift while the organisation is suspended is refused: the certificate would be signed when the
// suspension ends, on content the operator did not see. The measure on an access certificate is
// lifted even then (the resumption is refused while it stands).
func TestLift_WhileSuspendedIsRefusedForARegistrationCertificate(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RevokeAllForWRPThen(id, "suspended by the test", "operator1", func() error {
		cur, err := repo.GetWRP(id)
		if err != nil {
			return err
		}
		c := cur.Clone()
		c.Status = model.WRPStatusSuspended
		for i := range c.Services {
			c.Services[i].Status = model.WRPStatusSuspended
		}
		return repo.SaveWRP(c)
	}); err != nil {
		t.Fatal(err)
	}
	if pv, err := svc.PreviewCertificateHoldLift(id, withdrawn); err != nil || pv.Blocked != issuance.BlockedNotRegistered {
		t.Errorf("the page says the lift waits for the end of the suspension: %+v %v", pv, err)
	}
	if _, err := svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest); !errors.Is(err, issuance.ErrLiftNotRegistered) {
		t.Fatalf("the lift is refused while suspended, got %v", err)
	}
	if !holdOf(t, repo, id, withdrawn).OperatorHold {
		t.Error("the measure was cleared while the organisation is suspended")
	}
	// After the suspension the lift is possible, on what is then shown.
	if err := svc.ResumeWRPAndIssueNewCertificates(id, "operator1"); err != nil {
		t.Fatalf("resumption: %v", err)
	}
	for _, c := range validWRPRCs(t, repo, id) {
		if c.IUseID == "shared-use" {
			t.Fatal("the resumption issued the certificate that is under a measure")
		}
	}
	p, err = svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest); err != nil {
		t.Fatalf("the lift after the suspension: %v", err)
	}
}

// The audit row of a lift keeps what the operator approved (the digest), what the lift issued (the
// identifier of the certificate), and the role of the person who lifted: an administrator lifts a
// measure too.
func TestLift_AuditRowRecordsTheApprovedDigestTheIssuedCertificateAndTheRole(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "admin1", model.RoleAdmin, p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Issued) != 1 {
		t.Fatalf("one certificate issued, got %v", out.Issued)
	}
	rows := liftRows(t, repo, id)
	if len(rows) != 1 {
		t.Fatalf("one CERTIFICATE_HOLD_LIFTED row, got %d", len(rows))
	}
	r := rows[0]
	if r.Details["contentDigest"] != p.Digest {
		t.Errorf("the row must keep the digest the operator approved: %q, want %q", r.Details["contentDigest"], p.Digest)
	}
	if r.Details["issuedCertificateIds"] != out.Issued[0] {
		t.Errorf("the row must keep the identifier of the certificate issued: %q, want %q", r.Details["issuedCertificateIds"], out.Issued[0])
	}
	if r.Role != model.RoleAdmin || r.Actor != "admin1" {
		t.Errorf("the row must keep who lifted and with which role: %s %s", r.Actor, r.Role)
	}
	issueRows, _ := repo.ListAudit(repository.AuditFilter{Action: "ISSUE_AFTER_HOLD_LIFTED", TargetID: id})
	if len(issueRows) != 1 || issueRows[0].Role != model.RoleAdmin {
		t.Errorf("the issuing row of a lift by an administrator carries the administrator's role: %+v", issueRows)
	}
}

// With two intermediaries, a measure on the certificate through one of them does not make the
// renewal revoke the certificate through the other: it stays valid, the renewal is left to an
// operator and recorded, like any renewal that is held.
func TestMeasure_RenewalKeepsTheSiblingCertificateThroughAnotherIntermediary(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	ids := registerIntermediaries(t, svc, repo, "000000208", "000000216")
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.UsesIntermediaries = ids
	register(t, svc, repo, "req-create", wrp)
	var withdrawn, sibling string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IntermediaryID == ids[0] {
			withdrawn = c.ID
		} else {
			sibling = c.ID
		}
	}
	if withdrawn == "" || sibling == "" {
		t.Fatalf("one certificate per intermediary expected")
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn, "abuse", "operator1"); err != nil {
		t.Fatal(err)
	}
	svc.SetClock(func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	if _, err := svc.RenewRegistrationCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := holdOf(t, repo, wrp.Identifier, sibling); c.Status != "VALID" {
		t.Errorf("the certificate through the other intermediary was revoked (status %s): nobody withdrew it", c.Status)
	}
	rows, _ := repo.ListAudit(repository.AuditFilter{Action: issuance.AuditRenewalHeld, TargetID: wrp.Identifier})
	if len(rows) != 1 || rows[0].Details["certificateId"] != sibling {
		t.Errorf("the renewal left to an operator is recorded once, for the sibling: %+v", rows)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 1 {
		t.Errorf("only the sibling is valid, got %d valid certificates", n)
	}
	// Lifting the measure issues the withdrawn one again; the sibling is not touched by it.
	p, err := svc.PreviewCertificateHoldLift(wrp.Identifier, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.LiftCertificateHoldOutcome(wrp.Identifier, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest); err != nil {
		t.Fatalf("the lift: %v", err)
	}
	if !strings.Contains(strings.Join(validCertIDs(t, repo, wrp.Identifier), ","), sibling) {
		t.Error("the lift revoked the sibling certificate")
	}
}

// With the file store, an instance that started before the renewal job ran on another instance does
// not publish the positions that the job revoked as valid again when it revokes certificates of
// another organisation: a published revocation is never undone.
func TestStatusList_AnInstanceStartedBeforeTheRenewalKeepsThePositionsTheRenewalRevoked(t *testing.T) {
	svcA, firstRepo, loader, cfg, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	repo := firstRepo
	renewed := regressionWRP("000000109", "Renewed Org", false, "auth.renewed.example")
	other := regressionWRP("000000117", "Other Org", false, "auth.other.example")
	register(t, svcA, repo, "req-renewed", renewed)
	register(t, svcA, repo, "req-other", other)
	oldCerts := validWRPRCs(t, repo, renewed.Identifier)
	if len(oldCerts) != 1 {
		t.Fatalf("one certificate to be renewed, got %d", len(oldCerts))
	}
	oldIdx := storedIndex(t, repo, renewed.Identifier, oldCerts[0].ID)

	// Two instances that start now, after the certificates were issued (a restart of the file store:
	// they did not save the tokens), over the same store.
	repo, err := repository.NewFileRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	svcA, err = issuance.NewServiceWithClock(repo, loader, cfg, dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	svcB, err := issuance.NewServiceWithClock(repo, loader, cfg, dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	later := func() time.Time { return time.Now().Add(340 * 24 * time.Hour) }
	svcA.SetClock(later)
	if n, err := svcA.RenewRegistrationCertificates(context.Background()); err != nil || n != 2 {
		t.Fatalf("renewal on the first instance: %d %v", n, err)
	}
	revoked := func() map[int]bool {
		rec, err := repo.GetStatusList("wrprc")
		if err != nil {
			t.Fatal(err)
		}
		idx, err := crypto.ExtractRevokedIndicesFromStatusListJWT(rec.CurrentJWT)
		if err != nil {
			t.Fatal(err)
		}
		m := map[int]bool{}
		for _, i := range idx {
			m[i] = true
		}
		return m
	}
	if !revoked()[oldIdx] {
		t.Fatalf("the renewal published position %d as revoked", oldIdx)
	}

	svcB.SetClock(later)
	if err := svcB.RevokeAllForWRP(other.Identifier, "cancelled by the test", "operator1"); err != nil {
		t.Fatal(err)
	}
	if !revoked()[oldIdx] {
		t.Errorf("position %d, revoked by the renewal, is published as valid again by the instance that started before it", oldIdx)
	}
}

// The refusal is not a dead end: an ordinary change of the organisation that touches no certificate
// content issues the new access certificate, and the lift then goes through.
func TestLift_AfterANewAccessCertificateWasIssuedTheLiftGoesThrough(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	expireStoredAccessCertificate(t, repo, id)
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest); !errors.Is(err, issuance.ErrLiftNeedsAccessCertificate) {
		t.Fatalf("refused while the access certificate is expired, got %v", err)
	}
	if err := autoApply(t, svc, repo, "req-contact", id, func(w *model.WalletRelyingParty) {
		w.Contact = &model.ElectronicAddress{Email: "other-contact@example.org"}
	}); err != nil {
		t.Fatalf("an ordinary change: %v", err)
	}
	p, err = svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	if p.Blocked != "" {
		t.Fatalf("the page offers the lift again: Blocked = %q", p.Blocked)
	}
	out, err := svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest)
	if err != nil || len(out.Issued) != 1 {
		t.Fatalf("the lift goes through: %v %v", out, err)
	}
}
