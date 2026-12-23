// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// addUseAutoApplied files and applies, as the registrar does for a transparency change, a request
// that adds an intended use to the first service. The request carries its base, as every request
// built by the workflow does.
func addUseAutoApplied(t *testing.T, svc *issuance.Service, repo repository.Repository, reqID, wrpID, useID string) error {
	t.Helper()
	reg, err := repo.GetWRP(wrpID)
	if err != nil {
		t.Fatal(err)
	}
	prop := *reg
	prop.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
	prop.Services[0].IntendedUses = append([]model.IntendedUse{}, reg.Services[0].IntendedUses...)
	u := reg.Services[0].IntendedUses[0]
	u.IntendedUseID = useID
	prop.Services[0].IntendedUses = append(prop.Services[0].IntendedUses, u)
	req := regressionRequest(t, repo, reqID, prop)
	req.Type = model.ReqTypeUpdateTransparency
	req.SetBase(reg)
	req.Decision = &model.Decision{DecidedBy: "system", Outcome: "ACCEPTED", DecidedAt: time.Now()}
	return svc.ApplyAcceptedRequest(req, "declarant1")
}

func validUseIDs(t *testing.T, repo repository.Repository, wrpID string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, c := range validWRPRCs(t, repo, wrpID) {
		out[c.IUseID] = true
	}
	return out
}

func entryByID(t *testing.T, repo repository.Repository, wrpID, id string) model.CertificateHistoryEntry {
	t.Helper()
	wrp, err := repo.GetWRP(wrpID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range wrp.Certificates {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("certificate %s not found", id)
	return model.CertificateHistoryEntry{}
}

// A registration certificate that an operator revoked is not issued again by a later
// change of the organisation, whatever the change is, until an operator lifts the measure.
func TestOperatorRevokedWRPRC_IsNotIssuedAgainUntilTheMeasureIsLifted(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	revoked := validWRPRCs(t, repo, wrp.Identifier)
	if len(revoked) != 1 {
		t.Fatalf("want 1 certificate, got %d", len(revoked))
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, revoked[0].ID, "abuse of the intended use", "operator1"); err != nil {
		t.Fatal(err)
	}
	if !entryByID(t, repo, wrp.Identifier, revoked[0].ID).OperatorHold {
		t.Fatal("the revocation by an operator must be recorded on the certificate")
	}

	// A new intended use on that service is not issued without review (see
	// TestNewUseUnderOperatorMeasure_IsHeldForReview); an operator's decision issues it.
	if err := updateConfirming(t, svc, repo, "req-second-use", wrp.Identifier, model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		u := w.Services[0].IntendedUses[0]
		u.IntendedUseID = "second-use"
		w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
	}); err != nil {
		t.Fatal(err)
	}
	got := validUseIDs(t, repo, wrp.Identifier)
	if got["shared-use"] {
		t.Error("the certificate that an operator revoked was issued again without review")
	}
	if !got["second-use"] {
		t.Error("the new intended use must get its certificate: the measure concerns one certificate only")
	}

	// A change that reissues every certificate does not bring it back either. It changes the content
	// of the certificate of the other use, so an operator confirms it.
	if err := updateConfirming(t, svc, repo, "req-rename", wrp.Identifier, model.ReqTypeUpdateTransparency, func(w *model.WalletRelyingParty) {
		w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "A new description"}}
	}); err != nil {
		t.Fatal(err)
	}
	if validUseIDs(t, repo, wrp.Identifier)["shared-use"] {
		t.Error("the certificate came back with a change of the service description")
	}

	// Lifting the measure issues the certificate again, and writes an audit row.
	if err := liftHold(t, svc, wrp.Identifier, revoked[0].ID, "the abuse stopped"); err != nil {
		t.Fatal(err)
	}
	if !validUseIDs(t, repo, wrp.Identifier)["shared-use"] {
		t.Error("the certificate must be issued once the measure is lifted")
	}
	if entryByID(t, repo, wrp.Identifier, revoked[0].ID).OperatorHold {
		t.Error("the hold must be cleared on the entry")
	}
	if err := liftHold(t, svc, wrp.Identifier, revoked[0].ID, "again"); !errors.Is(err, issuance.ErrNoHold) {
		t.Errorf("lifting a measure that is not in force must be refused, got %v", err)
	}
	logs, _ := repo.ListAudit(repository.AuditFilter{})
	found := false
	for _, e := range logs {
		if e.Action == "CERTIFICATE_HOLD_LIFTED" && e.TargetID == revoked[0].ID {
			found = true
		}
	}
	if !found {
		t.Error("lifting the measure must be audited")
	}
}

// The rule is the same. A change does not replace an access certificate
// that an operator revoked; the operator lifts the measure and a new one is issued for the declarant.
func TestOperatorRevokedWRPAC_IsNotReplacedUntilTheMeasureIsLifted(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	acs := validWRPACs(t, repo, wrp.Identifier)
	if len(acs) != 1 {
		t.Fatalf("want 1 access certificate, got %d", len(acs))
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, acs[0].ID, "keyCompromise", "operator1"); err != nil {
		t.Fatal(err)
	}

	err := addUseAutoApplied(t, svc, repo, "req-second-use", wrp.Identifier, "second-use")
	if !errors.Is(err, issuance.ErrCertificateOnHold) {
		t.Fatalf("a change must not replace the revoked access certificate, got %v", err)
	}
	if n := len(validWRPACs(t, repo, wrp.Identifier)); n != 0 {
		t.Fatalf("an access certificate was issued although the measure is in force (%d valid)", n)
	}
	if got := validUseIDs(t, repo, wrp.Identifier); got["second-use"] {
		t.Error("the refused change left a certificate behind")
	}

	if err := liftHold(t, svc, wrp.Identifier, acs[0].ID, "key replaced by the declarant"); err != nil {
		t.Fatal(err)
	}
	if n := len(validWRPACs(t, repo, wrp.Identifier)); n != 1 {
		t.Fatalf("a new access certificate must be issued once the measure is lifted, got %d", n)
	}
	if err := addUseAutoApplied(t, svc, repo, "req-second-use-again", wrp.Identifier, "second-use"); err != nil {
		t.Fatalf("the change must be applied once the measure is lifted: %v", err)
	}
}

// A request goes stale when the registered content changed, not when the registrar wrote
// something about the record. Handing out a key raises the stored version and nothing else.
func TestRequest_DoesNotGoStaleOnAKeyDelivery(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)

	reg, _ := repo.GetWRP(wrp.Identifier)
	prop := *reg
	prop.LegalName = "Org Renamed"
	req := regressionRequest(t, repo, "req-identity", prop)
	req.Type = model.ReqTypeUpdateIdentity
	req.SetBase(reg)
	req.InitDomainValidationsWithExisting(reg)

	// The declarant downloads the key of the new access certificate: the record is saved again.
	delivered := *reg
	delivered.Certificates = append([]model.CertificateHistoryEntry{}, reg.Certificates...)
	now := time.Now().UTC()
	for i := range delivered.Certificates {
		delivered.Certificates[i].KeyDeliveredAt = &now
	}
	if err := repo.SaveWRP(&delivered); err != nil {
		t.Fatal(err)
	}
	if after, _ := repo.GetWRP(wrp.Identifier); after.Version == reg.Version {
		t.Fatal("test set-up: the save was expected to raise the version")
	}

	if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
		t.Fatalf("a key delivery must not make a pending request unacceptable: %v", err)
	}
	if got, _ := repo.GetWRP(wrp.Identifier); got.LegalName != "Org Renamed" {
		t.Errorf("the request was not applied")
	}
}

func TestRequest_GoesStaleWhenTheRegisteredContentChanged(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	reg, _ := repo.GetWRP(wrp.Identifier)

	prop := *reg
	prop.LegalName = "Org Renamed"
	req := regressionRequest(t, repo, "req-identity", prop)
	req.Type = model.ReqTypeUpdateIdentity
	req.SetBase(reg)

	if err := addUseAutoApplied(t, svc, repo, "req-second-use", wrp.Identifier, "second-use"); err != nil {
		t.Fatal(err)
	}
	err := svc.ApplyAcceptedRequest(req, "operator1")
	if !errors.Is(err, issuance.ErrStaleRequest) || !errors.Is(err, repository.ErrConflict) {
		t.Fatalf("a request prepared before a content change must be refused as stale, got %v", err)
	}
	if got, _ := repo.GetWRP(wrp.Identifier); got.LegalName == "Org Renamed" {
		t.Error("the stale request was applied")
	}
}

// The outcome is written onto the request as it is stored, under the request lock. A copy
// that the caller read earlier does not overwrite a comment or an assignment recorded meanwhile.
func TestApply_WritesTheOutcomeOnTheLockedCopy(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	req := regressionRequest(t, repo, "req-create", wrp)
	validateAllDomains(req)
	saveValidated(t, repo, req)
	if err := repo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}

	// Someone else comments and assigns the request after the caller read it.
	stored, _ := repo.GetRequest(req.RequestID)
	stored.AssignedTo = "operator2"
	stored.Comments = append(append([]model.CommentEntry{}, stored.Comments...), model.CommentEntry{ID: "c1", Author: "operator2", Message: "checked the mandate"})
	if err := repo.SaveRequest(stored); err != nil {
		t.Fatal(err)
	}

	req.Decision = &model.Decision{DecidedBy: "operator1", Outcome: "ACCEPTED", DecidedAt: time.Now()}
	req.History = append(req.History, model.RequestHistoryEntry{At: time.Now(), By: "operator1", From: model.ReqStatusUnderReview, To: model.ReqStatusApplied, Comment: "accepted"})
	if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
		t.Fatal(err)
	}

	got, _ := repo.GetRequest(req.RequestID)
	if got.Status != model.ReqStatusApplied || got.Decision == nil || got.Decision.DecidedBy != "operator1" {
		t.Errorf("the outcome is missing from the stored request: %+v", got)
	}
	if got.AssignedTo != "operator2" || len(got.Comments) != 1 {
		t.Errorf("the stale copy overwrote what was recorded meanwhile: assigned=%q comments=%d", got.AssignedTo, len(got.Comments))
	}
	if n := len(got.History); n == 0 || got.History[n-1].By != "operator1" {
		t.Errorf("the history entry of the decision is missing: %+v", got.History)
	}
}

func TestApply_RefusesWhenTheStoredProposalChanged(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	req := regressionRequest(t, repo, "req-create", wrp)
	validateAllDomains(req)
	saveValidated(t, repo, req)

	edited, _ := repo.GetRequest(req.RequestID)
	edited.Proposed.LegalName = "Edited by another operator"
	if err := repo.SaveRequest(edited); err != nil {
		t.Fatal(err)
	}
	if err := svc.ApplyAcceptedRequest(req, "operator1"); !errors.Is(err, issuance.ErrRequestChanged) {
		t.Fatalf("what the operator saw is not what is stored: expected ErrRequestChanged, got %v", err)
	}
	if _, err := repo.GetWRP(wrp.Identifier); err == nil {
		t.Error("the organisation was registered from a request that changed")
	}
}

// The limit counts the certificates issued by changes applied without review. What an
// operator issued does not use up the allowance of the declarant's small changes.
func TestDailyLimit_DoesNotCountOperatorApprovedIssuance(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.WRPRC.ReissueBudget = 3
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	u0 := wrp.Services[0].IntendedUses[0]
	wrp.Services[0].IntendedUses = nil
	for i := 0; i < 5; i++ {
		u := u0
		u.IntendedUseID = fmt.Sprintf("use-%d", i)
		wrp.Services[0].IntendedUses = append(wrp.Services[0].IntendedUses, u)
	}
	register(t, svc, repo, "req-create", wrp) // five certificates, by an operator's decision

	if err := addUseAutoApplied(t, svc, repo, "req-small-change", wrp.Identifier, "use-new"); err != nil {
		t.Fatalf("one new certificate is within the limit although five were issued by an operator: %v", err)
	}
}

// A change that reissues every certificate of a large organisation cannot be applied
// without review, and it is not lost: the error tells the caller to hold it.
func TestDailyLimit_AChangeAboveTheLimitIsReportedForHolding(t *testing.T) {
	svc, repo, _, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	cfg.WRPRC.ReissueBudget = 50
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	u0 := wrp.Services[0].IntendedUses[0]
	wrp.Services[0].IntendedUses = nil
	for i := 0; i < 60; i++ {
		u := u0
		u.IntendedUseID = fmt.Sprintf("use-%d", i)
		wrp.Services[0].IntendedUses = append(wrp.Services[0].IntendedUses, u)
	}
	register(t, svc, repo, "req-create", wrp)
	before := len(validWRPRCs(t, repo, wrp.Identifier))

	reg, _ := repo.GetWRP(wrp.Identifier)
	prop := *reg
	prop.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
	prop.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "new description"}}
	req := regressionRequest(t, repo, "req-describe", prop)
	req.Type = model.ReqTypeUpdateTransparency
	req.SetBase(reg)
	req.Decision = &model.Decision{DecidedBy: "system", Outcome: "ACCEPTED", DecidedAt: time.Now()}
	err := svc.ApplyAcceptedRequest(req, "declarant1")
	if !errors.Is(err, issuance.ErrReissueBudgetExceeded) {
		t.Fatalf("expected ErrReissueBudgetExceeded, got %v", err)
	}
	if after := len(validWRPRCs(t, repo, wrp.Identifier)); after != before {
		t.Errorf("the refused change altered the certificates: %d before, %d after", before, after)
	}
	if got, _ := repo.GetRequest(req.RequestID); got.Status != model.ReqStatusUnderReview {
		t.Errorf("the request must stay under review for the caller to hold it, got %s", got.Status)
	}

	// An operator accepts it: the same change is applied, whatever its size.
	req.Decision = &model.Decision{DecidedBy: "operator1", Outcome: "ACCEPTED", DecidedAt: time.Now()}
	if err := svc.ApplyAcceptedRequest(req, "operator1"); err != nil {
		t.Fatalf("the held change must be applicable on an operator's decision: %v", err)
	}
	if after := len(validWRPRCs(t, repo, wrp.Identifier)); after != 60 {
		t.Errorf("expected 60 valid certificates after the operator's decision, got %d", after)
	}
}

// failingNthIssuer fails the n-th registration certificate it is asked to sign.
type failingNthIssuer struct {
	issuance.Issuer
	failOn int
	calls  int
}

func (f *failingNthIssuer) SignWRPRC(ctx context.Context, wrp *model.WalletRelyingParty, service *model.WalletRelyingPartyService, use *model.IntendedUse, idx int, publicURL string, ac *x509.Certificate, interm *model.WalletRelyingParty, id string) (string, error) {
	f.calls++
	if f.calls == f.failOn {
		return "", issuance.NotSigned(errors.New("simulated signer refusal"))
	}
	return f.Issuer.SignWRPRC(ctx, wrp, service, use, idx, publicURL, ac, interm, id)
}

func maxStatusIndex(t *testing.T, repo repository.Repository, wrpID string) int {
	t.Helper()
	m := -1
	for _, c := range validWRPRCs(t, repo, wrpID) {
		if i := storedIndex(t, repo, wrpID, c.ID); i > m {
			m = i
		}
	}
	return m
}

// A change that fails while it is issued, with a definite refusal of the signer, burns no status
// list position: the positions it took are used by the next issuance.
func TestFailedIssuance_DoesNotBurnStatusListPositions(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	before := maxStatusIndex(t, repo, wrp.Identifier)

	// A change of the service description reissues the certificate; the signer fails.
	failing := &failingNthIssuer{Issuer: svc.Issuer(), failOn: 1}
	svc.SetIssuer(failing)
	for i := 0; i < 5; i++ {
		err := update(t, svc, repo, fmt.Sprintf("req-failing-%d", i), wrp.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
			w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "description"}}
		})
		if err == nil {
			t.Fatal("expected the simulated failure")
		}
		failing.calls = 0
	}
	svc.SetIssuer(failing.Issuer)

	if err := update(t, svc, repo, "req-ok", wrp.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.Services[0].ServiceDescription = []model.LanguageString{{Lang: "en", Value: "description"}}
	}); err != nil {
		t.Fatal(err)
	}
	if got := maxStatusIndex(t, repo, wrp.Identifier); got != before+1 {
		t.Errorf("the failed changes burned positions: the certificate got position %d, expected %d", got, before+1)
	}
}

// deliverOnRead saves the record once more right after the service read it, with a key delivery
// date only: the content does not change.
type deliverOnRead struct {
	repository.Repository
	target string
	times  int
}

func (d *deliverOnRead) GetWRP(id string) (*model.WalletRelyingParty, error) {
	w, err := d.Repository.GetWRP(id)
	if err == nil && d.times != 0 && id == d.target {
		d.times--
		cp := *w
		cp.Certificates = append([]model.CertificateHistoryEntry{}, w.Certificates...)
		now := time.Now().UTC()
		for i := range cp.Certificates {
			cp.Certificates[i].KeyDeliveredAt = &now
		}
		if serr := d.Repository.SaveWRP(&cp); serr != nil {
			return nil, serr
		}
	}
	return w, err
}

// A write that loses against a harmless concurrent write is started again on the newer
// record instead of rejecting the declarant's change.
func TestApply_RetriesAfterAConcurrentWriteThatLeftTheContentAlone(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)

	wrapped := &deliverOnRead{Repository: repo, target: wrp.Identifier, times: 2}
	racing, err := issuance.NewService(wrapped, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrapped.times = 2
	if err := addUseAutoApplied(t, racing, repo, "req-second-use", wrp.Identifier, "second-use"); err != nil {
		t.Fatalf("a harmless concurrent write must not reject the change: %v", err)
	}
	if !validUseIDs(t, repo, wrp.Identifier)["second-use"] {
		t.Error("the change was not applied")
	}

	// A writer that never stops is reported as a conflict, which the caller holds for review.
	wrapped.times = -1
	err = addUseAutoApplied(t, racing, repo, "req-third-use", wrp.Identifier, "third-use")
	if !errors.Is(err, issuance.ErrWriteConflict) || !errors.Is(err, repository.ErrConflict) {
		t.Fatalf("expected ErrWriteConflict, got %v", err)
	}
}

// Registration certificates that expire (or have expired) are replaced by the periodic job;
// nothing is done for a certificate that is not due.
func TestRenewal_ReplacesRegistrationCertificatesNearExpiry(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	old := validWRPRCs(t, repo, wrp.Identifier)
	if len(old) != 1 {
		t.Fatalf("want 1 certificate, got %d", len(old))
	}

	if n, err := svc.RenewRegistrationCertificates(context.Background()); err != nil || n != 0 {
		t.Fatalf("nothing is due: renewed %d, err %v", n, err)
	}

	// Ten months later: the certificate expires within the next 30 days... in two months; one
	// more month and it is due.
	svc.SetClock(func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	n, err := svc.RenewRegistrationCertificates(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("the certificate is due: renewed %d, err %v", n, err)
	}
	valid := validWRPRCs(t, repo, wrp.Identifier)
	if len(valid) != 1 || valid[0].ID == old[0].ID {
		t.Fatalf("expected the old certificate to be replaced, got %+v", valid)
	}
	if !entryByID(t, repo, wrp.Identifier, old[0].ID).RevokedAt.Before(time.Now().Add(time.Minute)) {
		t.Error("the replaced certificate must be revoked")
	}
}

// A renewal does not undo a measure of an operator.
func TestRenewal_RespectsAnOperatorMeasure(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	old := validWRPRCs(t, repo, wrp.Identifier)
	if err := svc.RevokeSingleCertificate(wrp.Identifier, old[0].ID, "abuse", "operator1"); err != nil {
		t.Fatal(err)
	}
	svc.SetClock(func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	if _, err := svc.RenewRegistrationCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 0 {
		t.Errorf("the renewal issued a certificate that an operator revoked (%d valid)", n)
	}
}

// A request whose identifiers belong to another organisation is refused when it is applied,
// with a clear error and nothing written, whatever the Identifier it carries.
func TestApply_RefusesIdentifiersOfAnotherOrganisation(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	first := regressionWRP("000000109", "First", false, "auth.first.example")
	register(t, svc, repo, "req-first", first)

	second := regressionWRP("000000109", "Second", false, "auth.second.example") // same SIREN
	second.Identifier = "FR-LEI-969500SECOND000001"
	req := regressionRequest(t, repo, "req-second", second)
	validateAllDomains(req)
	saveValidated(t, repo, req)
	err := svc.ApplyAcceptedRequest(req, "operator1")
	if !errors.Is(err, repository.ErrDuplicateOrganisation) {
		t.Fatalf("want ErrDuplicateOrganisation, got %v", err)
	}
	if got, _ := repo.GetWRP(second.Identifier); got != nil {
		t.Error("the organisation was written although its identifiers belong to another one")
	}
	stored, _ := repo.GetRequest("req-second")
	if stored.Status != model.ReqStatusUnderReview {
		t.Errorf("the request must stay under review for the operator to refuse it, got %s", stored.Status)
	}
}
