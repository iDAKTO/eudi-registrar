// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// A revocation by an operator carries a reason code and a text: neither has a default.
func TestRevokeCertificateWithReason_NeedsACodeAndAText(t *testing.T) {
	svc, repo, id, cert, cleanup := registerWithRevokedUseNoMeasure(t)
	defer cleanup()
	for name, c := range map[string][2]string{
		"no code":      {"", "the use is withdrawn"},
		"unknown code": {"because", "the use is withdrawn"},
		"no text":      {"cessationOfOperation", "  "},
	} {
		if err := svc.RevokeCertificateWithReason(id, cert, c[0], c[1], "operator1"); !errors.Is(err, issuance.ErrRevocationReasonRequired) {
			t.Errorf("%s: want ErrRevocationReasonRequired, got %v", name, err)
		}
	}
	if got := entryByID(t, repo, id, cert); got.Status == "REVOKED" {
		t.Fatal("a refused revocation revoked the certificate")
	}
	if err := svc.RevokeCertificateWithReason(id, cert, "privilegeWithdrawn", "the intended use is not what was declared", "operator1"); err != nil {
		t.Fatal(err)
	}
	got := entryByID(t, repo, id, cert)
	if got.RevocationReasonCode != "privilegeWithdrawn" || got.RevocationReason != "the intended use is not what was declared" || !got.OperatorHold {
		t.Fatalf("the code and the text are kept with the measure: %+v", got)
	}
}

// The reason code of the revocation of an access certificate is the one on the CRL.
func TestRevokeCertificateWithReason_TheCodeIsOnTheCRL(t *testing.T) {
	svc, repo, id, _, cleanup := registerWithRevokedUseNoMeasure(t)
	defer cleanup()
	acs := validWRPACs(t, repo, id)
	if len(acs) != 1 {
		t.Fatalf("want one access certificate, got %d", len(acs))
	}
	if err := svc.RevokeCertificateWithReason(id, acs[0].ID, "privilegeWithdrawn", "measure of the operator", "operator1"); err != nil {
		t.Fatal(err)
	}
	rec, err := repo.GetCRL("WRPAC")
	if err != nil {
		t.Fatal(err)
	}
	rl, err := x509.ParseRevocationList(rec.CRLBytes)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber.Text(16) == trimZeros(acs[0].SerialHex) {
			found = true
			if e.ReasonCode != 9 {
				t.Errorf("reason code on the CRL: %d, want 9 (privilegeWithdrawn)", e.ReasonCode)
			}
		}
	}
	if !found {
		t.Fatal("the access certificate is not on the CRL")
	}
}

func trimZeros(s string) string {
	for len(s) > 1 && s[0] == '0' {
		s = s[1:]
	}
	return s
}

func registerWithRevokedUseNoMeasure(t *testing.T) (*issuance.Service, repository.Repository, string, string, func()) {
	t.Helper()
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	rcs := validWRPRCs(t, repo, wrp.Identifier)
	if len(rcs) != 1 {
		t.Fatalf("want one registration certificate, got %d", len(rcs))
	}
	return svc, repo, wrp.Identifier, rcs[0].ID, func() { os.RemoveAll(tempDir) }
}

// The value that confirms a measure binds what the operator was shown: the use is new or changed,
// the withdrawn certificate, its reason and the content to issue. The same use with another content
// to issue, or another reason, has another value.
func TestMeasuredUseIDBindsWhatWasShown(t *testing.T) {
	base := issuance.MeasuredUse{ServiceID: "s", IntendedUseID: "u", WithdrawnID: "w", Reason: "abuse", ReasonCode: "privilegeWithdrawn", ContentDigest: "d1"}
	seen := map[string]string{base.ID(): "base"}
	for name, m := range map[string]issuance.MeasuredUse{
		"changed":        func() issuance.MeasuredUse { x := base; x.Changed = true; return x }(),
		"withdrawn":      func() issuance.MeasuredUse { x := base; x.WithdrawnID = "w2"; return x }(),
		"reason":         func() issuance.MeasuredUse { x := base; x.Reason = "other"; return x }(),
		"reason code":    func() issuance.MeasuredUse { x := base; x.ReasonCode = "keyCompromise"; return x }(),
		"content":        func() issuance.MeasuredUse { x := base; x.ContentDigest = "d2"; return x }(),
		"intermediary":   func() issuance.MeasuredUse { x := base; x.IntermediaryID = "i"; return x }(),
		"fields shifted": func() issuance.MeasuredUse { x := base; x.ServiceID, x.IntendedUseID = "su", ""; return x }(),
	} {
		if other, dup := seen[m.ID()]; dup {
			t.Errorf("a confirmation shown for %q is accepted for %q", other, name)
		}
		seen[m.ID()] = name
	}
}

// A confirmation computed for a state is not accepted once the content to issue changed: an operator
// who ticked the box for the page they saw does not confirm another content.
func TestMeasure_ConfirmationOfAnotherContentIsNotAccepted(t *testing.T) {
	svc, repo, id, _, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	reg, _ := repo.GetWRP(id)
	build := func(reqID string, purpose string) *model.Request {
		p := *reg
		p.Services = append([]model.WalletRelyingPartyService{}, reg.Services...)
		p.Services[0].IntendedUses = append([]model.IntendedUse{}, reg.Services[0].IntendedUses...)
		p.Services[0].IntendedUses[1].Purpose = []model.LanguageString{{Lang: "en", Value: purpose}}
		req := regressionRequest(t, repo, reqID, p)
		req.Type = model.ReqTypeUpdateTransparency
		req.SetBase(reg)
		req.InitDomainValidationsWithExisting(reg)
		validateAllDomains(req)
		saveValidated(t, repo, req)
		return req
	}
	shown := build("req-shown", "Content one")
	measured, err := svc.UsesUnderMeasure(shown)
	if err != nil || len(measured) != 1 {
		t.Fatalf("%v %+v", err, measured)
	}
	other := build("req-other", "Content two")
	if err := svc.ApplyAcceptedRequestWithOptions(other, "operator1", issuance.ConfirmUsesUnderMeasure(measured[0].ID())); !errors.Is(err, issuance.ErrNewUseUnderOperatorMeasure) {
		t.Fatalf("a confirmation given for another content must be refused, got %v", err)
	}
	if err := svc.ApplyAcceptedRequestWithOptions(shown, "operator1", issuance.ConfirmUsesUnderMeasure(measured[0].ID())); err != nil {
		t.Fatalf("the confirmation of what was shown is accepted: %v", err)
	}
}

// A digest recorded under another version is not compared with the digest of the record: it is
// recomputed from the token that was issued. A renewal is then still a pure renewal; a certificate
// whose token is gone is not renewed under a measure.
func TestMeasure_RenewalWithADigestOfAnotherVersionUsesTheToken(t *testing.T) {
	svc, repo, id, _, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	reg, _ := repo.GetWRP(id)
	var useB string
	for i := range reg.Certificates {
		c := &reg.Certificates[i]
		if c.Type == "WRPRC" && c.IUseID == "use-b" && c.Status == "VALID" {
			useB = c.ID
			c.ContentDigest, c.ContentDigestVersion = "digest-of-an-older-algorithm", crypto.WRPRCContentDigestVersion+1
		}
	}
	if err := repo.SaveWRP(reg); err != nil {
		t.Fatal(err)
	}
	svc.SetClock(func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	if _, err := svc.RenewRegistrationCertificates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := entryByID(t, repo, id, useB); got.Status != "REVOKED" {
		t.Fatalf("the certificate whose content did not change is renewed (token digest equals the record's), status %s", got.Status)
	}
	renewed := false
	for _, c := range validWRPRCs(t, repo, id) {
		if c.IUseID == "use-b" {
			renewed = true
			if c.ContentDigestVersion != crypto.WRPRCContentDigestVersion {
				t.Errorf("the new certificate records the current digest version, got %d", c.ContentDigestVersion)
			}
		}
	}
	if !renewed {
		t.Fatal("use-b has no valid certificate after the renewal")
	}
}

// failingBeforeBodyRepo refuses the transaction before it runs anything: nothing is stored.
type failingBeforeBodyRepo struct {
	repository.Repository
	armed bool
}

func (r *failingBeforeBodyRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	if r.armed {
		return errors.New("the database refused the transaction")
	}
	return r.Repository.WithTx(ctx, fn)
}

// A resumption that fails after its tokens were signed keeps their positions out of the free list
// and revokes the tokens as orphans, as the application of a request does.
func TestResume_SignedTokensAreOrphansWhenTheResumptionFails(t *testing.T) {
	_, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrapped := &failingBeforeBodyRepo{Repository: repo}
	svc, err := issuance.NewService(wrapped, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	if err := autoApply(t, svc, repo, "req-b", wrp.Identifier, addUse("second-use")); err != nil {
		t.Fatal(err)
	}
	if err := svc.RevokeAllForWRP(wrp.Identifier, "suspension", "operator1"); err != nil {
		t.Fatal(err)
	}
	setStatus(t, repo, wrp.Identifier, model.WRPStatusSuspended)
	top := maxStatusIndex(t, repo, wrp.Identifier)
	if top < 0 {
		reg, _ := repo.GetWRP(wrp.Identifier)
		for _, c := range reg.Certificates {
			if c.Type == "WRPRC" {
				if i := storedIndex(t, repo, wrp.Identifier, c.ID); i > top {
					top = i
				}
			}
		}
	}

	wrapped.armed = true
	if err := svc.ResumeWRPAndIssueNewCertificates(wrp.Identifier, "operator1"); err == nil {
		t.Fatal("the resumption was expected to fail")
	}
	wrapped.armed = false
	if got := orphanRows(t, repo, wrp.Identifier); got != 2 {
		t.Fatalf("the two tokens that were signed are orphans, got %d audit rows", got)
	}
	revoked := revokedIndices(t, svc)
	if !revoked[top+1] || !revoked[top+2] {
		t.Errorf("the positions %d and %d of the signed tokens must be revoked: %v", top+1, top+2, revoked)
	}
	if err := svc.ResumeWRPAndIssueNewCertificates(wrp.Identifier, "operator1"); err != nil {
		t.Fatal(err)
	}
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if i := storedIndex(t, repo, wrp.Identifier, c.ID); i <= top+2 {
			t.Errorf("a valid certificate reuses the position %d of a token that was signed", i)
		}
	}
}

// With two services on one store, a change applied by the other replica between the revocation and
// the status change is revoked again: the organisation is not left suspended with valid certificates.
func TestRevokeAllThen_AChangeOfAnotherReplicaIsRevokedAgain(t *testing.T) {
	a, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	b, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, a, repo, "req-create", wrp)

	calls := 0
	err = a.RevokeAllForWRPThen(wrp.Identifier, "suspension", "operator1", func() error {
		calls++
		if calls == 1 {
			// The other replica applies a change here: its process holds another lock.
			if err := autoApply(t, b, repo, "req-racing", wrp.Identifier, addUse("racing-use")); err != nil {
				t.Errorf("replica B apply: %v", err)
			}
		}
		// What the portal does: the status is not saved over a valid certificate.
		stored, _ := repo.GetWRP(wrp.Identifier)
		for _, c := range stored.Certificates {
			if c.Status == "VALID" {
				return issuance.ErrCertificatesIssuedMeanwhile
			}
		}
		setStatus(t, repo, wrp.Identifier, model.WRPStatusSuspended)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("the record function runs again after the second revocation, ran %d time(s)", calls)
	}
	got, _ := repo.GetWRP(wrp.Identifier)
	if got.Status != model.WRPStatusSuspended || len(validWRPRCs(t, repo, wrp.Identifier)) != 0 || len(validWRPACs(t, repo, wrp.Identifier)) != 0 {
		t.Fatalf("status %s, %d valid registration and %d valid access certificates", got.Status, len(validWRPRCs(t, repo, wrp.Identifier)), len(validWRPACs(t, repo, wrp.Identifier)))
	}
}

// A change prepared on a registered record is not applied over a suspension saved by another replica:
// the save is refused for the stale version and the retry finds the organisation suspended.
func TestApply_StaleReplicaCannotApplyOverASuspension(t *testing.T) {
	a, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	b, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, a, repo, "req-create", wrp)
	if err := b.RevokeAllForWRP(wrp.Identifier, "suspension", "operator1"); err != nil {
		t.Fatal(err)
	}
	setStatus(t, repo, wrp.Identifier, model.WRPStatusSuspended)
	if err := autoApply(t, a, repo, "req-late", wrp.Identifier, addUse("late-use")); !errors.Is(err, issuance.ErrWRPNotActive) {
		t.Fatalf("a change must not be applied on a suspended organisation, got %v", err)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 0 {
		t.Fatalf("%d certificate(s) valid on a suspended organisation", n)
	}
}
