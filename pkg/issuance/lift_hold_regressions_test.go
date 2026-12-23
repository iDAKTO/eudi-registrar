// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// hookedRepo calls beforeGetWRP at every read of an organisation, before the read is answered: a test
// uses it to change the stored record at a chosen moment, as another replica does.
type hookedRepo struct {
	repository.Repository
	mu           sync.Mutex
	beforeGetWRP func(id string, call int)
	calls        map[string]int
	// failStatusList makes the publication of the status list fail, as an unreachable signer does.
	failStatusList bool
	// failSaveCRL makes the storage of the revocation list fail.
	failSaveCRL bool
}

func (h *hookedRepo) GetWRP(id string) (*model.WalletRelyingParty, error) {
	h.mu.Lock()
	if h.calls == nil {
		h.calls = map[string]int{}
	}
	h.calls[id]++
	n, hook := h.calls[id], h.beforeGetWRP
	h.mu.Unlock()
	if hook != nil {
		hook(id, n)
	}
	return h.Repository.GetWRP(id)
}

func (h *hookedRepo) SaveStatusList(rec *model.StatusListRecord) error {
	if h.failStatusList {
		return errors.New("simulated failure of the publication")
	}
	return h.Repository.SaveStatusList(rec)
}

func (h *hookedRepo) SaveCRL(rec *model.CRLRecord) error {
	if h.failSaveCRL {
		return errors.New("simulated failure of the publication")
	}
	return h.Repository.SaveCRL(rec)
}

// newHookedService is setupTestEnvironment with a repository that can be hooked.
func newHookedService(t *testing.T) (*issuance.Service, *hookedRepo, func()) {
	t.Helper()
	_, inner, loader, cfg, dir := setupTestEnvironment(t)
	hr := &hookedRepo{Repository: inner}
	svc, err := issuance.NewService(hr, loader, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	return svc, hr, func() { os.RemoveAll(dir) }
}

func previewField(p *issuance.LiftPreview, key string) string {
	for _, tg := range p.Targets {
		for _, f := range tg.Fields {
			if f.Key == key {
				return f.ToSign
			}
		}
	}
	return ""
}

// A change that lands between the check of the digest and the write of the lift (another replica)
// does not get certificates that the operator did not see: the digest is checked again on the record
// that is written.
func TestLift_ChangeBetweenTheCheckAndTheWriteIsRefused(t *testing.T) {
	svc, hr, cleanup := newHookedService(t)
	defer cleanup()
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, hr, "req-create", wrp)
	var withdrawn string
	for _, c := range validWRPRCs(t, hr, wrp.Identifier) {
		withdrawn = c.ID
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn, "abuse of the intended use", "operator1"); err != nil {
		t.Fatal(err)
	}
	p, err := svc.PreviewCertificateHoldLift(wrp.Identifier, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	validBefore := len(validWRPRCs(t, hr, wrp.Identifier))

	// The lift reads the organisation once for its own check; the next read is the application's.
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
		c.Services[0].IntendedUses[0].Purpose = []model.LanguageString{{Lang: "en", Value: "Written by another replica"}}
		if err := hr.Repository.SaveWRP(c); err != nil {
			t.Error(err)
		}
	}
	err = svc.LiftCertificateHold(wrp.Identifier, withdrawn, "reviewed", "operator1", p.Digest)
	hr.beforeGetWRP = nil
	if !errors.Is(err, issuance.ErrLiftContentChanged) {
		t.Fatalf("a change that landed after the check: want ErrLiftContentChanged, got %v", err)
	}
	if got := len(validWRPRCs(t, hr, wrp.Identifier)); got != validBefore {
		t.Errorf("the lift issued %d certificate(s) with content the operator did not see", got-validBefore)
	}
	if held := issuance.OperatorHolds(mustGet(t, hr, wrp.Identifier)); len(held) != 1 {
		t.Errorf("the measure must stay, %d holds found", len(held))
	}
	if rows := liftRows(t, hr, wrp.Identifier); len(rows) != 0 {
		t.Errorf("a refused lift writes no row, got %d", len(rows))
	}
}

func mustGet(t *testing.T, repo repository.Repository, id string) *model.WalletRelyingParty {
	t.Helper()
	w, err := repo.GetWRP(id)
	if err != nil || w == nil {
		t.Fatalf("GetWRP(%s): %v", id, err)
	}
	return w
}

// The certificates of one use through two intermediaries are both withdrawn. A lift is all or
// nothing: one lift clears the measure on the use through every intermediary and issues every
// certificate, and each cleared measure has its own row that says what was issued.
func TestLift_TwoHoldsOnOneUseAreLiftedTogether(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	ids := registerIntermediaries(t, svc, repo, "000000208", "000000216")
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.UsesIntermediaries = ids
	register(t, svc, repo, "req-create", wrp)
	valid := validWRPRCs(t, repo, wrp.Identifier)
	if len(valid) != 2 {
		t.Fatalf("one certificate per intermediary expected, got %d", len(valid))
	}
	for _, c := range valid {
		if err := svc.RevokeCertificateWithReason(wrp.Identifier, c.ID, "cessationOfOperation", "withdrawn by the test", "operator1"); err != nil {
			t.Fatal(err)
		}
	}
	first := valid[0].ID
	p, err := svc.PreviewCertificateHoldLift(wrp.Identifier, first)
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc.LiftCertificateHoldOutcome(wrp.Identifier, first, "reviewed", "operator1", "operator", p.Digest)
	if err != nil {
		t.Fatalf("the lift: %v", err)
	}
	cur := mustGet(t, repo, wrp.Identifier)
	if held := issuance.OperatorHolds(cur); len(held) != 0 {
		t.Errorf("a lift clears the measure on the use through every intermediary: %d hold(s) left", len(held))
	}
	if len(out.Issued) != 2 || len(validWRPRCs(t, repo, wrp.Identifier)) != 2 {
		t.Errorf("the lift of a use with two intermediaries issues both certificates: issued %v, valid %d", out.Issued, len(validWRPRCs(t, repo, wrp.Identifier)))
	}
	rows := liftRows(t, repo, wrp.Identifier)
	if len(rows) != 2 {
		t.Fatalf("one row for each measure cleared, got %d", len(rows))
	}
	for _, r := range rows {
		if r.Details["issuedCertificateIds"] == "" || r.Details["contentDigest"] != p.Digest {
			t.Errorf("a row of the lift must say what was issued and the digest approved: %v", r.Details)
		}
	}
	if err := svc.LiftCertificateHold(wrp.Identifier, valid[1].ID, "again", "operator1", p.Digest); !errors.Is(err, issuance.ErrNoHold) {
		t.Errorf("the other measure is already lifted: want ErrNoHold, got %v", err)
	}
}

// A stored record that still carries an organisation identifier (an imported one) is signed with the
// identifier computed from its identifiers: the page shows that subject, and the measure can be
// lifted with the digest of the page.
func TestLift_RecordWithAStoredOrganisationIdentifierCanBeLifted(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	var withdrawn string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		withdrawn = c.ID
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn, "abuse of the intended use", "operator1"); err != nil {
		t.Fatal(err)
	}
	legacy := mustGet(t, repo, wrp.Identifier).Clone()
	legacy.OrganizationIdentifier = "NTRFR-LEGACY"
	if err := repo.SaveWRP(legacy); err != nil {
		t.Fatal(err)
	}
	p, err := svc.PreviewCertificateHoldLift(wrp.Identifier, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	shown := previewField(p, "sub")
	if strings.Contains(shown, "LEGACY") {
		t.Errorf("the page shows the stored identifier %q, which is not what is signed", shown)
	}
	if err := svc.LiftCertificateHold(wrp.Identifier, withdrawn, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatalf("the lift of a record with a stored organisation identifier: %v", err)
	}
	var issued string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		issued = c.ID
	}
	raw, err := repo.GetWRPRCJWS(wrp.Identifier, issued)
	if err != nil {
		t.Fatal(err)
	}
	if sub, _ := tokenClaims(t, string(raw))["sub"].(string); sub == "" || !strings.Contains(shown, sub) {
		t.Errorf("the page shows %q and the token says sub=%q", shown, sub)
	}
}

// The withdrawal of a certificate is audited with the measure, whether or not the lists could be
// published afterwards: a measure with no row is a measure nobody can account for.
func TestRevocation_IsAuditedWhenThePublicationFails(t *testing.T) {
	svc, hr, cleanup := newHookedService(t)
	defer cleanup()
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, hr, "req-create", wrp)
	var withdrawn string
	for _, c := range validWRPRCs(t, hr, wrp.Identifier) {
		withdrawn = c.ID
	}
	hr.failStatusList = true
	err := svc.RevokeCertificateWithReason(wrp.Identifier, withdrawn, "cessationOfOperation", "withdrawn by the test", "operator1")
	hr.failStatusList = false
	if err == nil {
		t.Fatal("the publication was made to fail: an error is expected")
	}
	if held := issuance.OperatorHolds(mustGet(t, hr, wrp.Identifier)); len(held) != 1 {
		t.Fatalf("the withdrawal is committed before the publication: %d hold(s)", len(held))
	}
	rows, lerr := hr.ListAudit(repository.AuditFilter{Action: "REVOKE_SINGLE_CERTIFICATE"})
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(rows) != 1 || rows[0].Actor != "operator1" || rows[0].TargetID != withdrawn {
		t.Errorf("the withdrawal must leave its audit row even when the publication failed, got %d row(s)", len(rows))
	}
}

// Same for the revocation of every certificate of an organisation.
func TestRevokeAll_IsAuditedWhenThePublicationFails(t *testing.T) {
	svc, hr, cleanup := newHookedService(t)
	defer cleanup()
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, hr, "req-create", wrp)
	hr.failStatusList = true
	err := svc.RevokeAllForWRP(wrp.Identifier, "ended by the test", "operator1")
	hr.failStatusList = false
	if err == nil {
		t.Fatal("the publication was made to fail: an error is expected")
	}
	rows, lerr := hr.ListAudit(repository.AuditFilter{Action: "REVOKE_ALL_CERTIFICATES"})
	if lerr != nil {
		t.Fatal(lerr)
	}
	if len(rows) != 1 {
		t.Errorf("the revocation must leave its audit row even when the publication failed, got %d row(s)", len(rows))
	}
}

// A stored organisation identifier does not turn a pure renewal into a change: while a measure stands
// on one use, the certificate of the other use is renewed with the same content, and nothing is held
// for an operator because of the stored identifier.
func TestRenewal_RecordWithAStoredOrganisationIdentifierIsStillAPureRenewal(t *testing.T) {
	svc, repo, loader, cfg, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	if err := autoApply(t, svc, repo, "req-b", wrp.Identifier, func(w *model.WalletRelyingParty) {
		u := w.Services[0].IntendedUses[0]
		u.IntendedUseID = "use-b"
		useBContent(&u)
		w.Services[0].IntendedUses = append(w.Services[0].IntendedUses, u)
	}); err != nil {
		t.Fatal(err)
	}
	var withdrawn, other string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == "shared-use" {
			withdrawn = c.ID
		} else {
			other = c.ID
		}
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, withdrawn, "abuse of the intended use", "operator1"); err != nil {
		t.Fatal(err)
	}
	legacy := mustGet(t, repo, wrp.Identifier).Clone()
	legacy.OrganizationIdentifier = "NTRFR-LEGACY"
	if err := repo.SaveWRP(legacy); err != nil {
		t.Fatal(err)
	}
	later, err := issuance.NewServiceWithClock(repo, loader, cfg, dir, func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := later.RenewRegistrationCertificates(context.Background()); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.IUseID == "use-b" && c.ID != other {
			return
		}
	}
	t.Error("the certificate of the other use was not renewed: the stored organisation identifier made it look like a change")
}
