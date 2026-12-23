// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// An imported record can store an organisation identifier of its own next to its identifiers, and its
// access certificate then carries that stored value (a seed or a resumption signs the record as it is
// stored). These tests build that state: the record is registered with the stored identifier and no
// identifiers, so that the access certificate carries it, and the identifiers are added afterwards.

const legacyIdentifier = "NTRFR-LEGACY"

type legacyEnv struct {
	svc     *issuance.Service
	repo    repository.Repository
	loader  *crypto.CALoader
	cfg     *config.Config
	dir     string
	id      string
	wrprc   string
	cleanup func()
}

// registerLegacy registers an organisation whose access certificate carries the identifier stored on
// its record. The identifiers are added to the stored record afterwards; stored is what stays in the
// record's own organisation identifier ("" removes it).
func registerLegacy(t *testing.T, stored string) *legacyEnv {
	t.Helper()
	svc, repo, loader, cfg, dir := setupTestEnvironment(t)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	wrp.Identifiers = nil
	wrp.OrganizationIdentifier = legacyIdentifier
	register(t, svc, repo, "req-create", wrp)
	if got := accessCertificateOrganisation(t, repo, wrp.Identifier); got != legacyIdentifier {
		t.Fatalf("the access certificate must carry the stored identifier, it carries %q", got)
	}
	var wrprc string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		wrprc = c.ID
	}
	cur := mustGet(t, repo, wrp.Identifier).Clone()
	cur.OrganizationIdentifier = stored
	cur.Identifiers = []model.Identifier{{Type: "SIREN", Value: "000000109"}}
	if err := repo.SaveWRP(cur); err != nil {
		t.Fatal(err)
	}
	return &legacyEnv{svc: svc, repo: repo, loader: loader, cfg: cfg, dir: dir, id: wrp.Identifier, wrprc: wrprc, cleanup: func() { os.RemoveAll(dir) }}
}

// inTheRenewalWindow is the service as it is 340 days later, when the certificates are due.
func (e *legacyEnv) inTheRenewalWindow(t *testing.T) *issuance.Service {
	t.Helper()
	later, err := issuance.NewServiceWithClock(e.repo, e.loader, e.cfg, e.dir, func() time.Time { return time.Now().Add(340 * 24 * time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	return later
}

// accessCertificateOrganisation reads the organisation identifier of the subject of the valid access
// certificate of the organisation.
func accessCertificateOrganisation(t *testing.T, repo repository.Repository, id string) string {
	t.Helper()
	acs := validWRPACs(t, repo, id)
	if len(acs) != 1 {
		t.Fatalf("one valid access certificate expected, got %d", len(acs))
	}
	return subjectOrganisation(t, repo, id, acs[0].SerialHex)
}

func subjectOrganisation(t *testing.T, repo repository.Repository, id, serial string) string {
	t.Helper()
	raw, err := repo.GetWRPACCert(id, serial)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("the access certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range cert.Subject.Names {
		if n.Type.Equal(crypto.OIDOrganizationIdentifier) {
			s, _ := n.Value.(string)
			return s
		}
	}
	return ""
}

// The measure on a certificate of such a record can be lifted: the access certificate carries the
// organisation identifier of the record, so it signs the registration certificate, which names the
// organisation as the access certificate does.
func TestStoredOrganisationIdentifier_AMeasureCanBeLifted(t *testing.T) {
	e := registerLegacy(t, legacyIdentifier)
	defer e.cleanup()
	if err := e.svc.RevokeCertificateWithReason(e.id, e.wrprc, "cessationOfOperation", "withdrawn by the test", "operator1"); err != nil {
		t.Fatal(err)
	}
	p, err := e.svc.PreviewCertificateHoldLift(e.id, e.wrprc)
	if err != nil {
		t.Fatal(err)
	}
	if p.Blocked != "" {
		t.Fatalf("the page shows an obstacle the lift does not have: %q", p.Blocked)
	}
	if err := e.svc.LiftCertificateHold(e.id, e.wrprc, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatalf("the page shows no obstacle and the lift is refused: %v", err)
	}
	var issued string
	for _, c := range validWRPRCs(t, e.repo, e.id) {
		issued = c.ID
	}
	if issued == "" {
		t.Fatal("the lift issued nothing")
	}
	raw, err := e.repo.GetWRPRCJWS(e.id, issued)
	if err != nil {
		t.Fatal(err)
	}
	if sub, _ := tokenClaims(t, string(raw))["sub"].(string); sub != legacyIdentifier {
		t.Errorf("the registration certificate names the organisation as its access certificate does (%q), sub=%q", legacyIdentifier, sub)
	}
	if got := accessCertificateOrganisation(t, e.repo, e.id); got != legacyIdentifier {
		t.Errorf("the lift did not issue an access certificate: it carries %q", got)
	}
}

// The renewal of such a record renews: the count of organisations renewed counts what was renewed.
func TestStoredOrganisationIdentifier_TheRenewalRenews(t *testing.T) {
	e := registerLegacy(t, legacyIdentifier)
	defer e.cleanup()
	n, err := e.inTheRenewalWindow(t).RenewRegistrationCertificates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var current string
	for _, c := range validWRPRCs(t, e.repo, e.id) {
		current = c.ID
	}
	if n != 1 || current == "" || current == e.wrprc {
		t.Errorf("the renewal reports %d organisation(s) renewed and the registration certificate is %q (was %q): it must have been replaced", n, current, e.wrprc)
	}
}

// A transparency change that no operator reviewed never issues an access certificate: the one the
// organisation has stays, and the registration certificate that the change calls for is signed under it.
func TestStoredOrganisationIdentifier_AChangeWithoutReviewKeepsTheAccessCertificate(t *testing.T) {
	e := registerLegacy(t, legacyIdentifier)
	defer e.cleanup()
	before := validWRPACs(t, e.repo, e.id)
	if len(before) != 1 {
		t.Fatalf("one access certificate expected, got %d", len(before))
	}
	if err := autoApply(t, e.svc, e.repo, "req-edit", e.id, editHeldUse); err != nil {
		t.Fatalf("a transparency change: %v", err)
	}
	after := validWRPACs(t, e.repo, e.id)
	if len(after) != 1 || after[0].SerialHex != before[0].SerialHex {
		t.Errorf("a change applied without review reissued the access certificate: %s replaced by %+v", before[0].SerialHex, after)
	}
}

// When the access certificate carries neither the stored identifier nor the one computed from the
// identifiers, the lift cannot sign and the page says so before the operator tries. A change that an
// operator accepted issues an access certificate that names the organisation, and the lift works
// after it.
func TestStoredOrganisationIdentifier_AnAccessCertificateThatDoesNotNameTheOrganisationBlocksTheLift(t *testing.T) {
	e := registerLegacy(t, "")
	defer e.cleanup()
	if err := e.svc.RevokeCertificateWithReason(e.id, e.wrprc, "cessationOfOperation", "withdrawn by the test", "operator1"); err != nil {
		t.Fatal(err)
	}
	acBefore := validWRPACs(t, e.repo, e.id)
	p, err := e.svc.PreviewCertificateHoldLift(e.id, e.wrprc)
	if err != nil {
		t.Fatal(err)
	}
	if p.Blocked != issuance.BlockedNoAccessCertificate {
		t.Errorf("the page must show the obstacle the lift will meet, Blocked = %q", p.Blocked)
	}
	if err := e.svc.LiftCertificateHold(e.id, e.wrprc, "reviewed", "operator1", p.Digest); !errors.Is(err, issuance.ErrLiftNeedsAccessCertificate) {
		t.Fatalf("the lift cannot sign under that access certificate: want ErrLiftNeedsAccessCertificate, got %v", err)
	}
	if !holdOf(t, e.repo, e.id, e.wrprc).OperatorHold {
		t.Error("a refused lift cleared the measure")
	}

	// A change that an operator accepted names the organisation as it is named now.
	if err := updateConfirming(t, e.svc, e.repo, "req-name", e.id, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.LegalName = "Org renamed"
	}); err != nil {
		t.Fatalf("a change accepted by an operator: %v", err)
	}
	now := validWRPACs(t, e.repo, e.id)
	if len(now) != 1 || now[0].SerialHex == acBefore[0].SerialHex {
		t.Fatalf("a change accepted by an operator must issue an access certificate that names the organisation: %+v", now)
	}
	want := mustGet(t, e.repo, e.id).ComputeOrganizationIdentifier()
	if got := subjectOrganisation(t, e.repo, e.id, now[0].SerialHex); got != want {
		t.Errorf("the new access certificate carries %q, the organisation is %q", got, want)
	}
	p, err = e.svc.PreviewCertificateHoldLift(e.id, e.wrprc)
	if err != nil || p.Blocked != "" {
		t.Fatalf("after that the lift page shows no obstacle: %+v, %v", p, err)
	}
	if err := e.svc.LiftCertificateHold(e.id, e.wrprc, "reviewed", "operator1", p.Digest); err != nil {
		t.Fatalf("the lift after the change: %v", err)
	}
}

// The renewal does not count as renewed an organisation whose registration certificates it could not
// renew: the access certificate does not name the organisation, and a new one is not issued in the
// background.
func TestStoredOrganisationIdentifier_TheRenewalDoesNotCountWhatItDidNotRenew(t *testing.T) {
	e := registerLegacy(t, "")
	defer e.cleanup()
	n, err := e.inTheRenewalWindow(t).RenewRegistrationCertificates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var current string
	for _, c := range validWRPRCs(t, e.repo, e.id) {
		current = c.ID
	}
	if current != e.wrprc {
		t.Fatalf("nothing can be renewed under that access certificate, yet the registration certificate changed: %q", current)
	}
	if n != 0 {
		t.Errorf("the renewal reports %d organisation(s) renewed, it renewed none", n)
	}
}

// A change without review does not replace an access certificate that does not name the organisation;
// a change that an operator accepted does.
func TestStoredOrganisationIdentifier_OnlyAnOperatorReplacesAnAccessCertificateThatDoesNotNameTheOrganisation(t *testing.T) {
	e := registerLegacy(t, "")
	defer e.cleanup()
	before := validWRPACs(t, e.repo, e.id)
	// The registration certificate cannot be signed under that access certificate (its subject does
	// not name the organisation): the change is refused, and the access certificate stays.
	if err := autoApply(t, e.svc, e.repo, "req-edit", e.id, editHeldUse); err == nil {
		t.Error("a transparency change was signed under an access certificate that does not name the organisation")
	}
	if now := validWRPACs(t, e.repo, e.id); len(now) != 1 || now[0].SerialHex != before[0].SerialHex {
		t.Errorf("a change applied without review replaced the access certificate: %+v", now)
	}
	if err := update(t, e.svc, e.repo, "req-name", e.id, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.LegalName = "Org renamed"
	}); err != nil {
		t.Fatalf("a change accepted by an operator: %v", err)
	}
	now := validWRPACs(t, e.repo, e.id)
	if len(now) != 1 || now[0].SerialHex == before[0].SerialHex {
		t.Fatalf("a change accepted by an operator issues an access certificate that names the organisation: %+v", now)
	}
	if got, want := subjectOrganisation(t, e.repo, e.id, now[0].SerialHex), mustGet(t, e.repo, e.id).ComputeOrganizationIdentifier(); got != want {
		t.Errorf("the new access certificate carries %q, the organisation is %q", got, want)
	}
}
