// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// An organisation with two services, each with its own support address and domain name: both are in
// the access certificate.
func twoServiceOrganisation() model.WalletRelyingParty {
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	second := wrp.Services[0]
	second.ServiceIdentifier = "srv-02"
	second.SupportURI = "https://support2.example/000000109"
	second.DNSNames = []string{"auth2.org.example"}
	second.IntendedUses = append([]model.IntendedUse{}, wrp.Services[0].IntendedUses...)
	wrp.Services = append(wrp.Services, second)
	return wrp
}

func removeSecondService(w *model.WalletRelyingParty) {
	w.Services = w.Services[:1]
}

func validServiceCertificates(t *testing.T, repo repository.Repository, id, service string) int {
	t.Helper()
	n := 0
	for _, c := range validWRPRCs(t, repo, id) {
		if c.ServiceID == service {
			n++
		}
	}
	return n
}

// The removal of a service is applied without review. It stops the registration certificates of the
// service at once, but it does not replace the access certificate: no access certificate is issued
// whose content no operator accepted.
func TestServiceRemovalWithoutReviewKeepsTheAccessCertificate(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := twoServiceOrganisation()
	register(t, svc, repo, "req-create", wrp)
	before := validWRPACs(t, repo, wrp.Identifier)
	if len(before) != 1 || validServiceCertificates(t, repo, wrp.Identifier, "srv-02") != 1 {
		t.Fatalf("set-up: one access certificate and one registration certificate for srv-02 expected: %+v", before)
	}

	if err := autoApply(t, svc, repo, "req-remove", wrp.Identifier, removeSecondService); err != nil {
		t.Fatalf("the removal of a service: %v", err)
	}
	if n := validServiceCertificates(t, repo, wrp.Identifier, "srv-02"); n != 0 {
		t.Errorf("the registration certificates of the removed service stay valid: %d", n)
	}
	if got := mustGet(t, repo, wrp.Identifier); len(got.Services) != 1 {
		t.Errorf("the service is still registered: %d services", len(got.Services))
	}
	after := validWRPACs(t, repo, wrp.Identifier)
	if len(after) != 1 || after[0].SerialHex != before[0].SerialHex {
		t.Errorf("a change nobody reviewed replaced the access certificate: %s replaced by %+v", before[0].SerialHex, after)
	}
}

// The access certificate then certifies more than the record: the page of the organisation says so.
// Before the removal it does not.
func TestAccessCertificateBeyondRecordAfterAnUnreviewedRemoval(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := twoServiceOrganisation()
	register(t, svc, repo, "req-create", wrp)
	if beyond, err := svc.AccessCertificateBeyondRecord(wrp.Identifier); err != nil || beyond {
		t.Fatalf("a certificate issued from the record certifies nothing beyond it: %v, %v", beyond, err)
	}
	if err := autoApply(t, svc, repo, "req-remove", wrp.Identifier, removeSecondService); err != nil {
		t.Fatal(err)
	}
	if beyond, err := svc.AccessCertificateBeyondRecord(wrp.Identifier); err != nil || !beyond {
		t.Errorf("the access certificate still carries the support address and the domain of the removed service: %v, %v", beyond, err)
	}
}

// A change that an operator accepted replaces that access certificate, whatever it changes: the
// organisation is then certified as the record says.
func TestReviewedChangeAfterAnUnreviewedRemovalReplacesTheAccessCertificate(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := twoServiceOrganisation()
	register(t, svc, repo, "req-create", wrp)
	before := validWRPACs(t, repo, wrp.Identifier)
	if err := autoApply(t, svc, repo, "req-remove", wrp.Identifier, removeSecondService); err != nil {
		t.Fatal(err)
	}
	// The change touches nothing that an access certificate carries.
	if err := update(t, svc, repo, "req-purpose", wrp.Identifier, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.Services[0].IntendedUses[0].Purpose = []model.LanguageString{{Lang: "en", Value: "Another purpose"}}
	}); err != nil {
		t.Fatalf("a change accepted by an operator: %v", err)
	}
	after := validWRPACs(t, repo, wrp.Identifier)
	if len(after) != 1 || after[0].SerialHex == before[0].SerialHex {
		t.Fatalf("the access certificate is replaced by a change that an operator accepted: %+v", after)
	}
	if beyond, err := svc.AccessCertificateBeyondRecord(wrp.Identifier); err != nil || beyond {
		t.Errorf("the new access certificate certifies the record: %v, %v", beyond, err)
	}
}

// A removal that an operator accepted replaces the access certificate, as any accepted change of what
// it certifies.
func TestServiceRemovalAcceptedByAnOperatorReplacesTheAccessCertificate(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := twoServiceOrganisation()
	register(t, svc, repo, "req-create", wrp)
	before := validWRPACs(t, repo, wrp.Identifier)
	if err := update(t, svc, repo, "req-remove", wrp.Identifier, model.ReqTypeUpdateIdentity, removeSecondService); err != nil {
		t.Fatal(err)
	}
	after := validWRPACs(t, repo, wrp.Identifier)
	if len(after) != 1 || after[0].SerialHex == before[0].SerialHex {
		t.Errorf("the accepted removal must replace the access certificate: %+v", after)
	}
}

// After an accepted change of country the access certificate carries the identifier that follows from
// the accepted identity, not the identifier that an import stored with the record.
func TestAcceptedChangeOfCountryDropsTheStoredOrganisationIdentifier(t *testing.T) {
	e := registerLegacy(t, legacyIdentifier)
	defer e.cleanup()
	if err := update(t, e.svc, e.repo, "req-country", e.id, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.Country = "BE"
		w.LegalName = "Org Belgium"
	}); err != nil {
		t.Fatalf("a change of country accepted by an operator: %v", err)
	}
	const want = "NTRBE-000000109"
	now := validWRPACs(t, e.repo, e.id)
	if len(now) != 1 {
		t.Fatalf("one valid access certificate expected, got %+v", now)
	}
	if got := subjectOrganisation(t, e.repo, e.id, now[0].SerialHex); got != want {
		t.Errorf("the access certificate carries %q, the accepted identity gives %q", got, want)
	}
	if got := mustGet(t, e.repo, e.id).OrganizationIdentifier; got != "" {
		t.Errorf("the stored identifier is kept after the change of identity: %q", got)
	}
	for _, c := range validWRPRCs(t, e.repo, e.id) {
		raw, err := e.repo.GetWRPRCJWS(e.id, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if sub, _ := tokenClaims(t, string(raw))["sub"].(string); sub != want {
			t.Errorf("the registration certificate names the organisation %q, the access certificate %q", sub, want)
		}
	}
}

// A change that does not touch what the identifier is computed from (a new name) keeps the stored
// identifier that the access certificate carries: the identifier does not follow the name.
func TestAcceptedRenameKeepsTheStoredOrganisationIdentifier(t *testing.T) {
	e := registerLegacy(t, legacyIdentifier)
	defer e.cleanup()
	if err := update(t, e.svc, e.repo, "req-rename", e.id, model.ReqTypeUpdateIdentity, func(w *model.WalletRelyingParty) {
		w.LegalName = "Org renamed"
	}); err != nil {
		t.Fatalf("a rename accepted by an operator: %v", err)
	}
	now := validWRPACs(t, e.repo, e.id)
	if len(now) != 1 {
		t.Fatalf("one valid access certificate expected, got %+v", now)
	}
	if got := subjectOrganisation(t, e.repo, e.id, now[0].SerialHex); got != legacyIdentifier {
		t.Errorf("a rename changed the organisation identifier of the certificate: %q", got)
	}
}

// A change nobody reviewed that needs a registration certificate, under an access certificate that
// names the organisation by neither the stored nor the computed identifier, is refused with an error
// of its own: it is not the declarant's fault and it is not a failure of the signer.
func TestChangeWithoutReviewUnderAnAccessCertificateOfAnotherIdentifierIsTold(t *testing.T) {
	e := registerLegacy(t, "")
	defer e.cleanup()
	err := autoApply(t, e.svc, e.repo, "req-edit", e.id, editHeldUse)
	if !errors.Is(err, issuance.ErrAccessCertificateNamesAnotherOrganisation) {
		t.Fatalf("want ErrAccessCertificateNamesAnotherOrganisation, got %v", err)
	}
}

// The periodic renewal does not leave such an organisation unseen: it writes an audit row, once for
// the access certificate, and the registration certificates are not renewed.
func TestRenewalBlockedByTheAccessCertificateLeavesARow(t *testing.T) {
	e := registerLegacy(t, "")
	defer e.cleanup()
	later := e.inTheRenewalWindow(t)
	for run := 1; run <= 2; run++ {
		if n, err := later.RenewRegistrationCertificates(context.Background()); err != nil || n != 0 {
			t.Fatalf("run %d: renewed %d, err %v", run, n, err)
		}
	}
	rows := auditRows(t, e.repo, issuance.AuditRenewalBlocked, e.id)
	if len(rows) != 1 {
		t.Fatalf("one row for the access certificate that blocks the renewal, got %d", len(rows))
	}
	if rows[0].Details["reason"] == "" || rows[0].Details["serial"] == "" {
		t.Errorf("the row says why and for which access certificate: %v", rows[0].Details)
	}
}
