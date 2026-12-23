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

// The outcome of a lift reports the access certificate that it issued as well as the registration
// certificates: the lift of the measure on an access certificate issues a new one, whose private key
// waits for its single download, and says so; the lift of a registration certificate issues no access
// certificate.
func TestLiftOutcome_ReportsTheAccessCertificateItIssued(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)

	var access model.CertificateHistoryEntry
	for _, c := range mustGet(t, repo, wrp.Identifier).Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" {
			access = c
		}
	}
	if access.ID == "" {
		t.Fatal("the organisation has no valid access certificate")
	}
	if err := svc.RevokeSingleCertificate(wrp.Identifier, access.ID, "abuse of the access certificate", "operator1"); err != nil {
		t.Fatal(err)
	}
	out, err := svc.LiftCertificateHoldOutcome(wrp.Identifier, access.ID, "reviewed", "operator1", model.RoleOperator, "")
	if err != nil {
		t.Fatalf("lift of the measure on the access certificate: %v", err)
	}
	var newAccess model.CertificateHistoryEntry
	for _, c := range mustGet(t, repo, wrp.Identifier).Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" {
			newAccess = c
		}
	}
	if newAccess.SerialHex == "" || newAccess.SerialHex == access.SerialHex {
		t.Fatalf("test set-up: a new access certificate was expected, got %q (was %q)", newAccess.SerialHex, access.SerialHex)
	}
	if out.IssuedAccess != newAccess.SerialHex {
		t.Errorf("the outcome reports the access certificate %q, the lift issued %q", out.IssuedAccess, newAccess.SerialHex)
	}
}

func TestLiftOutcome_ALiftOfARegistrationCertificateReportsNoAccessCertificate(t *testing.T) {
	svc, repo, id, withdrawn, cleanup := registerTwoUsesAndWithdrawTheFirst(t)
	defer cleanup()
	p, err := svc.PreviewCertificateHoldLift(id, withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc.LiftCertificateHoldOutcome(id, withdrawn, "reviewed", "operator1", model.RoleOperator, p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Issued) != 1 || out.IssuedAccess != "" {
		t.Errorf("outcome %+v: want one registration certificate and no access certificate", out)
	}
	_ = repo
}

// A lift refused because a measure was taken on the use after the page was drawn says so
// (ErrLiftMeasuresChanged), and one refused because the content to sign changed does not.
func TestLift_RefusalSaysWhetherTheMeasuresOrTheContentChanged(t *testing.T) {
	svc, repo, id, certs, cleanup := twoIntermediaries(t)
	defer cleanup()
	if err := svc.RevokeCertificateWithReason(id, certs[0], "cessationOfOperation", "first operator", "operatorA"); err != nil {
		t.Fatal(err)
	}
	page, err := svc.PreviewCertificateHoldLift(id, certs[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.RevokeCertificateWithReason(id, certs[1], "keyCompromise", "second operator: key stolen", "operatorC"); err != nil {
		t.Fatal(err)
	}
	if err := svc.LiftCertificateHold(id, certs[0], "reviewed", "operatorA", page.Digest); !errors.Is(err, issuance.ErrLiftMeasuresChanged) || !errors.Is(err, issuance.ErrLiftContentChanged) {
		t.Fatalf("a measure taken after the page was drawn: want ErrLiftMeasuresChanged (which is an ErrLiftContentChanged), got %v", err)
	}

	// The content of the use changes: the digest of the page is the digest of another content.
	w := mustGet(t, repo, id).Clone()
	w.Services[0].IntendedUses[0].Purpose = []model.LanguageString{{Lang: "en", Value: "A purpose edited after the page was drawn"}}
	if err := repo.SaveWRP(w); err != nil {
		t.Fatal(err)
	}
	fresh, err := svc.PreviewCertificateHoldLift(id, certs[0])
	if err != nil {
		t.Fatal(err)
	}
	w.Services[0].IntendedUses[0].Purpose = []model.LanguageString{{Lang: "en", Value: "Another purpose again"}}
	if err := repo.SaveWRP(w); err != nil {
		t.Fatal(err)
	}
	err = svc.LiftCertificateHold(id, certs[0], "reviewed", "operatorA", fresh.Digest)
	if !errors.Is(err, issuance.ErrLiftContentChanged) || errors.Is(err, issuance.ErrLiftMeasuresChanged) {
		t.Fatalf("a change of the content: want ErrLiftContentChanged and not ErrLiftMeasuresChanged, got %v", err)
	}
}
