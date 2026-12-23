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
)

// The lift of a measure on a use under one service is the consent of the operator for that use under
// that service. The same use identifier under another service, which has no certificate, is not
// confirmed by it, although another measure stands: nothing is issued for it and the lift is refused.
func TestLiftDoesNotConfirmTheSameUseUnderAnotherService(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	extra := wrp.Services[0].IntendedUses[0]
	extra.IntendedUseID = "use-b"
	wrp.Services[0].IntendedUses = append(wrp.Services[0].IntendedUses, extra)
	register(t, svc, repo, "req-create", wrp)
	var lifted, other string
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		switch c.IUseID {
		case "shared-use":
			lifted = c.ID
		case "use-b":
			other = c.ID
		}
	}
	if lifted == "" || other == "" {
		t.Fatalf("set-up: two certificates expected: %q, %q", lifted, other)
	}
	// The second service has the same use identifier and no certificate: it came with the record and
	// nobody reviewed it.
	cur := mustGet(t, repo, wrp.Identifier).Clone()
	second := cur.Services[0]
	second.ServiceIdentifier = "srv-02"
	second.DNSNames = append([]string{}, cur.Services[0].DNSNames...)
	second.IntendedUses = []model.IntendedUse{cur.Services[0].IntendedUses[0]}
	cur.Services = append(cur.Services, second)
	if err := repo.SaveWRP(cur); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{lifted, other} {
		if err := svc.RevokeCertificateWithReason(wrp.Identifier, id, "cessationOfOperation", "withdrawn by the test", "operator1"); err != nil {
			t.Fatal(err)
		}
	}

	err := liftHold(t, svc, wrp.Identifier, lifted, "reviewed")
	if err == nil || !strings.Contains(err.Error(), issuance.ErrNewUseUnderOperatorMeasure.Error()) {
		t.Errorf("the lift would issue a certificate for the use under srv-02, which nobody confirmed: want a refusal that names the measure, got %v", err)
	}
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		if c.ServiceID == "srv-02" {
			t.Errorf("the lift issued a certificate for the use under another service: %s", c.ID)
		}
	}
	if !holdOf(t, repo, wrp.Identifier, lifted).OperatorHold {
		t.Error("a lift that is refused cleared the measure")
	}
}

// A lift is bound to the measures it clears by their identities, not by their number. The measure on a
// use is lifted and the certificate issued in its place is withdrawn again: one measure stands, as
// before, with the same content to sign. The page drawn for the first measure does not lift the second.
func TestLiftDigestOfAnEarlierMeasureDoesNotLiftALaterOne(t *testing.T) {
	svc, repo, _, _, dir := setupTestEnvironment(t)
	defer os.RemoveAll(dir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	first := validWRPRCs(t, repo, wrp.Identifier)[0].ID
	if err := svc.RevokeCertificateWithReason(wrp.Identifier, first, "cessationOfOperation", "first withdrawal", "operator1"); err != nil {
		t.Fatal(err)
	}
	p1, err := svc.PreviewCertificateHoldLift(wrp.Identifier, first)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.LiftCertificateHold(wrp.Identifier, first, "reviewed", "operator1", p1.Digest); err != nil {
		t.Fatal(err)
	}
	second := validWRPRCs(t, repo, wrp.Identifier)[0].ID
	if err := svc.RevokeCertificateWithReason(wrp.Identifier, second, "privilegeWithdrawn", "second withdrawal, another reason", "operator2"); err != nil {
		t.Fatal(err)
	}
	p2, err := svc.PreviewCertificateHoldLift(wrp.Identifier, second)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Digest == p2.Digest {
		t.Error("the digest of the lift is the same for two different measures on the same content")
	}
	if err := svc.LiftCertificateHold(wrp.Identifier, second, "stale page", "operator1", p1.Digest); !errors.Is(err, issuance.ErrLiftContentChanged) {
		t.Errorf("the digest of the first measure lifts the second: want ErrLiftContentChanged, got %v", err)
	}
	if !holdOf(t, repo, wrp.Identifier, second).OperatorHold {
		t.Error("a refused lift cleared the measure")
	}
}
