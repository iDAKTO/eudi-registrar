// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"errors"
	"os"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
)

// A change that arrives while a suspension is being recorded waits for it: the revocation, the check
// and the status change are one critical section, so the change finds the organisation suspended and
// is refused, and the organisation is not left suspended with a valid certificate.
func TestRevokeAllThen_ARacingChangeCannotIssueBeforeTheStatusChanges(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)

	applied := make(chan error, 1)
	err := svc.RevokeAllForWRPThen(wrp.Identifier, "suspension", "operator1", func() error {
		// The status is still REGISTERED here: without the critical section this change would be
		// applied and issue a certificate for the new use.
		go func() {
			applied <- autoApply(t, svc, repo, "req-racing", wrp.Identifier, addUse("racing-use"))
		}()
		select {
		case err := <-applied:
			t.Errorf("the change was applied inside the critical section: %v", err)
		case <-time.After(500 * time.Millisecond):
		}
		setStatus(t, repo, wrp.Identifier, model.WRPStatusSuspended)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-applied; !errors.Is(err, issuance.ErrWRPNotActive) {
		t.Fatalf("the racing change must find the organisation suspended, got %v", err)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 0 {
		t.Errorf("%d registration certificate(s) are valid on a suspended organisation", n)
	}
	if n := len(validWRPACs(t, repo, wrp.Identifier)); n != 0 {
		t.Errorf("%d access certificate(s) are valid on a suspended organisation", n)
	}
}

// When the status cannot be recorded, the certificates stay revoked and the error is returned.
func TestRevokeAllThen_AFailedRecordLeavesTheCertificatesRevoked(t *testing.T) {
	svc, repo, _, _, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	boom := errors.New("cannot record")
	if err := svc.RevokeAllForWRPThen(wrp.Identifier, "cancellation", "operator1", func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("want the error of the record step, got %v", err)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)) + len(validWRPACs(t, repo, wrp.Identifier)); n != 0 {
		t.Errorf("%d certificate(s) still valid after the revocation", n)
	}
}
