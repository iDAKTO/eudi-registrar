// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"testing"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/repository"
)

// failingTx makes every transaction fail, as a database that went away after the signer was called.
type failingTx struct {
	repository.Repository
}

func (failingTx) WithTx(context.Context, func(repository.Repository) error) error {
	return errors.New("storage unavailable")
}

// A write that loses against a concurrent one is started again: the certificates that the first
// attempt signed are used again, not signed again (with a remote signer each signature is a valid
// certificate that cannot be taken back).
func TestApply_ARetryUsesTheCertificatesAlreadySigned(t *testing.T) {
	svc, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)

	wrapped := &deliverOnRead{Repository: repo, target: wrp.Identifier, times: 2}
	racing, err := issuance.NewService(wrapped, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	counting := &configurableIssuer{baseIssuer: racing.Issuer()}
	racing.SetIssuer(counting)
	wrapped.times = 2
	if err := addUseAutoApplied(t, racing, repo, "req-second-use", wrp.Identifier, "second-use"); err != nil {
		t.Fatal(err)
	}
	if counting.wrprcCallCount != 1 {
		t.Errorf("the registration certificate was signed %d times for one change, want 1", counting.wrprcCallCount)
	}
	if n := len(validWRPRCs(t, repo, wrp.Identifier)); n != 2 {
		t.Errorf("want 2 valid certificates, got %d", n)
	}
}

// When the transaction fails for good after the signer was called, the certificates that were
// signed are revoked: a registration certificate in the status list, an access certificate on the
// CRL. Nothing valid is left that the register does not know.
func TestApply_CertificatesSignedForAFailedWriteAreRevoked(t *testing.T) {
	_, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	broken, err := issuance.NewService(failingTx{repo}, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	req := regressionRequest(t, repo, "req-create", wrp)
	validateAllDomains(req)
	saveValidated(t, repo, req)
	if err := broken.ApplyAcceptedRequest(req, "operator1"); err == nil {
		t.Fatal("the application must fail")
	}
	if got, _ := repo.GetWRP(wrp.Identifier); got != nil {
		t.Fatal("test set-up: nothing may be written")
	}

	if n := len(revokedIndices(t, broken)); n != 1 {
		t.Errorf("the registration certificate that was signed and not recorded must be revoked in the status list, got %d revoked position(s)", n)
	}
	crl, err := x509.ParseRevocationList(broken.GetCRL())
	if err != nil {
		t.Fatal(err)
	}
	if len(crl.RevokedCertificateEntries) != 1 {
		t.Errorf("the access certificate that was signed and not recorded must be on the CRL, got %d entries", len(crl.RevokedCertificateEntries))
	}
	rows, _ := repo.ListAudit(repository.AuditFilter{Action: "ORPHAN_CERTIFICATE", TargetID: wrp.Identifier})
	if len(rows) != 2 {
		t.Errorf("each orphan must be audited, got %d rows", len(rows))
	}
}
