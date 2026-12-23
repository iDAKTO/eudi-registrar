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

// lostCommitRepo runs the transaction to its end, stores everything, and then reports an error: the
// answer of a commit that succeeded was lost.
type lostCommitRepo struct {
	repository.Repository
	armed bool
}

func (r *lostCommitRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	err := r.Repository.WithTx(ctx, fn)
	if err == nil && r.armed {
		r.armed = false
		return errors.New("the answer of the commit was lost")
	}
	return err
}

// A resumption whose transaction reports an error after its body ran may have been committed: the
// status list positions it took are not given back, so that the next issuance cannot give a second
// valid certificate the same position.
func TestResume_PositionsAreKeptWhenTheCommitMayHaveSucceeded(t *testing.T) {
	_, repo, loader, cfg, tempDir := setupTestEnvironment(t)
	defer os.RemoveAll(tempDir)
	wrapped := &lostCommitRepo{Repository: repo}
	svc, err := issuance.NewService(wrapped, loader, cfg, tempDir)
	if err != nil {
		t.Fatal(err)
	}
	wrp := regressionWRP("000000109", "Org", false, "auth.org.example")
	register(t, svc, repo, "req-create", wrp)
	if err := svc.RevokeAllForWRP(wrp.Identifier, "suspension", "operator1"); err != nil {
		t.Fatal(err)
	}
	setStatus(t, repo, wrp.Identifier, model.WRPStatusSuspended)

	wrapped.armed = true
	if err := svc.ResumeWRPAndIssueNewCertificates(wrp.Identifier, "operator1"); err == nil {
		t.Fatal("expected the lost commit to be reported")
	}
	// The commit did succeed: the resumed certificate is stored, with its position.
	resumed := maxStatusIndex(t, repo, wrp.Identifier)
	if resumed < 0 {
		t.Fatal("the resumed certificate was not stored")
	}
	// A change that issues another certificate must not take the same position.
	if err := autoApply(t, svc, repo, "req-next", wrp.Identifier, addUse("next-use")); err != nil {
		t.Fatal(err)
	}
	seen := map[int]string{}
	for _, c := range validWRPRCs(t, repo, wrp.Identifier) {
		idx := storedIndex(t, repo, wrp.Identifier, c.ID)
		if other, dup := seen[idx]; dup {
			t.Fatalf("certificates %s and %s are valid with the same status list position %d", other, c.ID, idx)
		}
		seen[idx] = c.ID
	}
	if len(seen) != 2 {
		t.Errorf("want 2 valid certificates, got %d", len(seen))
	}
}
