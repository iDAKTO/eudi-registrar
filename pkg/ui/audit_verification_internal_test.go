// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"errors"
	"testing"

	"eudi-registrar/pkg/repository"
)

// countingRepo counts the verifications of the audit chain; it chains its log like PostgreSQL.
type countingRepo struct {
	repository.Repository
	calls int
	err   error
}

func (c *countingRepo) VerifyAuditChain(context.Context) (int64, error) {
	c.calls++
	return 42, c.err
}

// Viewing the audit page never verifies the chain; a verification is run on demand,
// its result is kept with its time, and repeated requests do not repeat the work.
func TestAuditChain_VerifiedOnDemandOnly(t *testing.T) {
	repo := &countingRepo{}
	h := &UIHandler{repo: repo}

	for i := 0; i < 3; i++ {
		v := h.auditChainView("en")
		if v.Integrity != "NOT_VERIFIED" || v.VerifiedAt != "" {
			t.Fatalf("before any verification: %+v", v)
		}
	}
	if repo.calls != 0 {
		t.Fatalf("viewing the page verified the chain %d time(s)", repo.calls)
	}

	h.verifyAuditChain(context.Background())
	h.verifyAuditChain(context.Background()) // within the minimum interval: the same result
	if repo.calls != 1 {
		t.Fatalf("two quick requests ran %d verifications, want 1", repo.calls)
	}
	for i := 0; i < 3; i++ {
		if v := h.auditChainView("en"); v.Integrity != "VALID" || v.VerifiedAt == "" || v.Count != 42 {
			t.Fatalf("after a verification: %+v", v)
		}
	}
	if repo.calls != 1 {
		t.Fatalf("viewing the page verified the chain again: %d calls", repo.calls)
	}
}

func TestAuditChain_BrokenChainIsReported(t *testing.T) {
	repo := &countingRepo{err: errors.New("hash mismatch at record 7")}
	h := &UIHandler{repo: repo}
	h.verifyAuditChain(context.Background())
	if v := h.auditChainView("en"); v.Integrity != "BROKEN" || v.Tone != "bad" || v.VerifiedAt == "" {
		t.Fatalf("a broken chain must be reported with its time: %+v", v)
	}
}

// A verification cancelled by the caller is not a result.
func TestAuditChain_CancelledVerificationIsNotRecorded(t *testing.T) {
	repo := &countingRepo{err: context.Canceled}
	h := &UIHandler{repo: repo}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h.verifyAuditChain(ctx)
	if v := h.auditChainView("en"); v.Integrity != "NOT_VERIFIED" {
		t.Fatalf("a cancelled verification was recorded: %+v", v)
	}
}
