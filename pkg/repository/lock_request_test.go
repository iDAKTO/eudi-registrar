// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// LockRequest returns a fresh copy of a request in any status (unlike LockRequestForReview, which
// only locks a request under review), and ErrNotFound for an unknown one.
func checkLockRequest(t *testing.T, repo Repository) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	req := &model.Request{RequestID: "req-lock-1", WRPIdentifier: "FR-SIREN-000000018", Type: model.ReqTypeUpdateIdentity, Status: model.ReqStatusNeedsSupplement, SubmittedBy: "alice", CreatedAt: now, UpdatedAt: now}
	if err := repo.SaveRequest(req); err != nil {
		t.Fatalf("SaveRequest: %v", err)
	}
	t.Cleanup(func() { _ = repo.DeleteRequest(req.RequestID) })

	err := repo.WithTx(ctx, func(tx Repository) error {
		if _, err := tx.LockRequestForReview(ctx, req.RequestID); !errors.Is(err, ErrRequestAlreadyProcessed) {
			t.Errorf("LockRequestForReview on INFO_REQUIRED: %v, want ErrRequestAlreadyProcessed", err)
		}
		got, err := tx.LockRequest(ctx, req.RequestID)
		if err != nil {
			return err
		}
		if got.Status != model.ReqStatusNeedsSupplement || got.SubmittedBy != "alice" {
			t.Errorf("LockRequest returned %+v", got)
		}
		got.Status = model.ReqStatusAbandoned
		return tx.SaveRequest(got)
	})
	if err != nil {
		t.Fatalf("transaction: %v", err)
	}
	if stored, _ := repo.GetRequest(req.RequestID); stored == nil || stored.Status != model.ReqStatusAbandoned {
		t.Fatalf("the change made under the lock was not stored: %+v", stored)
	}
	if _, err := repo.LockRequest(ctx, "req-unknown"); !errors.Is(err, ErrNotFound) {
		t.Errorf("LockRequest on an unknown request: %v, want ErrNotFound", err)
	}
}

func TestFileRepository_LockRequest(t *testing.T) {
	repo, err := NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	checkLockRequest(t, repo)
}

func TestPostgresRepository_LockRequest(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	checkLockRequest(t, repo)
}
