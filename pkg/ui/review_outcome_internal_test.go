// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func outcomeFixture(t *testing.T) (*UIHandler, *repository.FileRepository, *model.Request) {
	t.Helper()
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	stored := &model.Request{RequestID: "REQ-RACE-1", WRPIdentifier: "FR-SIREN-000000018", Type: model.ReqTypeUpdateIdentity, Status: model.ReqStatusUnderReview, SubmittedBy: "alice", UpdatedAt: now}
	if err := repo.SaveRequest(stored); err != nil {
		t.Fatal(err)
	}
	return &UIHandler{repo: repo}, repo, stored
}

func setOutcome(status, action string) func(*model.Request) (*model.AuditEntry, error) {
	return func(req *model.Request) (*model.AuditEntry, error) {
		req.Status = status
		return &model.AuditEntry{Timestamp: time.Now().UTC(), Actor: "oscar", Role: model.RoleOperator, Action: action, TargetType: "REQUEST", TargetID: req.RequestID, Result: "SUCCESS"}, nil
	}
}

// A refusal (or a request for more information) prepared while the request was under review must
// not overwrite the request once another operator has applied it, and leaves no audit row.
func TestReviewOutcome_DoesNotOverwriteAProcessedRequest(t *testing.T) {
	h, repo, stored := outcomeFixture(t)

	// While it is under review, the outcome is stored with its audit row.
	if _, err := h.reviewOutcome(context.Background(), stored.RequestID, setOutcome(model.ReqStatusNeedsSupplement, "REQUEST_INFO_REQUESTED")); err != nil {
		t.Fatalf("an outcome decided during the review must be stored: %v", err)
	}
	if rows, _ := repo.ListAudit(repository.AuditFilter{Action: "REQUEST_INFO_REQUESTED", TargetID: stored.RequestID}); len(rows) != 1 {
		t.Fatalf("the request for information is not in the audit log: %d rows", len(rows))
	}

	// Another operator applies the request; the first operator then refuses it.
	applied, _ := repo.GetRequest(stored.RequestID)
	applied.Status = model.ReqStatusApplied
	if err := repo.SaveRequest(applied); err != nil {
		t.Fatal(err)
	}
	_, err := h.reviewOutcome(context.Background(), stored.RequestID, setOutcome(model.ReqStatusRefused, "REQUEST_REFUSED"))
	if !errors.Is(err, repository.ErrRequestAlreadyProcessed) {
		t.Fatalf("a refusal after the application: got %v, want ErrRequestAlreadyProcessed", err)
	}
	if got, _ := repo.GetRequest(stored.RequestID); got == nil || got.Status != model.ReqStatusApplied {
		t.Fatalf("the applied request was overwritten: %+v", got)
	}
	if rows, _ := repo.ListAudit(repository.AuditFilter{Action: "REQUEST_REFUSED", TargetID: stored.RequestID}); len(rows) != 0 {
		t.Fatalf("a refusal that did not happen was audited: %d rows", len(rows))
	}
}

// updateRequest refuses a status the action does not apply to, takes a SUBMITTED request into
// review, and keeps a change made by another writer (a comment) that a stale copy would lose.
func TestUpdateRequest_StatusAndFreshCopy(t *testing.T) {
	h, repo, stored := outcomeFixture(t)
	ctx := context.Background()

	for _, status := range []string{model.ReqStatusApplied, model.ReqStatusRefused, model.ReqStatusAbandoned} {
		cur, _ := repo.GetRequest(stored.RequestID)
		cur.Status = status
		_ = repo.SaveRequest(cur)
		_, err := h.updateRequest(ctx, stored.RequestID, true, requestIsOpen, func(req *model.Request) (*model.AuditEntry, error) {
			req.Status = model.ReqStatusUnderReview
			return nil, nil
		})
		if !errors.Is(err, repository.ErrRequestAlreadyProcessed) {
			t.Fatalf("%s: got %v, want ErrRequestAlreadyProcessed", status, err)
		}
		if got, _ := repo.GetRequest(stored.RequestID); got.Status != status {
			t.Fatalf("%s request put back to %s", status, got.Status)
		}
	}

	// SUBMITTED is taken into review, and the change keeps what was stored meanwhile.
	cur, _ := repo.GetRequest(stored.RequestID)
	cur.Status = model.ReqStatusSubmitted
	_ = repo.SaveRequest(cur)
	got, err := h.updateRequest(ctx, stored.RequestID, true, requestInReview, func(req *model.Request) (*model.AuditEntry, error) {
		req.AssignedTo = "oscar"
		return nil, nil
	})
	if err != nil || got.Status != model.ReqStatusUnderReview || got.AssignedTo != "oscar" {
		t.Fatalf("a SUBMITTED request must be taken into review: %+v, %v", got, err)
	}
	if rows, _ := repo.ListAudit(repository.AuditFilter{Action: "REQUEST_TAKEN_IN_REVIEW", TargetID: stored.RequestID}); len(rows) != 1 {
		t.Fatalf("taking a request into review is not audited: %d rows", len(rows))
	}
}
