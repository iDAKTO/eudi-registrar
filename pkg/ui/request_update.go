// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"errors"
	"net/http"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// Every route that changes a stored request after it was filed goes through the functions of
// this file. The change is made on a copy of the request that was read again after the row was
// locked, inside the transaction that stores it, and only if the status at that moment allows
// the action. A save that races with a decision therefore never puts an applied, refused or
// abandoned request back to an open state, and never loses a comment added meanwhile.

// requestIsOpen reports whether the request still awaits a decision or an answer of the declarant.
func requestIsOpen(req *model.Request) bool {
	switch req.Status {
	case model.ReqStatusSubmitted, model.ReqStatusUnderReview, model.ReqStatusNeedsSupplement:
		return true
	default:
		return false
	}
}

// requestInReview reports whether the request is with the operator.
func requestInReview(req *model.Request) bool {
	return req.Status == model.ReqStatusSubmitted || req.Status == model.ReqStatusUnderReview
}

// takeIntoReview moves a request that is still SUBMITTED to UNDER_REVIEW, in memory. A request
// filed from the domain-names page by an earlier version was stored in the first state and
// nothing ever moved it, so no operator could decide it. It reports whether the status changed.
func takeIntoReview(req *model.Request, now time.Time) bool {
	if req.Status != model.ReqStatusSubmitted {
		return false
	}
	req.History = append(req.History, model.RequestHistoryEntry{
		At:      now,
		By:      "system",
		From:    model.ReqStatusSubmitted,
		To:      model.ReqStatusUnderReview,
		Comment: "Request taken into review (it was filed without being sent to the operators)",
	})
	req.Status = model.ReqStatusUnderReview
	req.UpdatedAt = now
	return true
}

// auditEntry builds the audit row of an action of a signed-in user on a request.
func (h *UIHandler) auditEntry(r *http.Request, user *model.User, action, requestID string, details map[string]string) *model.AuditEntry {
	e := &model.AuditEntry{
		Timestamp:  time.Now().UTC(),
		Action:     action,
		TargetType: "REQUEST",
		TargetID:   requestID,
		RequestID:  requestID,
		Result:     "SUCCESS",
		Details:    details,
	}
	if user != nil {
		e.Actor, e.Role = user.Username, user.Role
	}
	if r != nil {
		e.IP, e.UserAgent = auth.ClientIP(r), r.UserAgent()
	}
	return e
}

// updateRequest runs change on the locked, freshly read request, then stores it and the audit
// row that change returns (nil for none) in the same transaction. allowed is evaluated on the
// locked copy; a request in another status is refused with repository.ErrRequestAlreadyProcessed
// and nothing is written. With takeOver, a request still SUBMITTED is first moved to
// UNDER_REVIEW (takeIntoReview), and allowed sees it in that state.
func (h *UIHandler) updateRequest(ctx context.Context, reqID string, takeOver bool, allowed func(*model.Request) bool, change func(req *model.Request) (*model.AuditEntry, error)) (*model.Request, error) {
	var stored *model.Request
	err := h.repo.WithTx(ctx, func(tx repository.Repository) error {
		req, err := tx.LockRequest(ctx, reqID)
		if err != nil {
			return err
		}
		promoted := false
		if takeOver {
			promoted = takeIntoReview(req, time.Now().UTC())
		}
		if allowed != nil && !allowed(req) {
			return repository.ErrRequestAlreadyProcessed
		}
		var audit *model.AuditEntry
		if change != nil {
			if audit, err = change(req); err != nil {
				return err
			}
		}
		if err := tx.SaveRequest(req); err != nil {
			return err
		}
		if promoted {
			if err := repository.RecordAudit(tx, &model.AuditEntry{
				Timestamp: time.Now().UTC(), Actor: "system", Role: "system",
				Action: "REQUEST_TAKEN_IN_REVIEW", TargetType: "REQUEST", TargetID: reqID, RequestID: reqID, Result: "SUCCESS",
				Details: map[string]string{"wrp_id": req.WRPIdentifier, "from_status": model.ReqStatusSubmitted},
			}); err != nil {
				return err
			}
		}
		if audit != nil {
			if err := repository.RecordAudit(tx, audit); err != nil {
				return err
			}
		}
		stored = req
		return nil
	})
	if err != nil {
		return nil, err
	}
	return stored, nil
}

// reviewOutcome moves a request that is under review to the outcome that apply sets (a refusal
// or a request for more information) and writes the audit row that apply returns in the same
// transaction: the outcome and its trace are stored together or not at all. The request is
// locked and must still be under review, so that an outcome decided on a stale page cannot
// overwrite an application made meanwhile by another operator.
func (h *UIHandler) reviewOutcome(ctx context.Context, reqID string, apply func(req *model.Request) (*model.AuditEntry, error)) (*model.Request, error) {
	var stored *model.Request
	err := h.repo.WithTx(ctx, func(tx repository.Repository) error {
		req, err := tx.LockRequestForReview(ctx, reqID)
		if err != nil {
			return err
		}
		audit, err := apply(req)
		if err != nil {
			return err
		}
		if err := tx.SaveRequest(req); err != nil {
			return err
		}
		if err := repository.RecordAudit(tx, audit); err != nil {
			return err
		}
		stored = req
		return nil
	})
	if err != nil {
		return nil, err
	}
	return stored, nil
}

// requestUpdateStatus answers the failure of updateRequest or reviewOutcome with the status the
// page shows: 404 for an unknown request, 409 for a request that is no longer in a state where
// the action applies. It returns false when err is neither.
func (h *UIHandler) requestUpdateStatus(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case isNotFound(err):
		h.httpError(w, r, http.StatusNotFound, "server.error.request_not_found")
	case isProcessed(err):
		h.httpError(w, r, http.StatusConflict, "server.operator.processed_concurrently")
	default:
		return false
	}
	return true
}

func isNotFound(err error) bool { return err != nil && errors.Is(err, repository.ErrNotFound) }
func isProcessed(err error) bool {
	return err != nil && errors.Is(err, repository.ErrRequestAlreadyProcessed)
}
