// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/workflow"
)

// Outcome of an applied request, as the declarant is told about it: what the application recorded
// (see workflow.AppliedRecord).
const (
	appliedBoth      = workflow.AppliedBoth
	appliedWRPACOnly = workflow.AppliedWRPACOnly
	appliedWRPRCOnly = workflow.AppliedWRPRCOnly
	appliedNone      = workflow.AppliedNone
	appliedUnknown   = workflow.AppliedUnknown
)

// appliedOutcome tells which certificates the application of a request issued. An empty outcome
// means that nothing recorded tells: a request applied before this was recorded, or one that was
// not applied: the page then says no more than that the request was accepted.
func appliedOutcome(repo repository.Repository, req *model.Request) string {
	outcome, _ := workflow.AppliedRecord(repo, req)
	return outcome
}

// appliedRecord is appliedOutcome, and whether the operator confirmed the application under a
// measure.
func appliedRecord(repo repository.Repository, req *model.Request) (outcome string, confirmedUnderMeasure bool) {
	return workflow.AppliedRecord(repo, req)
}

// acceptanceBannerKey is the catalogue key of the banner the operator reads after an acceptance:
// it says what the application recorded, not what an acceptance usually does.
func acceptanceBannerKey(repo repository.Repository, req *model.Request) string {
	outcome, underMeasure := appliedRecord(repo, req)
	switch outcome {
	case appliedBoth:
		return "server.operator.accepted_issued_both"
	case appliedWRPACOnly:
		return "server.operator.accepted_issued_wrpac"
	case appliedWRPRCOnly:
		return "server.operator.accepted_issued_wrprc"
	case appliedNone:
		if underMeasure {
			return "server.operator.accepted_nothing_measure"
		}
		return "server.operator.accepted_nothing"
	}
	return "server.operator.accepted"
}

// appliedOutcomeOfAudit reads the outcome of the application of a request in audit rows.
func appliedOutcomeOfAudit(rows []*model.AuditEntry, requestID string) string {
	return workflow.AppliedOutcomeOfAudit(rows, requestID)
}

// acceptanceCommentBeforeOutcome is the comment that older requests carry in their history for
// an acceptance: it claims certificates that the decision may not have issued.
const acceptanceCommentBeforeOutcome = "Request accepted by the operator (WRPAC and WRPRC certificates issued)"

// acceptanceComment is the comment recorded in the history of an accepted request; what was
// issued is told by the outcome of the application, not by this text.
const acceptanceComment = "Request accepted by the operator"

// withoutIssuedClaim returns the request with the old acceptance comment replaced by the one
// that claims nothing; the stored request is not changed.
func withoutIssuedClaim(req *model.Request) *model.Request {
	if req == nil {
		return nil
	}
	found := false
	for _, entry := range req.History {
		if entry.Comment == acceptanceCommentBeforeOutcome {
			found = true
			break
		}
	}
	if !found {
		return req
	}
	out := *req
	out.History = append([]model.RequestHistoryEntry(nil), req.History...)
	for i := range out.History {
		if out.History[i].Comment == acceptanceCommentBeforeOutcome {
			out.History[i].Comment = acceptanceComment
		}
	}
	return &out
}
