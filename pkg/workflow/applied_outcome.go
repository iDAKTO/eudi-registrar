// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow

import (
	"strconv"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// What the application of an accepted request issued. The banner of the operator, the page of the
// declarant and the notice of the acceptance all tell it from the same record, the audit row that
// the application writes in its own transaction.
const (
	AppliedBoth      = "both"
	AppliedWRPACOnly = "wrpac"
	AppliedWRPRCOnly = "wrprc"
	AppliedNone      = "none"
	// AppliedUnknown means that nothing recorded tells: a request applied before the outcome was
	// recorded, or one that was not applied.
	AppliedUnknown = ""
)

// MaxApplicationRowsRead bounds the audit rows of applications read for one page or one notice.
const MaxApplicationRowsRead = 500

// AppliedRecord tells which certificates the application of a request issued, from what the
// application recorded in the audit log (the request identifier, whether an access certificate was
// issued, how many registration certificates), and whether an operator confirmed the application
// under a measure (the record then names who confirmed it).
func AppliedRecord(repo repository.Repository, req *model.Request) (outcome string, confirmedUnderMeasure bool) {
	if repo == nil || req == nil || req.RequestID == "" {
		return AppliedUnknown, false
	}
	rows, err := repo.ListAudit(repository.AuditFilter{
		Action: "APPLY_REQUEST", TargetType: "WRP", TargetID: req.WRPIdentifier, Limit: MaxApplicationRowsRead,
	})
	if err != nil {
		return AppliedUnknown, false
	}
	for _, row := range rows {
		if row != nil && row.Details["requestId"] == req.RequestID {
			return AppliedOutcomeOfAudit(rows, req.RequestID), row.Details["measureConfirmedBy"] != ""
		}
	}
	return AppliedUnknown, false
}

// AppliedOutcomeOfAudit reads the outcome of the application of a request in audit rows.
func AppliedOutcomeOfAudit(rows []*model.AuditEntry, requestID string) string {
	for _, row := range rows {
		if row == nil || row.Details["requestId"] != requestID {
			continue
		}
		issuedWRPAC, hasWRPAC := row.Details["wrpacIssued"]
		issuedWRPRC, hasWRPRC := row.Details["wrprcIssued"]
		if !hasWRPAC || !hasWRPRC {
			return AppliedUnknown
		}
		count, err := strconv.Atoi(issuedWRPRC)
		if err != nil || count < 0 || (issuedWRPAC != "true" && issuedWRPAC != "false") {
			return AppliedUnknown
		}
		wrpac, wrprc := issuedWRPAC == "true", count > 0
		switch {
		case wrpac && wrprc:
			return AppliedBoth
		case wrpac:
			return AppliedWRPACOnly
		case wrprc:
			return AppliedWRPRCOnly
		}
		return AppliedNone
	}
	return AppliedUnknown
}
