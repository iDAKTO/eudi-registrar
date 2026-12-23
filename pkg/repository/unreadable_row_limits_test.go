// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// insertUnreadableRowOf adds a row that cannot be decoded, filed by account for the organisation.
func insertUnreadableRowOf(t *testing.T, repo *repository.PostgresRepository, id, account, org string) {
	t.Helper()
	if _, err := repo.Pool().Exec(context.Background(), `INSERT INTO registration_requests
		(id, type, status, wrp_identifier, applicant_email, created_at, updated_at, data, format_version, submitted_by)
		VALUES ($1, 'UPDATE_TRANSPARENCY', 'UNDER_REVIEW', $2, 'contact@example.org', now(), now(), '"not an object"'::jsonb, $3, $4)`,
		id, org, repository.CurrentFormatVersion, account); err != nil {
		t.Fatalf("inserting the unreadable row: %v", err)
	}
}

// The limits on the changes applied at once and on the changes held for an operator stop, and
// store nothing, when a row they have to count cannot be read: the row that belongs to the same
// account (another organisation) and the row that belongs to the same organisation (another
// account) each stop it. The error is returned, not taken for "no such change".
func TestChangeLimitsStopOnARowThatCannotBeRead(t *testing.T) {
	var pg *repository.PostgresRepository
	var cleanup func()
	for _, fix := range getRepoFixtures(t) {
		if fix.Name == "PostgresRepository" {
			r, c := fix.Setup(t)
			pg, cleanup = r.(*repository.PostgresRepository), c
		}
	}
	if pg == nil {
		t.Skip("PostgreSQL is not reachable")
	}
	defer cleanup()

	isHeld := func(r *model.Request) bool { return r.HeldReason != "" }
	prepare := func(r *model.Request) { r.HeldReason = "daily limit" }
	const account, org = "filer@example.org", "FR-SIREN-LIMITS-ORG"
	change := func(id string) *model.Request {
		return &model.Request{
			RequestID: id, Type: model.ReqTypeUpdateTransparency, Status: model.ReqStatusUnderReview,
			SubmittedBy: account, WRPIdentifier: org, CreatedAt: time.Now().UTC(), Proposed: model.WalletRelyingParty{Identifier: org},
		}
	}
	for name, row := range map[string]struct{ account, org string }{
		"a row of the same account for another organisation": {account, "FR-SIREN-LIMITS-ELSEWHERE"},
		"a row of another account for the same organisation": {"someone.else@example.org", org},
	} {
		t.Run(name, func(t *testing.T) {
			insertUnreadableRowOf(t, pg, "req-limits-unreadable", row.account, row.org)
			defer func() { _ = pg.DeleteRequest("req-limits-unreadable") }()

			err := repository.SaveAppliedChangeWithinLimits(context.Background(), pg, change("req-applied"), repository.AppliedChangeLimits{})
			if err == nil {
				t.Error("a change was applied although the changes it is counted with cannot all be read")
			}
			if _, gerr := pg.GetRequest("req-applied"); !errors.Is(gerr, repository.ErrNotFound) {
				t.Errorf("the refused change was stored: %v", gerr)
			}
			err = repository.SaveHeldRequestWithinLimits(context.Background(), pg, change("req-held"), isHeld, prepare, nil)
			if err == nil {
				t.Error("a change was held although the changes it is counted with cannot all be read")
			}
			if _, gerr := pg.GetRequest("req-held"); !errors.Is(gerr, repository.ErrNotFound) {
				t.Errorf("the refused held change was stored: %v", gerr)
			}
		})
	}
	// Without the unreadable row both go through.
	if err := repository.SaveAppliedChangeWithinLimits(context.Background(), pg, change("req-applied-ok"), repository.AppliedChangeLimits{}); err != nil {
		t.Errorf("a change with readable rows only: %v", err)
	}
}
