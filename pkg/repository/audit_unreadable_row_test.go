// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"context"
	"testing"
)

// An audit row that cannot be scanned stops the listing with an error: some callers decide on
// what the listing returns (the reason an account was deactivated, whether a renewal is held), and
// a row left out silently would change that decision.
func TestPostgresListAudit_AnUnreadableRowIsAnError(t *testing.T) {
	repo := setupTestPostgresRepo(t)
	if repo == nil {
		return
	}
	// The row is written in a transaction that is rolled back: the audit log is append-only, and
	// nothing of the row stays. Its actor_account_id is NULL, which the listing cannot read into text.
	probe := "AUDIT_UNREADABLE_PROBE"
	sentinel := context.Canceled
	err := repo.WithTx(context.Background(), func(tx Repository) error {
		pg := tx.(*PostgresRepository)
		if _, err := pg.qe().Exec(context.Background(), `INSERT INTO audit_log
			(actor_role, ip, user_agent, request_id, action, target_type, target_id, result, prev_hash, curr_hash)
			VALUES ('system', '127.0.0.1', 'test', 'req', $1, 'test', 'probe', 'SUCCESS', 'p', 'c')`, probe); err != nil {
			t.Fatalf("inserting the row: %v", err)
		}
		if got, err := tx.ListAudit(AuditFilter{Action: probe}); err == nil {
			t.Errorf("ListAudit returned %d rows and no error although a row could not be read", len(got))
		}
		return sentinel
	})
	if err != sentinel {
		t.Fatalf("transaction: %v", err)
	}
}
