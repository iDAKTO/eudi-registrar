// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"eudi-registrar/pkg/repository"
)

// insertUnreadableRequest adds a row that the listing cannot decode: its columns are those of an
// open identity request of the account, its record is not an object (or comes from a newer format).
func insertUnreadableRequest(t *testing.T, repo *repository.PostgresRepository, id, account, status, record string, format int) {
	t.Helper()
	if _, err := repo.Pool().Exec(context.Background(), `INSERT INTO registration_requests
		(id, type, status, wrp_identifier, applicant_email, created_at, updated_at, data, format_version, submitted_by)
		VALUES ($1, 'CREATE', $2, 'FR-SIREN-UNREADABLE', 'contact@example.org', now(), now(), $3::jsonb, $4, $5)`,
		id, status, record, format, account); err != nil {
		t.Fatalf("inserting the unreadable row: %v", err)
	}
}

// A request row that cannot be read is an error, never a request that silently does not exist:
// the list feeds the bound on open requests, the refused-submission limit and the rule of one open
// request per organisation. The readable rows are still returned with the error, so that a page
// that ignores the error keeps listing them, and a pass that must go on without the row asks for
// SkipUnreadable.
func TestPostgresListRequests_AnUnreadableRowIsNotSkippedSilently(t *testing.T) {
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

	const account = "filer@example.org"
	for _, id := range []string{"req-readable-1", "req-readable-2"} {
		if err := pg.SaveRequest(openIdentityRequest(id, "FR-SIREN-"+strings.ToUpper(id), account, "")); err != nil {
			t.Fatal(err)
		}
	}
	for name, row := range map[string]struct {
		record string
		format int
	}{
		"record that does not decode": {`"not an object"`, repository.CurrentFormatVersion},
		"format of a newer binary":    {`{}`, 99},
	} {
		t.Run(name, func(t *testing.T) {
			insertUnreadableRequest(t, pg, "req-unreadable", account, "UNDER_REVIEW", row.record, row.format)
			defer func() { _ = pg.DeleteRequest("req-unreadable") }()

			got, total, err := pg.ListRequests(repository.RequestFilter{SubmittedBy: account})
			if err == nil || !strings.Contains(err.Error(), "req-unreadable") {
				t.Fatalf("ListRequests = %d requests, err %v; want an error that names the row", len(got), err)
			}
			if len(got) != 2 || total != 3 {
				t.Errorf("the readable requests must come with the error: %d requests, total %d; want 2 and 3", len(got), total)
			}

			got, total, err = pg.ListRequests(repository.RequestFilter{SubmittedBy: account, SkipUnreadable: true})
			if err != nil || len(got) != 2 || total != 3 {
				t.Errorf("SkipUnreadable: %d requests, total %d, err %v; want 2, 3 and no error", len(got), total, err)
			}

			// The number of open requests is counted by the database: a row that cannot be
			// decoded is counted, and does not stop the account from reading its own count.
			if n, err := repository.CountOpenIdentityRequests(pg, account); err != nil || n != 3 {
				t.Errorf("CountOpenIdentityRequests = %d, %v; want 3 (the unreadable row counts) and no error", n, err)
			}
			// What decides on the content of the rows stops instead of guessing.
			filed := openIdentityRequest("req-new", "FR-SIREN-NEW", account, "")
			if err := repository.SaveRequestWithinLimits(context.Background(), pg, filed, nil); err == nil {
				t.Error("an open request was filed although the open requests of the account cannot all be read")
			}
			if _, err := pg.GetRequest("req-new"); !errors.Is(err, repository.ErrNotFound) {
				t.Errorf("the refused request was stored: %v", err)
			}
		})
	}

	t.Run("refused submissions", func(t *testing.T) {
		insertUnreadableRequest(t, pg, "req-unreadable-refused", account, "AUTO_REJECTED", `"not an object"`, repository.CurrentFormatVersion)
		defer func() { _ = pg.DeleteRequest("req-unreadable-refused") }()
		if err := repository.CheckRefusedSubmissionLimit(pg, account); err == nil {
			t.Error("the refused-submission limit was judged on a list that left a row out")
		}
	})

	t.Run("an account with readable rows only is not affected", func(t *testing.T) {
		if _, _, err := pg.ListRequests(repository.RequestFilter{SubmittedBy: "someone.else@example.org"}); err != nil {
			t.Fatal(err)
		}
		other := openIdentityRequest("req-other", "FR-SIREN-OTHER", "someone.else@example.org", "")
		if err := repository.SaveRequestWithinLimits(context.Background(), pg, other, nil); err != nil {
			t.Fatalf("an account that has no unreadable request is stopped: %v", err)
		}
	})
}
