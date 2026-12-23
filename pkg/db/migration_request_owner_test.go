// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Migration 00007 fills the submitting account of the requests that exist from their stored
// document (not from the contact address), builds the lookup of identifiers for the
// organisations that exist, and keeps both up to date when a replica of the previous version
// (which does not know the new column) writes.
func TestMigration00007_BackfillsAndKeepsTheColumnsInStep(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)

	provider, err := newMigrationProvider(conn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 6); err != nil {
		t.Fatalf("migrating to version 6: %v", err)
	}
	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	insertRequest := func(id, account, contact string) {
		mustExec(`INSERT INTO registration_requests (id, type, status, wrp_identifier, applicant_email, data)
		          VALUES ($1::varchar, 'CREATE', 'UNDER_REVIEW', $1::varchar, $2, jsonb_build_object('submittedBy', $3::text))`, id, contact, account)
	}
	insertWRP := func(id, identifiers string) {
		mustExec(`INSERT INTO wrp_entities (id, sub, country, legal_name, status, version, registered_at, updated_at, data)
		          VALUES ($1::varchar, $1::varchar, 'FR', 'x', 'REGISTERED', 1, now(), now(), $2::jsonb)`, id, identifiers)
	}
	insertRequest("req-old", "alice@example.org", "contact@company.example")
	insertWRP("FR-SIREN-1", `{"identifiers":[{"type":" lei ","value":"ab 12 cd"},{"type":"VAT","value":""}]}`)
	insertWRP("FR-SIREN-2", `{"identifiers":"not an array"}`)

	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatalf("migrating to the current version: %v", err)
	}

	var submittedBy string
	if err := conn.QueryRowContext(ctx, `SELECT submitted_by FROM registration_requests WHERE id = 'req-old'`).Scan(&submittedBy); err != nil || submittedBy != "alice@example.org" {
		t.Fatalf("backfilled submitted_by = %q (err %v), want the account, not the contact address", submittedBy, err)
	}
	lookup := func(id string) string {
		t.Helper()
		rows, err := conn.QueryContext(ctx, `SELECT id_type || '|' || id_value FROM wrp_identifier_index WHERE entity_id = $1 ORDER BY 1`, id)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return strings.Join(out, ",")
	}
	if got := lookup("FR-SIREN-1"); got != "LEI|AB12CD" {
		t.Fatalf("backfilled identifiers = %q, want LEI|AB12CD (upper case, spaces removed, empty values skipped)", got)
	}
	if got := lookup("FR-SIREN-2"); got != "" {
		t.Fatalf("a document with no list of identifiers has no entry, got %q", got)
	}

	// A replica of the previous version inserts a request without the new column.
	insertRequest("req-new", "bob@example.org", "")
	if err := conn.QueryRowContext(ctx, `SELECT submitted_by FROM registration_requests WHERE id = 'req-new'`).Scan(&submittedBy); err != nil || submittedBy != "bob@example.org" {
		t.Fatalf("submitted_by of a row written without it = %q (err %v)", submittedBy, err)
	}
	// ... and changes the identifiers of an organisation.
	mustExec(`UPDATE wrp_entities SET data = '{"identifiers":[{"type":"EORI","value":"fr 1"}]}'::jsonb WHERE id = 'FR-SIREN-1'`)
	if got := lookup("FR-SIREN-1"); got != "EORI|FR1" {
		t.Fatalf("identifiers after a change = %q, want EORI|FR1", got)
	}
}

// Every migration after the sixth bounds the time it waits for a lock: a migration that queues
// behind a long transaction would block every writer queued behind it.
func TestMigrationsAfterTheSixthSetALockTimeout(t *testing.T) {
	entries, err := EmbedMigrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") || name < "00007" {
			continue
		}
		content, err := EmbedMigrations.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(content), "SET LOCAL lock_timeout") {
			t.Errorf("%s does not set a lock_timeout", name)
		}
	}
}

// The connection of the migration command waits at most 30 seconds for a lock, so that a
// migration that queues behind a long transaction gives up instead of blocking every writer.
func TestOpenSQLDB_BoundsTheWaitForALock(t *testing.T) {
	cfg := scratchDatabase(t)
	conn := openScratch(t, cfg)
	var got string
	if err := conn.QueryRow("SHOW lock_timeout").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "30s" {
		t.Fatalf("lock_timeout = %q, want 30s", got)
	}
}
