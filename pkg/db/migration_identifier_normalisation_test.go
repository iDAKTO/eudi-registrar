// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

func insertOrganisation(t *testing.T, ctx context.Context, exec func(string, ...any), id, identifiers string) {
	t.Helper()
	exec(`INSERT INTO wrp_entities (id, sub, country, legal_name, status, version, registered_at, updated_at, data)
	      VALUES ($1::varchar, $1::varchar, 'FR', 'x', 'REGISTERED', 1, now(), now(), $2::jsonb)`, id, identifiers)
}

// Migration 00008 rebuilds the lookup of identifiers with one normalisation (letters and digits,
// upper case), keeps it in step on insert, update and delete, and makes it unique.
func TestMigration00008_NormalisesIdentifiersAndKeepsTheLookupInStep(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)

	provider, err := newMigrationProvider(conn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 7); err != nil {
		t.Fatalf("migrating to version 7: %v", err)
	}
	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	// An organisation that exists before the migration, with punctuation and lower case.
	insertOrganisation(t, ctx, mustExec, "FR-SIREN-1", `{"identifiers":[{"type":" lei ","value":"ab-12.cd/3"},{"type":"VAT","value":"  "}]}`)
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
	if got := lookup("FR-SIREN-1"); got != "LEI|AB-12.CD/3" {
		t.Fatalf("before the migration the lookup is %q", got)
	}

	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatalf("migrating to the current version: %v", err)
	}
	if got := lookup("FR-SIREN-1"); got != "LEI|AB12CD3" {
		t.Fatalf("the lookup was not rebuilt: %q, want LEI|AB12CD3", got)
	}

	var same bool
	if err := conn.QueryRowContext(ctx, `SELECT wrp_normalize_identifier_value('000.000.018') = wrp_normalize_identifier_value('000000018')
	    AND wrp_normalize_identifier_value(' fr 12-ab ') = 'FR12AB'`).Scan(&same); err != nil || !same {
		t.Fatalf("normalisation: %v (err %v)", same, err)
	}

	// Insert, update, delete keep the lookup in step.
	insertOrganisation(t, ctx, mustExec, "FR-SIREN-2", `{"identifiers":[{"type":"eori","value":"fr 1.2"}]}`)
	if got := lookup("FR-SIREN-2"); got != "EORI|FR12" {
		t.Fatalf("after an insert: %q", got)
	}
	mustExec(`UPDATE wrp_entities SET data = '{"identifiers":[{"type":"EORI","value":"X-9"}]}'::jsonb WHERE id = 'FR-SIREN-2'`)
	if got := lookup("FR-SIREN-2"); got != "EORI|X9" {
		t.Fatalf("after an update: %q", got)
	}

	// Two organisations cannot hold the same identifier, whatever the punctuation and case;
	// the same identifier twice in one organisation is fine.
	if _, err := conn.ExecContext(ctx, `UPDATE wrp_entities SET data = '{"identifiers":[{"type":"LEI","value":"ab12 cd3"}]}'::jsonb WHERE id = 'FR-SIREN-2'`); err == nil {
		t.Fatal("two organisations hold the same identifier")
	}
	mustExec(`UPDATE wrp_entities SET data = '{"identifiers":[{"type":"LEI","value":"x1"},{"type":"LEI","value":"X-1"}]}'::jsonb WHERE id = 'FR-SIREN-2'`)
	if got := lookup("FR-SIREN-2"); got != "LEI|X1" {
		t.Fatalf("one organisation, one identifier twice: %q", got)
	}

	mustExec(`DELETE FROM wrp_entities WHERE id = 'FR-SIREN-1'`)
	if got := lookup("FR-SIREN-1"); got != "" {
		t.Fatalf("after a delete: %q", got)
	}
	// The identifier is free again.
	mustExec(`UPDATE wrp_entities SET data = '{"identifiers":[{"type":"LEI","value":"ab12 cd3"}]}'::jsonb WHERE id = 'FR-SIREN-2'`)
}

// The migration refuses to run, with a message, when two organisations of the register already
// share an identifier once punctuation is ignored; nothing is changed.
func TestMigration00008_StopsOnExistingConflicts(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	provider, err := newMigrationProvider(conn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 7); err != nil {
		t.Fatal(err)
	}
	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	insertOrganisation(t, ctx, mustExec, "A", `{"identifiers":[{"type":"LEI","value":"000.000.018"}]}`)
	insertOrganisation(t, ctx, mustExec, "B", `{"identifiers":[{"type":"LEI","value":"000000018"}]}`)

	err = RunMigrations(ctx, conn)
	if err == nil || !strings.Contains(err.Error(), "share an identifier") {
		t.Fatalf("expected the migration to stop on the conflict, got %v", err)
	}
	if v, _ := GetMigrationVersion(ctx, conn); v != 7 {
		t.Fatalf("schema version %d after a failed migration, want 7", v)
	}
	var n int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM wrp_identifier_index`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("the lookup was changed by a failed migration: %d rows (err %v)", n, err)
	}
}
