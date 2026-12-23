// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

func migrateTo(t *testing.T, ctx context.Context, conn *sql.DB, version int64) {
	t.Helper()
	provider, err := newMigrationProvider(conn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, version); err != nil {
		t.Fatalf("migrating to version %d: %v", version, err)
	}
}

func schemaVersion(t *testing.T, ctx context.Context, conn *sql.DB) int64 {
	t.Helper()
	var v int64
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(max(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Data written by the previous version meets the migration: two organisations whose identifiers
// differ only by characters that are no longer part of the comparison are the same identifier, the
// migration stops with a message that names them and changes nothing; once one is corrected it
// runs and the lookup holds the new form.
func TestMigration00010_StopsOnIdentifiersThatCollideUnderTheNewForm(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	migrateTo(t, ctx, conn, 9)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	insertOrganisation(t, ctx, exec, "FR-SIREN-1", `{"identifiers":[{"type":"VAT","value":"FR123"}]}`)
	insertOrganisation(t, ctx, exec, "FR-SIREN-2", "{\"identifiers\":[{\"type\":\"VAT\",\"value\":\"FR123\u2167\"}]}")

	err := RunMigrations(ctx, conn)
	if err == nil || !strings.Contains(err.Error(), "migration 10") || !strings.Contains(err.Error(), "FR123") {
		t.Fatalf("err = %v, want a refusal of migration 10 that names the identifier", err)
	}
	if v := schemaVersion(t, ctx, conn); v != 9 {
		t.Fatalf("the schema is at version %d after the refusal, want 9", v)
	}
	var n int
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM wrp_identifier_index`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("the lookup was touched by the refused migration: %d rows (err %v)", n, err)
	}

	exec(`UPDATE wrp_entities SET data = jsonb_set(data, '{identifiers,0,value}', '"FR999"') WHERE id = 'FR-SIREN-2'`)
	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatalf("after the correction: %v", err)
	}
	var vals string
	if err := conn.QueryRowContext(ctx, `SELECT string_agg(id_type || '|' || id_value, ',' ORDER BY id_value) FROM wrp_identifier_index`).Scan(&vals); err != nil || vals != "VAT|FR123,VAT|FR999" {
		t.Fatalf("lookup = %q (err %v)", vals, err)
	}
}

// An organisation whose usesIntermediaries names an intermediary by its organisation identifier
// (the previous look-up answered to it) now names it by its identifier, the only name the register
// answers to; names that are already identifiers, or that match nothing, are left alone.
func TestMigration00010_UsesIntermediariesNameTheIdentifier(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	migrateTo(t, ctx, conn, 9)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	store := func(id, sub, data string) {
		exec(`INSERT INTO wrp_entities (id, sub, country, legal_name, status, version, registered_at, updated_at, data)
		      VALUES ($1::varchar, $2::varchar, 'FR', 'x', 'REGISTERED', 4, now(), now(), $3::jsonb)`, id, sub, data)
	}
	store("FR-SIREN-INT1", "NTRFR-INT1", `{"identifier":"FR-SIREN-INT1","isIntermediary":true}`)
	store("FR-SIREN-INT2", "NTRFR-INT2", `{"identifier":"FR-SIREN-INT2","isIntermediary":true}`)
	store("FR-SIREN-USER", "NTRFR-USER", `{"identifier":"FR-SIREN-USER","usesIntermediaries":["NTRFR-INT1","FR-SIREN-INT2","NTRFR-NOBODY","ntrfr-int1"]}`)
	store("FR-SIREN-PLAIN", "NTRFR-PLAIN", `{"identifier":"FR-SIREN-PLAIN"}`)

	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatal(err)
	}
	var got string
	var version int
	if err := conn.QueryRowContext(ctx, `SELECT data->>'usesIntermediaries', version FROM wrp_entities WHERE id = 'FR-SIREN-USER'`).Scan(&got, &version); err != nil {
		t.Fatal(err)
	}
	if want := `["FR-SIREN-INT1", "FR-SIREN-INT2", "NTRFR-NOBODY", "ntrfr-int1"]`; got != want {
		t.Errorf("usesIntermediaries = %s, want %s", got, want)
	}
	if version != 4 {
		t.Errorf("the version of the organisation changed: %d", version)
	}
	if err := conn.QueryRowContext(ctx, `SELECT COALESCE(data->>'usesIntermediaries', 'none') FROM wrp_entities WHERE id = 'FR-SIREN-PLAIN'`).Scan(&got); err != nil || got != "none" {
		t.Errorf("an organisation with no intermediary was changed: %q (err %v)", got, err)
	}
}

// The history of register versions cannot be rewritten by an UPDATE, even by its owner; inserting
// and deleting (the clean-up of tests and of the development tools) still work.
func TestMigration00010_RegisterVersionsRefuseAnUpdate(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO wrp_entities (id, sub, country, legal_name, status, version, registered_at, updated_at, data)
	      VALUES ('E1', 'E1', 'FR', 'x', 'REGISTERED', 1, now(), now(), '{}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO wrp_versions (entity_id, version, status, snapshot) VALUES ('E1', 1, 'REGISTERED', '{"a":1}')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO wrp_versions (entity_id, version, status, snapshot) VALUES ('E1', 1, 'REGISTERED', '{"a":2}') ON CONFLICT (entity_id, version) DO NOTHING`); err != nil {
		t.Fatalf("insert that does nothing on conflict: %v", err)
	}
	if _, err := conn.ExecContext(ctx, `UPDATE wrp_versions SET snapshot = '{"a":"forged"}' WHERE entity_id = 'E1'`); err == nil || !strings.Contains(err.Error(), "wrp_versions") {
		t.Fatalf("UPDATE: err = %v, want the refusal of the trigger", err)
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM wrp_versions WHERE entity_id = 'E1'`); err != nil {
		t.Fatalf("DELETE by the owner (clean-up) must keep working: %v", err)
	}
}
