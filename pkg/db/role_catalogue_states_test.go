// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"
)

// The start-up check of the application role reads, from the catalogue, the states that defeat the
// protection of the append-only tables without a right on them: row-level security on a table, a
// trigger that fires before the protection trigger, a table that inherits one of them, a search
// path that puts a schema in front of public (the two schemas that PostgreSQL always searches
// first do not count), and the right to create in the database through a membership. Each state
// is refused in production with a message that names it; an event trigger is logged and not
// refused; what a deployment may set legitimately keeps working.
func TestVerifyRole_ReadsRowSecurityTriggerOrderInheritanceSearchPathAndMembership(t *testing.T) {
	suffix := time.Now().UnixNano()
	group := fmt.Sprintf("creator_group_%d", suffix)
	member := fmt.Sprintf("creator_member_%d", suffix)
	createTestRole(t, group, "NOSUPERUSER")
	createTestRole(t, member, "NOSUPERUSER NOINHERIT")

	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	admin := openScratch(t, cfg)
	if err := RunMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile("../../db/sql/create_registrar_app.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, roleScriptAsSQL(string(script), "app_secret_pass")); err != nil {
		t.Fatalf("role script: %v", err)
	}
	for _, s := range []string{
		fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s", cfg.Name, member),
		fmt.Sprintf("GRANT USAGE ON SCHEMA public TO %s", member),
		fmt.Sprintf("GRANT SELECT, INSERT ON audit_log, wrp_versions TO %s", member),
		fmt.Sprintf("GRANT CREATE ON DATABASE %s TO %s", cfg.Name, group),
		fmt.Sprintf("GRANT %s TO %s", group, member),
	} {
		if _, err := admin.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	production := func(user, password string) error {
		c := cfg
		c.User, c.Password, c.AllowOwner, c.Production = user, password, false, true
		pool, err := Connect(ctx, c)
		if pool != nil {
			pool.Close()
		}
		return err
	}
	run := func(t *testing.T, stmts []string) {
		t.Helper()
		for _, s := range stmts {
			if _, err := admin.ExecContext(ctx, s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
	}
	if err := production("registrar_app", "app_secret_pass"); err != nil {
		t.Fatalf("the shipped application role must pass in production: %v", err)
	}

	for _, tc := range []struct {
		name, user, password string
		set, fixup           []string
		names                string // what the refusal must say
	}{
		{"row-level security on the audit log", "registrar_app", "app_secret_pass",
			[]string{"ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY"},
			[]string{"ALTER TABLE audit_log DISABLE ROW LEVEL SECURITY"}, "row-level security"},
		{"row-level security on the register versions", "registrar_app", "app_secret_pass",
			[]string{"ALTER TABLE wrp_versions ENABLE ROW LEVEL SECURITY"},
			[]string{"ALTER TABLE wrp_versions DISABLE ROW LEVEL SECURITY"}, "row-level security"},
		{"a trigger on the audit log that sorts before the protection trigger", "registrar_app", "app_secret_pass",
			[]string{
				"CREATE FUNCTION skip_row() RETURNS trigger AS $$ BEGIN RETURN NULL; END; $$ LANGUAGE plpgsql",
				"CREATE TRIGGER trg_aaa_skip BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION skip_row()",
			},
			[]string{"DROP TRIGGER trg_aaa_skip ON audit_log", "DROP FUNCTION skip_row()"}, "fire before"},
		{"a table that inherits the audit log", "registrar_app", "app_secret_pass",
			[]string{"CREATE TABLE audit_log_extra () INHERITS (audit_log)"},
			[]string{"DROP TABLE audit_log_extra"}, "inherit"},
		{"a table that inherits the register versions", "registrar_app", "app_secret_pass",
			[]string{"CREATE TABLE wrp_versions_extra () INHERITS (wrp_versions)"},
			[]string{"DROP TABLE wrp_versions_extra"}, "inherit"},
		{"search path with information_schema in front of public", "registrar_app", "app_secret_pass",
			[]string{"ALTER ROLE registrar_app SET search_path = information_schema, public"},
			[]string{"ALTER ROLE registrar_app RESET search_path"}, "search_path"},
		{"search path with another schema and pg_catalog in front of public", "registrar_app", "app_secret_pass",
			[]string{"CREATE SCHEMA evil", "GRANT USAGE ON SCHEMA evil TO registrar_app", "ALTER ROLE registrar_app SET search_path = pg_catalog, evil, public"},
			[]string{"ALTER ROLE registrar_app RESET search_path", "DROP SCHEMA evil"}, "search_path"},
		// Without public in the path, every schema of it is in front of where public would be.
		{"search path without public", "registrar_app", "app_secret_pass",
			[]string{"CREATE SCHEMA evil", "GRANT USAGE ON SCHEMA evil TO registrar_app", "ALTER ROLE registrar_app SET search_path = evil"},
			[]string{"ALTER ROLE registrar_app RESET search_path", "DROP SCHEMA evil"}, "search_path"},
		// The right to create in the database through a role that the account is a member of.
		{"the right to create in the database through a membership", member, "role_pass_1234", nil, nil, "CREATE on the database"},
	} {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			defer run(t, tc.fixup)
			run(t, tc.set)
			err := production(tc.user, tc.password)
			if !errors.Is(err, ErrOwnerRoleForbidden) {
				t.Fatalf("err = %v, want ErrOwnerRoleForbidden", err)
			}
			if !strings.Contains(err.Error(), tc.names) {
				t.Errorf("the refusal does not name the state (%q): %v", tc.names, err)
			}
		})
	}

	// What a deployment may legitimately set does not lock the role out. The two schemas that
	// PostgreSQL searches first whatever the path says may be named in front of public.
	for _, tc := range []struct {
		name       string
		set, fixup []string
	}{
		{"search path with pg_catalog in front of public", []string{"ALTER ROLE registrar_app SET search_path = pg_catalog, public"}, []string{"ALTER ROLE registrar_app RESET search_path"}},
		{"search path with pg_temp in front of public", []string{"ALTER ROLE registrar_app SET search_path = pg_temp, public"}, []string{"ALTER ROLE registrar_app RESET search_path"}},
		{"search path with the user schema, pg_catalog and pg_temp in front of public", []string{`ALTER ROLE registrar_app SET search_path = "$user", pg_catalog, pg_temp, public`}, []string{"ALTER ROLE registrar_app RESET search_path"}},
		{"a trigger on the audit log that sorts after the protection triggers", []string{
			"CREATE FUNCTION note_row() RETURNS trigger AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql",
			"CREATE TRIGGER trg_zzz_note BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION note_row()",
		}, []string{"DROP TRIGGER trg_zzz_note ON audit_log", "DROP FUNCTION note_row()"}},
		{"a trigger that sorts first but is disabled", []string{
			"CREATE FUNCTION skip_row() RETURNS trigger AS $$ BEGIN RETURN NULL; END; $$ LANGUAGE plpgsql",
			"CREATE TRIGGER trg_aaa_skip BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION skip_row()",
			"ALTER TABLE audit_log DISABLE TRIGGER trg_aaa_skip",
		}, []string{"DROP TRIGGER trg_aaa_skip ON audit_log", "DROP FUNCTION skip_row()"}},
		{"row-level security on a table of the application that is not append-only", []string{"ALTER TABLE registration_requests ENABLE ROW LEVEL SECURITY"}, []string{"ALTER TABLE registration_requests DISABLE ROW LEVEL SECURITY"}},
	} {
		t.Run("accepted: "+tc.name, func(t *testing.T) {
			defer run(t, tc.fixup)
			run(t, tc.set)
			if err := production("registrar_app", "app_secret_pass"); err != nil {
				t.Fatalf("a legitimate setting locks the role out: %v", err)
			}
		})
	}

	// An event trigger runs for the owner's statements, not for the role's: it is logged, and the
	// role is not refused.
	t.Run("an event trigger is logged and not refused", func(t *testing.T) {
		run(t, []string{
			"CREATE FUNCTION on_ddl() RETURNS event_trigger AS $$ BEGIN NULL; END; $$ LANGUAGE plpgsql",
			"CREATE EVENT TRIGGER ev_note_ddl ON ddl_command_end EXECUTE FUNCTION on_ddl()",
		})
		defer run(t, []string{"DROP EVENT TRIGGER ev_note_ddl", "DROP FUNCTION on_ddl()"})
		var buf bytes.Buffer
		log.SetOutput(&buf)
		defer log.SetOutput(os.Stderr)
		if err := production("registrar_app", "app_secret_pass"); err != nil {
			t.Fatalf("an event trigger refuses the role: %v", err)
		}
		if !strings.Contains(buf.String(), "event trigger") || !strings.Contains(buf.String(), "ev_note_ddl") {
			t.Errorf("the event trigger is not logged: %q", buf.String())
		}
	})
	if err := production("registrar_app", "app_secret_pass"); err != nil {
		t.Fatalf("after the repairs the shipped role must pass again: %v", err)
	}
}
