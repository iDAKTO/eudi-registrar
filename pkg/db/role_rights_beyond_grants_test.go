// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The start-up check of the application role in production looks at everything that would let it
// rewrite the append-only tables or stop their protection: a privilege on a single column, the
// right to create triggers or references, a membership in a role that holds such rights (the role
// of the script does not inherit it, but can SET ROLE), and the presence of the triggers.
func TestVerifyRole_RefusesColumnRightsTriggerRightsMembershipAndMissingTriggers(t *testing.T) {
	suffix := time.Now().UnixNano()
	type roleCase struct {
		name, attributes string
		setup            []string // run as the owner, %s is the name of the role
		cleanup          []string // run as the owner when the test ends, before the role is dropped
	}
	member := fmt.Sprintf("etl_member_%d", suffix)
	group := fmt.Sprintf("etl_group_%d", suffix)
	cases := []roleCase{
		{fmt.Sprintf("col_update_%d", suffix), "NOSUPERUSER", []string{"GRANT SELECT, INSERT ON wrp_versions TO %s", "GRANT UPDATE (snapshot, reason) ON wrp_versions TO %s"}, nil},
		{fmt.Sprintf("col_audit_%d", suffix), "NOSUPERUSER", []string{"GRANT SELECT, INSERT ON audit_log TO %s", "GRANT UPDATE (details) ON audit_log TO %s"}, nil},
		{fmt.Sprintf("trigger_audit_%d", suffix), "NOSUPERUSER", []string{"GRANT SELECT, INSERT, TRIGGER ON audit_log TO %s"}, nil},
		{fmt.Sprintf("trigger_versions_%d", suffix), "NOSUPERUSER", []string{"GRANT SELECT, INSERT, TRIGGER ON wrp_versions TO %s"}, nil},
		{fmt.Sprintf("references_%d", suffix), "NOSUPERUSER", []string{"GRANT SELECT, INSERT, REFERENCES ON audit_log TO %s"}, nil},
		{member, "NOSUPERUSER NOINHERIT", []string{"GRANT SELECT, INSERT ON audit_log, wrp_versions TO %s", "GRANT " + group + " TO %s"}, nil},
		// With the right to set session_replication_role, or with the setting made for the role, the
		// role works in replica mode: the protection triggers do not fire.
		{fmt.Sprintf("set_replication_role_%d", suffix), "NOSUPERUSER", []string{"GRANT SELECT, INSERT ON audit_log, wrp_versions TO %s", "GRANT SET ON PARAMETER session_replication_role TO %s"}, []string{"REVOKE SET ON PARAMETER session_replication_role FROM %s"}},
		{fmt.Sprintf("replica_by_default_%d", suffix), "NOSUPERUSER", []string{"GRANT SELECT, INSERT ON audit_log, wrp_versions TO %s", "ALTER ROLE %s SET session_replication_role = replica"}, nil},
	}
	createTestRole(t, member, "NOSUPERUSER NOINHERIT")
	createTestRole(t, group, "NOSUPERUSER")
	for _, c := range cases {
		if c.name != member {
			createTestRole(t, c.name, c.attributes)
		}
	}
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
	// The group holds the right the member reaches by SET ROLE.
	for _, s := range []string{fmt.Sprintf("GRANT UPDATE, DELETE ON wrp_versions, audit_log TO %s", group)} {
		if _, err := admin.ExecContext(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	for _, c := range cases {
		c := c
		t.Cleanup(func() {
			for _, s := range c.cleanup {
				_, _ = admin.ExecContext(context.Background(), fmt.Sprintf(s, c.name))
			}
		})
		stmts := []string{
			fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s", cfg.Name, c.name),
			fmt.Sprintf("GRANT USAGE ON SCHEMA public TO %s", c.name),
		}
		for _, s := range c.setup {
			stmts = append(stmts, fmt.Sprintf(s, c.name))
		}
		for _, s := range stmts {
			if _, err := admin.ExecContext(ctx, s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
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
	if err := production("registrar_app", "app_secret_pass"); err != nil {
		t.Fatalf("the shipped application role must pass in production: %v", err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := production(c.name, "role_pass_1234"); !errors.Is(err, ErrOwnerRoleForbidden) {
				t.Fatalf("err = %v, want ErrOwnerRoleForbidden", err)
			}
		})
	}

	// Words that the refusal of each new state must contain, so that the message names it.
	refusalNames := map[string]string{
		"audit trigger has a WHEN condition that is never true":              "WHEN",
		"register versions trigger fires for one column only":                "column",
		"audit trigger fires for one column only":                            "column",
		"rule on the audit log drops the inserted rows":                      "rule",
		"rule on the audit log replaces the updates":                         "rule",
		"rule on the register versions":                                      "rule",
		"search path of the role puts another schema in front of public":     "search_path",
		"search path of the database puts another schema in front of public": "search_path",
		"the role may create in the database":                                "CREATE on the database",
		"a schema named like the role already exists":                        "search_path",
	}

	// The triggers: missing, disabled, enabled for replica sessions only (they never fire in a normal
	// session), or pointing at a function of the same name in another schema; the shipped role is
	// refused too.
	for _, tc := range []struct {
		name          string
		break_, fixup []string
	}{
		{"audit row trigger disabled", []string{"ALTER TABLE audit_log DISABLE TRIGGER trg_prevent_audit_tampering"}, []string{"ALTER TABLE audit_log ENABLE TRIGGER trg_prevent_audit_tampering"}},
		{"audit row trigger enabled for replica sessions only", []string{"ALTER TABLE audit_log ENABLE REPLICA TRIGGER trg_prevent_audit_tampering"}, []string{"ALTER TABLE audit_log ENABLE TRIGGER trg_prevent_audit_tampering"}},
		{"register versions trigger enabled for replica sessions only", []string{"ALTER TABLE wrp_versions ENABLE REPLICA TRIGGER trg_prevent_wrp_versions_update"}, []string{"ALTER TABLE wrp_versions ENABLE TRIGGER trg_prevent_wrp_versions_update"}},
		{"audit truncate trigger dropped", []string{"DROP TRIGGER trg_prevent_audit_truncate ON audit_log"}, []string{"CREATE TRIGGER trg_prevent_audit_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_tampering()"}},
		{"register versions trigger dropped", []string{"DROP TRIGGER trg_prevent_wrp_versions_update ON wrp_versions"}, []string{"CREATE TRIGGER trg_prevent_wrp_versions_update BEFORE UPDATE ON wrp_versions FOR EACH ROW EXECUTE FUNCTION prevent_wrp_versions_rewrite()"}},
		{"audit trigger runs a function of the same name in another schema",
			[]string{
				"CREATE SCHEMA shadow_fn",
				"CREATE FUNCTION shadow_fn.prevent_audit_tampering() RETURNS trigger AS $$ BEGIN RETURN NULL; END; $$ LANGUAGE plpgsql",
				"DROP TRIGGER trg_prevent_audit_tampering ON audit_log",
				"CREATE TRIGGER trg_prevent_audit_tampering BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION shadow_fn.prevent_audit_tampering()",
			},
			[]string{
				"DROP TRIGGER trg_prevent_audit_tampering ON audit_log",
				"CREATE TRIGGER trg_prevent_audit_tampering BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering()",
				"DROP SCHEMA shadow_fn CASCADE",
			}},
		{"audit trigger fires after the row change instead of before",
			[]string{
				"DROP TRIGGER trg_prevent_audit_tampering ON audit_log",
				"CREATE TRIGGER trg_prevent_audit_tampering AFTER UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering()",
			},
			[]string{
				"DROP TRIGGER trg_prevent_audit_tampering ON audit_log",
				"CREATE TRIGGER trg_prevent_audit_tampering BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering()",
			}},
		{"register versions trigger runs another function of the schema public",
			[]string{
				"CREATE FUNCTION no_protection() RETURNS trigger AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql",
				"DROP TRIGGER trg_prevent_wrp_versions_update ON wrp_versions",
				"CREATE TRIGGER trg_prevent_wrp_versions_update BEFORE UPDATE ON wrp_versions FOR EACH ROW EXECUTE FUNCTION no_protection()",
			},
			[]string{
				"DROP TRIGGER trg_prevent_wrp_versions_update ON wrp_versions",
				"CREATE TRIGGER trg_prevent_wrp_versions_update BEFORE UPDATE ON wrp_versions FOR EACH ROW EXECUTE FUNCTION prevent_wrp_versions_rewrite()",
				"DROP FUNCTION no_protection()",
			}},
		// A trigger that is there and enabled but that never fires, or only for some changes.
		{"audit trigger has a WHEN condition that is never true",
			[]string{
				"DROP TRIGGER trg_prevent_audit_tampering ON audit_log",
				"CREATE TRIGGER trg_prevent_audit_tampering BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW WHEN (false) EXECUTE FUNCTION prevent_audit_tampering()",
			},
			[]string{
				"DROP TRIGGER trg_prevent_audit_tampering ON audit_log",
				"CREATE TRIGGER trg_prevent_audit_tampering BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering()",
			}},
		{"register versions trigger fires for one column only",
			[]string{
				"DROP TRIGGER trg_prevent_wrp_versions_update ON wrp_versions",
				"CREATE TRIGGER trg_prevent_wrp_versions_update BEFORE UPDATE OF reason ON wrp_versions FOR EACH ROW EXECUTE FUNCTION prevent_wrp_versions_rewrite()",
			},
			[]string{
				"DROP TRIGGER trg_prevent_wrp_versions_update ON wrp_versions",
				"CREATE TRIGGER trg_prevent_wrp_versions_update BEFORE UPDATE ON wrp_versions FOR EACH ROW EXECUTE FUNCTION prevent_wrp_versions_rewrite()",
			}},
		{"audit trigger fires for one column only",
			[]string{
				"DROP TRIGGER trg_prevent_audit_tampering ON audit_log",
				"CREATE TRIGGER trg_prevent_audit_tampering BEFORE UPDATE OF details OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering()",
			},
			[]string{
				"DROP TRIGGER trg_prevent_audit_tampering ON audit_log",
				"CREATE TRIGGER trg_prevent_audit_tampering BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering()",
			}},
		// A rewrite rule replaces the statement before any trigger sees it.
		{"rule on the audit log drops the inserted rows",
			[]string{"CREATE RULE drop_audit_rows AS ON INSERT TO audit_log DO INSTEAD NOTHING"},
			[]string{"DROP RULE drop_audit_rows ON audit_log"}},
		{"rule on the audit log replaces the updates",
			[]string{"CREATE RULE drop_audit_updates AS ON UPDATE TO audit_log DO INSTEAD NOTHING"},
			[]string{"DROP RULE drop_audit_updates ON audit_log"}},
		{"rule on the register versions",
			[]string{"CREATE RULE drop_version_rows AS ON INSERT TO wrp_versions DO INSTEAD NOTHING"},
			[]string{"DROP RULE drop_version_rows ON wrp_versions"}},
		// A schema in front of public in the search path of the role holds objects that shadow
		// the application's tables.
		{"search path of the role puts another schema in front of public",
			[]string{
				"CREATE SCHEMA evil",
				"GRANT USAGE ON SCHEMA evil TO registrar_app",
				"ALTER ROLE registrar_app SET search_path = evil, public",
			},
			[]string{
				"ALTER ROLE registrar_app RESET search_path",
				"DROP SCHEMA evil",
			}},
		{"search path of the database puts another schema in front of public",
			[]string{
				"CREATE SCHEMA evil2",
				"GRANT USAGE ON SCHEMA evil2 TO registrar_app",
				"ALTER DATABASE " + cfg.Name + " SET search_path = evil2, public",
			},
			[]string{
				"ALTER DATABASE " + cfg.Name + " RESET search_path",
				"DROP SCHEMA evil2",
			}},
		// The right to create in the database lets the role make a schema named like itself, which
		// comes first in the default search path.
		{"the role may create in the database",
			[]string{"GRANT CREATE ON DATABASE " + cfg.Name + " TO registrar_app"},
			[]string{"REVOKE CREATE ON DATABASE " + cfg.Name + " FROM registrar_app"}},
		{"a schema named like the role already exists",
			[]string{"CREATE SCHEMA registrar_app AUTHORIZATION registrar_app"},
			[]string{"DROP SCHEMA registrar_app CASCADE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(stmts []string) {
				for _, s := range stmts {
					if _, err := admin.ExecContext(ctx, s); err != nil {
						t.Fatalf("%s: %v", s, err)
					}
				}
			}
			defer run(tc.fixup)
			run(tc.break_)
			err := production("registrar_app", "app_secret_pass")
			if !errors.Is(err, ErrOwnerRoleForbidden) {
				t.Fatalf("err = %v, want ErrOwnerRoleForbidden", err)
			}
			if w := refusalNames[tc.name]; w != "" && !strings.Contains(err.Error(), w) {
				t.Fatalf("the refusal does not name the state (%q): %v", w, err)
			}
		})
	}

	// What a deployment may legitimately set must not lock the role out: the default search path,
	// a search path that starts with public, a platform schema after public, a schema of the
	// platform that the role cannot use (it is not in the effective path), and the rights the
	// script gives.
	for _, tc := range []struct {
		name       string
		set, fixup []string
	}{
		{"default search path", nil, nil},
		{"search path with the user schema first and public", []string{`ALTER ROLE registrar_app SET search_path = "$user", public`}, []string{"ALTER ROLE registrar_app RESET search_path"}},
		{"search path with public first and a platform schema after it", []string{"CREATE SCHEMA platform_ext", "GRANT USAGE ON SCHEMA platform_ext TO registrar_app", "ALTER ROLE registrar_app SET search_path = public, platform_ext"}, []string{"ALTER ROLE registrar_app RESET search_path", "DROP SCHEMA platform_ext"}},
		{"search path with a schema that the role cannot use", []string{"CREATE SCHEMA platform_hidden", "ALTER ROLE registrar_app SET search_path = platform_hidden, public"}, []string{"ALTER ROLE registrar_app RESET search_path", "DROP SCHEMA platform_hidden"}},
		{"search path with a schema that does not exist", []string{"ALTER ROLE registrar_app SET search_path = nowhere_at_all, public"}, []string{"ALTER ROLE registrar_app RESET search_path"}},
	} {
		t.Run("accepted: "+tc.name, func(t *testing.T) {
			for _, s := range tc.set {
				if _, err := admin.ExecContext(ctx, s); err != nil {
					t.Fatalf("%s: %v", s, err)
				}
			}
			defer func() {
				for _, s := range tc.fixup {
					if _, err := admin.ExecContext(ctx, s); err != nil {
						t.Errorf("%s: %v", s, err)
					}
				}
			}()
			if err := production("registrar_app", "app_secret_pass"); err != nil {
				t.Fatalf("a legitimate setting locks the role out: %v", err)
			}
		})
	}
	if err := production("registrar_app", "app_secret_pass"); err != nil {
		t.Fatalf("after the repairs the shipped role must pass again: %v", err)
	}
}
