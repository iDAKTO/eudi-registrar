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

// createTestRole creates a login role on the throw-away server and drops it at the end of the
// test (register it before the scratch database: clean-ups run in reverse order).
func createTestRole(t *testing.T, name, attributes string) {
	t.Helper()
	conn := openScratch(t, testOwnerConfig("test_registrar"))
	ctx := context.Background()
	if err := conn.PingContext(ctx); err != nil {
		t.Skipf("local PostgreSQL not reachable: %v", err)
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD 'role_pass_1234' %s", name, attributes)); err != nil {
		t.Fatalf("creating role %s: %v", name, err)
	}
	t.Cleanup(func() { _, _ = conn.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+name) })
}

// The start-up check refuses the role that owns the tables, whatever its name, and a
// superuser, and a role that inherits the owner's rights; it accepts the restricted role.
func TestVerifyRole_RefusesOwnersAndSuperusersByPrivilegeNotByName(t *testing.T) {
	if _, err := os.Stat("../../db/sql/create_registrar_app.sql"); err != nil {
		t.Fatal(err)
	}
	suffix := time.Now().UnixNano()
	owner := fmt.Sprintf("schema_owner_%d", suffix)
	super := fmt.Sprintf("plain_super_%d", suffix)
	member := fmt.Sprintf("owner_member_%d", suffix)
	noInherit := fmt.Sprintf("owner_noinherit_%d", suffix)
	unrelated := fmt.Sprintf("unrelated_owner_%d", suffix)
	createTestRole(t, owner, "NOSUPERUSER")
	createTestRole(t, super, "SUPERUSER")
	createTestRole(t, member, "NOSUPERUSER INHERIT")
	createTestRole(t, noInherit, "NOSUPERUSER NOINHERIT")
	createTestRole(t, unrelated, "NOSUPERUSER")

	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := openScratch(t, cfg)
	if _, err := admin.ExecContext(ctx, fmt.Sprintf("ALTER DATABASE %s OWNER TO %s; GRANT %s TO %s; GRANT %s TO %s", cfg.Name, owner, owner, member, owner, noInherit)); err != nil {
		t.Fatal(err)
	}

	// The schema is created, and owned, by a role that is not a superuser and has an arbitrary name.
	ownerCfg := cfg
	ownerCfg.User, ownerCfg.Password = owner, "role_pass_1234"
	ownerDB := openScratch(t, ownerCfg)
	if err := RunMigrations(ctx, ownerDB); err != nil {
		t.Fatalf("migrating as %s: %v", owner, err)
	}
	// A role that owns a table that has nothing to do with the registrar, in the same schema.
	if _, err := admin.ExecContext(ctx, fmt.Sprintf("GRANT CREATE ON SCHEMA public TO %s", unrelated)); err != nil {
		t.Fatal(err)
	}
	unrelatedCfg := cfg
	unrelatedCfg.User, unrelatedCfg.Password = unrelated, "role_pass_1234"
	if _, err := openScratch(t, unrelatedCfg).ExecContext(ctx, "CREATE TABLE unrelated_notes (id int)"); err != nil {
		t.Fatal(err)
	}
	// The application role of the real script.
	script, err := os.ReadFile("../../db/sql/create_registrar_app.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, roleScriptAsSQL(string(script), "app_secret_pass")); err != nil {
		t.Fatalf("role script: %v", err)
	}

	for _, tc := range []struct {
		name, user, password string
		refused              bool
	}{
		{"owner that is not a superuser", owner, "role_pass_1234", true},
		{"superuser that owns nothing", super, "role_pass_1234", true},
		{"member of the owner role", member, "role_pass_1234", true},
		// It does not use the owner's rights by itself but can take them with SET ROLE.
		{"NOINHERIT member of the owner role", noInherit, "role_pass_1234", true},
		// The check cannot tell the registrar's tables from others: documented, refused.
		{"role that owns an unrelated table of the schema", unrelated, "role_pass_1234", true},
		{"restricted application role", "registrar_app", "app_secret_pass", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			c.User, c.Password, c.AllowOwner = tc.user, tc.password, false
			pool, err := Connect(ctx, c)
			if tc.refused {
				if !errors.Is(err, ErrOwnerRoleForbidden) {
					if pool != nil {
						pool.Close()
					}
					t.Fatalf("Connect as %s: err = %v, want ErrOwnerRoleForbidden", tc.user, err)
				}
				// The explicit setting used by migrations and tests lets the same role in.
				c.AllowOwner = true
				p2, err := Connect(ctx, c)
				if err != nil {
					t.Fatalf("Connect as %s with AllowOwner: %v", tc.user, err)
				}
				p2.Close()
				return
			}
			if err != nil {
				t.Fatalf("Connect as %s: %v", tc.user, err)
			}
			pool.Close()
		})
	}
}

// The start-up check also refuses a role that can create roles, bypass row security, or that is a
// member of a predefined role that writes everywhere, even when it owns nothing.
func TestVerifyRole_RefusesPrivilegesBeyondTheApplicationGrants(t *testing.T) {
	suffix := time.Now().UnixNano()
	createRole := fmt.Sprintf("can_create_role_%d", suffix)
	bypass := fmt.Sprintf("bypass_rls_%d", suffix)
	writer := fmt.Sprintf("write_all_%d", suffix)
	plain := fmt.Sprintf("plain_app_%d", suffix)
	createTestRole(t, createRole, "NOSUPERUSER CREATEROLE")
	createTestRole(t, bypass, "NOSUPERUSER BYPASSRLS")
	createTestRole(t, writer, "NOSUPERUSER")
	createTestRole(t, plain, "NOSUPERUSER")

	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := openScratch(t, cfg)
	if err := RunMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, fmt.Sprintf("GRANT pg_write_all_data TO %s", writer)); err != nil {
		t.Skipf("pg_write_all_data is not available: %v", err)
	}
	for _, role := range []string{createRole, bypass, writer, plain} {
		if _, err := admin.ExecContext(ctx, fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s", cfg.Name, role)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		role    string
		refused bool
	}{{createRole, true}, {bypass, true}, {writer, true}, {plain, false}} {
		c := cfg
		c.User, c.Password, c.AllowOwner = tc.role, "role_pass_1234", false
		pool, err := Connect(ctx, c)
		if pool != nil {
			pool.Close()
		}
		if tc.refused && !errors.Is(err, ErrOwnerRoleForbidden) {
			t.Errorf("%s: err = %v, want ErrOwnerRoleForbidden", tc.role, err)
		}
		if !tc.refused && err != nil {
			t.Errorf("%s: %v", tc.role, err)
		}
		if tc.refused {
			c.AllowOwner = true
			p2, err := Connect(ctx, c)
			if err != nil {
				t.Errorf("%s with the override: %v", tc.role, err)
			} else {
				p2.Close()
			}
		}
	}
}

// The override that turns the role check off is reported in a production environment.
func TestVerifyRole_WarnsWhenTheOverrideIsSetInProduction(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	if err := VerifyRole(context.Background(), nil, Config{AllowOwner: true, Production: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "REGISTRAR_DB_ALLOW_OWNER") {
		t.Fatalf("no warning: %q", buf.String())
	}
	buf.Reset()
	_ = VerifyRole(context.Background(), nil, Config{AllowOwner: true})
	if buf.Len() != 0 {
		t.Fatalf("a warning outside production: %q", buf.String())
	}
}

// The production flag of the database commands follows the same variables as the server.
func TestLoadConfigFromEnv_ProductionFlagFollowsTheServerRules(t *testing.T) {
	for _, tc := range []struct {
		registrar, generic, app string
		production              bool
	}{
		{"dev", "", "", false},
		{"", "", "", true},
		{"dev", "", "production", false}, // REGISTRAR_ENV wins over APP_ENV
		{"production", "", "dev", true},
		{"dev", "production", "", true}, // a disagreement is never a development environment
		{"", "", "local", false},
		{"staging", "", "", true},
	} {
		t.Setenv("REGISTRAR_ENV", tc.registrar)
		t.Setenv("ENV", tc.generic)
		t.Setenv("APP_ENV", tc.app)
		if got := LoadConfigFromEnv().Production; got != tc.production {
			t.Errorf("REGISTRAR_ENV=%q ENV=%q APP_ENV=%q: production=%t, want %t", tc.registrar, tc.generic, tc.app, got, tc.production)
		}
	}
}

// The start-up check also refuses a role that owns the database (it is a member of
// pg_database_owner), the public schema, a sequence or a function of that schema, even when every
// table belongs to someone else; the explicit override lets it in.
func TestVerifyRole_RefusesOwnershipOfTheDatabaseSchemaSequencesAndFunctions(t *testing.T) {
	suffix := time.Now().UnixNano()
	for _, tc := range []struct {
		name  string
		grant string // run as the administrator; %s is the role under test, %d the database name
	}{
		{"database", "ALTER DATABASE %[2]s OWNER TO %[1]s"},
		{"schema", "ALTER SCHEMA public OWNER TO %[1]s"},
		{"sequence", "CREATE SEQUENCE public.probe_seq; ALTER SEQUENCE public.probe_seq OWNER TO %[1]s"},
		{"function", "CREATE FUNCTION public.probe_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'; ALTER FUNCTION public.probe_fn() OWNER TO %[1]s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role := fmt.Sprintf("owns_%s_%d", tc.name, suffix)
			createTestRole(t, role, "NOSUPERUSER")
			cfg := scratchDatabase(t)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			admin := openScratch(t, cfg)
			if err := RunMigrations(ctx, admin); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.ExecContext(ctx, fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s", cfg.Name, role)); err != nil {
				t.Fatal(err)
			}
			if _, err := admin.ExecContext(ctx, fmt.Sprintf(tc.grant, role, cfg.Name)); err != nil {
				t.Fatal(err)
			}
			c := cfg
			c.User, c.Password, c.AllowOwner = role, "role_pass_1234", false
			pool, err := Connect(ctx, c)
			if pool != nil {
				pool.Close()
			}
			if !errors.Is(err, ErrOwnerRoleForbidden) {
				t.Fatalf("a role that owns the %s: err = %v, want ErrOwnerRoleForbidden", tc.name, err)
			}
			c.AllowOwner = true
			p2, err := Connect(ctx, c)
			if err != nil {
				t.Fatalf("with the override: %v", err)
			}
			p2.Close()
		})
	}
}
