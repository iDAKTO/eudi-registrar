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

// In a production environment the start-up check also refuses a role that owns nothing but can
// rewrite or empty the append-only tables, create objects in the schema, or replicate the database;
// elsewhere it only warns. The role of the shipped script has none of these rights.
func TestVerifyRole_RefusesRightsOnTheAppendOnlyTablesTheSchemaAndReplication(t *testing.T) {
	suffix := time.Now().UnixNano()
	type roleCase struct {
		name, attributes, grant string
	}
	cases := []roleCase{
		{fmt.Sprintf("can_truncate_%d", suffix), "NOSUPERUSER", "GRANT SELECT, INSERT, TRUNCATE ON audit_log TO %s"},
		{fmt.Sprintf("can_delete_%d", suffix), "NOSUPERUSER", "GRANT SELECT, INSERT, DELETE ON wrp_versions TO %s"},
		{fmt.Sprintf("can_update_%d", suffix), "NOSUPERUSER", "GRANT SELECT, INSERT, UPDATE ON audit_log TO %s"},
		{fmt.Sprintf("can_create_%d", suffix), "NOSUPERUSER", "GRANT CREATE ON SCHEMA public TO %s"},
		{fmt.Sprintf("replicates_%d", suffix), "NOSUPERUSER REPLICATION", "GRANT SELECT ON audit_log TO %s"},
	}
	for _, c := range cases {
		createTestRole(t, c.name, c.attributes)
	}
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	admin := openScratch(t, cfg)
	if err := RunMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	// Every role may connect and read; the right under test comes on top.
	for _, c := range cases {
		stmts := []string{
			fmt.Sprintf("GRANT CONNECT ON DATABASE %s TO %s", cfg.Name, c.name),
			fmt.Sprintf("GRANT USAGE ON SCHEMA public TO %s", c.name),
			fmt.Sprintf(c.grant, c.name),
		}
		for _, s := range stmts {
			if _, err := admin.ExecContext(ctx, s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
	}
	// The application role of the script itself passes, in production.
	script, err := os.ReadFile("../../db/sql/create_registrar_app.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, roleScriptAsSQL(string(script), "app_secret_pass")); err != nil {
		t.Fatalf("role script: %v", err)
	}
	app := cfg
	app.User, app.Password, app.AllowOwner, app.Production = "registrar_app", "app_secret_pass", false, true
	pool, err := Connect(ctx, app)
	if err != nil {
		t.Fatalf("the shipped application role must pass in production: %v", err)
	}
	pool.Close()

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			prod := cfg
			prod.User, prod.Password, prod.AllowOwner, prod.Production = c.name, "role_pass_1234", false, true
			pool, err := Connect(ctx, prod)
			if pool != nil {
				pool.Close()
			}
			if !errors.Is(err, ErrOwnerRoleForbidden) {
				t.Fatalf("production: err = %v, want ErrOwnerRoleForbidden", err)
			}
			// Outside production it is a warning.
			var buf bytes.Buffer
			log.SetOutput(&buf)
			defer log.SetOutput(os.Stderr)
			dev := prod
			dev.Production = false
			pool, err = Connect(ctx, dev)
			if err != nil {
				t.Fatalf("outside production: %v", err)
			}
			pool.Close()
			if !strings.Contains(buf.String(), "beyond the application grants") {
				t.Errorf("no warning outside production: %q", buf.String())
			}
			// The explicit override lets the role in, in production too.
			prod.AllowOwner = true
			if pool, err := Connect(ctx, prod); err != nil {
				t.Fatalf("with the override: %v", err)
			} else {
				pool.Close()
			}
		})
	}
}

// Even as a role that holds the privilege, TRUNCATE of the audit log is stopped by the statement
// trigger of the role script; the owner's own maintenance has to disable it explicitly.
func TestRoleScript_TruncateOfTheAuditLogIsRefused(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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
	if _, err := admin.ExecContext(ctx, "TRUNCATE TABLE audit_log"); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("TRUNCATE by the owner: err = %v, want the append-only refusal", err)
	}
	app := cfg
	app.User, app.Password, app.AllowOwner = "registrar_app", "app_secret_pass", false
	appDB := openScratch(t, app)
	if _, err := appDB.ExecContext(ctx, "TRUNCATE TABLE audit_log"); err == nil {
		t.Fatal("registrar_app can TRUNCATE the audit log")
	}
}
