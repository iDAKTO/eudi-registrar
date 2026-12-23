// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Run while a session of the application holds a lock on the audit log, the role script gives up
// after its own lock timeout instead of queueing behind that session (and, behind it, every reader
// and writer of the audit log), and it leaves nothing half done: the password it was about to reset
// is the old one still.
func TestRoleScript_GivesUpOnALockAndChangesNothing(t *testing.T) {
	psql, err := exec.LookPath("psql")
	if err != nil {
		t.Skip("psql not installed")
	}
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"db_name": cfg.Name, "owner_name": "registrar_owner", "app_password": "first_password_1"}
	if out, err := runRoleScript(t, vars); err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}

	// A session of the application reads the audit log inside a transaction and keeps it open.
	app := cfg
	app.User, app.Password, app.AllowOwner = "registrar_app", "first_password_1", false
	appDB := openScratch(t, app)
	tx, err := appDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM audit_log").Scan(&n); err != nil {
		t.Fatal(err)
	}

	vars["app_password"] = "second_password_2"
	args := []string{"-h", "127.0.0.1", "-p", "54329", "-U", "registrar_owner", "-d", "test_registrar", "-v", "ON_ERROR_STOP=1"}
	for k, v := range vars {
		args = append(args, "-v", k+"="+v)
	}
	args = append(args, "-f", "../../db/sql/create_registrar_app.sql")
	cmdCtx, cmdCancel := context.WithTimeout(ctx, 25*time.Second)
	defer cmdCancel()
	cmd := exec.CommandContext(cmdCtx, psql, args...)
	cmd.Env = append(os.Environ(), "PGPASSWORD=testpass", "PGSSLMODE=disable", "PSQLRC=/dev/null")
	start := time.Now()
	out, err := cmd.CombinedOutput()
	if cmdCtx.Err() != nil {
		t.Fatalf("the script was still waiting for the lock after %s: it has no lock timeout", time.Since(start).Round(time.Second))
	}
	if err == nil {
		t.Fatalf("the script succeeded while a session held a lock on the audit log:\n%s", out)
	}
	if !strings.Contains(string(out), "lock timeout") {
		t.Errorf("the failure is not the lock timeout:\n%s", out)
	}
	if strings.Contains(string(out), "second_password_2") {
		t.Errorf("the output contains the password:\n%s", out)
	}
	_ = tx.Rollback()

	// Nothing was applied: the old password still opens the role, the new one does not.
	probe := func(password string) error {
		c := cfg
		c.User, c.Password, c.AllowOwner = "registrar_app", password, false
		d, err := OpenSQLDB(c)
		if err != nil {
			return err
		}
		defer d.Close()
		return d.PingContext(ctx)
	}
	if err := probe("first_password_1"); err != nil {
		t.Errorf("the old password no longer works: the script changed the role before it failed: %v", err)
	}
	if err := probe("second_password_2"); err == nil {
		t.Error("the new password works although the script failed")
	}
}
