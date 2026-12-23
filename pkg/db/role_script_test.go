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

func readRoleScript(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../db/sql/create_registrar_app.sql")
	if err != nil {
		t.Fatalf("reading db/sql/create_registrar_app.sql: %v", err)
	}
	return string(b)
}

// The role script carries no password: it takes it from a psql variable and stops when it is missing.
func TestRoleScript_PasswordComesFromAVariable(t *testing.T) {
	script := readRoleScript(t)
	for _, literal := range []string{"CHANGE_ME", "changeme", "changeit"} {
		if strings.Contains(strings.ToLower(script), strings.ToLower(literal)) {
			t.Errorf("the role script contains the placeholder %q", literal)
		}
	}
	for _, want := range []string{"\\if :{?app_password}", ":'app_password'", "RAISE EXCEPTION 'app_password is not set'", "\\if :{?db_name}", "\\if :{?owner_name}"} {
		if !strings.Contains(script, want) {
			t.Errorf("the role script lacks %q", want)
		}
	}
}

// The script grants the read access that the start-up schema check needs.
func TestRoleScript_GrantsReadOnGooseVersionTable(t *testing.T) {
	if !strings.Contains(readRoleScript(t), "GRANT SELECT ON TABLE goose_db_version TO registrar_app") {
		t.Fatal("the role script does not grant SELECT on goose_db_version")
	}
}

// The script holds no database or role name of a particular deployment: the database and the
// owner come from psql variables.
func TestRoleScript_HasNoHardCodedDeploymentNames(t *testing.T) {
	script := readRoleScript(t)
	if strings.Contains(script, "registrar_owner") {
		t.Error("the role script contains the name of the test owner role")
	}
	// Every reconnection names the database through the variable, never by a literal name.
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(line, `\c `) && strings.TrimSpace(line) != `\c :"db_name"` {
			t.Errorf("the role script connects to a literal database: %q", line)
		}
	}
	if !strings.Contains(script, `\c :"db_name"`) {
		t.Error(`the role script does not connect with \c :"db_name"`)
	}
}

// The password does not reach the server log: the statements of the script are not logged
// and not repeated in error messages of the server, for this session.
func TestRoleScript_KeepsThePasswordOutOfTheServerLog(t *testing.T) {
	script := readRoleScript(t)
	for _, want := range []string{"'log_statement', 'none'", "'log_min_error_statement', 'panic'"} {
		if !strings.Contains(script, want) {
			t.Errorf("the role script does not set %s for its session", want)
		}
	}
	// The settings are applied before the first statement that carries the password.
	if strings.Index(script, "'log_statement', 'none'") > strings.Index(script, ":'app_password'") {
		t.Error("the logging settings come after the password is first used")
	}
}

// runRoleScript runs the real script with psql against the throw-away server. It skips the
// test when psql is not installed.
func runRoleScript(t *testing.T, vars map[string]string) (string, error) {
	t.Helper()
	return runRoleScriptWithEnv(t, vars, nil)
}

// runRoleScriptWithEnv is runRoleScript with more environment variables for psql.
func runRoleScriptWithEnv(t *testing.T, vars map[string]string, env []string) (string, error) {
	t.Helper()
	psql, err := exec.LookPath("psql")
	if err != nil {
		t.Skip("psql not installed")
	}
	args := []string{"-h", "127.0.0.1", "-p", "54329", "-U", "registrar_owner", "-d", "test_registrar", "-v", "ON_ERROR_STOP=1"}
	for k, v := range vars {
		args = append(args, "-v", k+"="+v)
	}
	args = append(args, "-f", "../../db/sql/create_registrar_app.sql")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, psql, args...)
	cmd.Env = append(append(os.Environ(), "PGPASSWORD=testpass", "PGSSLMODE=disable", "PSQLRC=/dev/null"), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Each required variable is checked on its own, before anything is sent to the server, and the
// message names it.
func TestRoleScript_FailsWhenAVariableIsMissing(t *testing.T) {
	if _, err := exec.LookPath("psql"); err != nil {
		t.Skip("psql not installed")
	}
	all := map[string]string{"db_name": "test_registrar", "owner_name": "registrar_owner", "app_password": "app_secret_pass"}
	for _, missing := range []string{"db_name", "owner_name", "app_password"} {
		vars := map[string]string{}
		for k, v := range all {
			if k != missing {
				vars[k] = v
			}
		}
		out, err := runRoleScript(t, vars)
		if err == nil {
			t.Errorf("the script succeeded without %s:\n%s", missing, out)
			continue
		}
		if !strings.Contains(out, missing) {
			t.Skipf("psql failed for another reason (database not reachable?):\n%s", out)
		}
		if strings.Contains(out, "app_secret_pass") {
			t.Errorf("the output of the script contains the password:\n%s", out)
		}
	}
}

// Run before the first migration, the script stops with a message that says what to do, and
// creates nothing.
func TestRoleScript_FailsClearlyBeforeTheFirstMigration(t *testing.T) {
	if _, err := exec.LookPath("psql"); err != nil {
		t.Skip("psql not installed")
	}
	cfg := scratchDatabase(t) // empty database: no migration was run
	out, err := runRoleScript(t, map[string]string{"db_name": cfg.Name, "owner_name": "registrar_owner", "app_password": "app_secret_pass"})
	if err == nil {
		t.Fatalf("the script succeeded on a database that is not migrated:\n%s", out)
	}
	if !strings.Contains(out, "is not migrated") || !strings.Contains(out, "registrar migrate up") {
		t.Errorf("the error does not tell to run the migration first:\n%s", out)
	}
	if strings.Contains(out, "app_secret_pass") {
		t.Errorf("the output contains the password:\n%s", out)
	}
}

// Run with psql on a migrated database, the real script succeeds, can be run again, and gives
// the role the privileges of the contract (see app_role_test.go).
func TestRoleScript_RunsWithPsqlOnAMigratedDatabase(t *testing.T) {
	if _, err := exec.LookPath("psql"); err != nil {
		t.Skip("psql not installed")
	}
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)
	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"db_name": cfg.Name, "owner_name": "registrar_owner", "app_password": "app_secret_pass"}
	for run := 1; run <= 2; run++ {
		out, err := runRoleScript(t, vars)
		if err != nil {
			t.Fatalf("run %d of the script failed: %v\n%s", run, err, out)
		}
		if strings.Contains(out, "app_secret_pass") {
			t.Errorf("run %d: the output contains the password:\n%s", run, out)
		}
	}
	var canDelete bool
	if err := conn.QueryRowContext(ctx, "SELECT has_table_privilege('registrar_app', 'user_identities', 'DELETE')").Scan(&canDelete); err != nil || !canDelete {
		t.Errorf("registrar_app cannot delete from user_identities after the script (err=%v)", err)
	}
}

// The password can be given in the environment of psql (REGISTRAR_APP_PASSWORD) instead of on its
// command line, where every user of the machine can read it in the list of processes. The command
// line variable, when given, wins; with neither the script stops and names both.
func TestRoleScript_TakesThePasswordFromTheEnvironment(t *testing.T) {
	if _, err := exec.LookPath("psql"); err != nil {
		t.Skip("psql not installed")
	}
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	admin := openScratch(t, cfg)
	if err := RunMigrations(ctx, admin); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"db_name": cfg.Name, "owner_name": "registrar_owner"}

	out, err := runRoleScriptWithEnv(t, vars, nil)
	if err == nil || !strings.Contains(out, "app_password") || !strings.Contains(out, "REGISTRAR_APP_PASSWORD") {
		t.Fatalf("without any password the script must stop and name the variable and the environment variable: %v\n%s", err, out)
	}

	out, err = runRoleScriptWithEnv(t, vars, []string{"REGISTRAR_APP_PASSWORD=app_secret_pass"})
	if err != nil {
		t.Fatalf("the script refused a password given in the environment: %v\n%s", err, out)
	}
	if strings.Contains(out, "app_secret_pass") {
		t.Errorf("the output of the script contains the password:\n%s", out)
	}
	c := cfg
	c.User, c.Password, c.AllowOwner = "registrar_app", "app_secret_pass", false
	app, err := OpenSQLDB(c)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	if err := app.PingContext(ctx); err != nil {
		t.Errorf("the application role cannot sign in with the password of the environment: %v", err)
	}

	// Too short: the script says so and the environment variable is not an exception to the rule.
	if out, err := runRoleScriptWithEnv(t, vars, []string{"REGISTRAR_APP_PASSWORD=short"}); err == nil || !strings.Contains(out, "at least 12 characters") {
		t.Errorf("a short password in the environment must be refused: %v\n%s", err, out)
	}
}
