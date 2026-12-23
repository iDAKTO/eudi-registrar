// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// clearEnvironment removes every setting that decides the environment or the storage.
func clearEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"ENV", "REGISTRAR_ENV", "APP_ENV", "REGISTRAR_DATA_DIR",
		"REGISTRAR_DB_HOST", "REGISTRAR_DB_NAME", "REGISTRAR_DB_USER", "REGISTRAR_DB_PASSWORD",
	} {
		t.Setenv(name, "")
	}
}

// inEmptyDirectory runs the test from an empty directory, so that config.yaml is the one the
// test writes (or none).
func inEmptyDirectory(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	return dir
}

// The administration commands apply the rule of the server: production by default, and no
// silent fall-back to file storage when the database settings are missing.
func TestOpenAdminRepository_NoSilentFileFallbackInProduction(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, dir string){
		"environment unset (production by default)": func(t *testing.T, dir string) {},
		"ENV=production":              func(t *testing.T, dir string) { t.Setenv("ENV", "production") },
		"an unknown environment name": func(t *testing.T, dir string) { t.Setenv("REGISTRAR_ENV", "staging") },
		"production selected by config.yaml": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("env: production\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a database host but no user": func(t *testing.T, dir string) { t.Setenv("REGISTRAR_DB_HOST", "db.example.org") },
	} {
		t.Run(name, func(t *testing.T) {
			clearEnvironment(t)
			dir := inEmptyDirectory(t)
			t.Setenv("REGISTRAR_DATA_DIR", filepath.Join(dir, "data"))
			setup(t, dir)
			repo, closeRepo, err := openAdminRepository(t.Context())
			if err == nil {
				closeRepo()
				t.Fatalf("a production environment without database settings opened %T", repo)
			}
			if !strings.Contains(err.Error(), "mandatory") {
				t.Errorf("unexpected error: %v", err)
			}
			if _, statErr := os.Stat(filepath.Join(dir, "data")); statErr == nil {
				t.Error("file storage was created although the command was refused")
			}
		})
	}
}

// File storage stays available to an explicit local, dev or test environment, in the data
// directory the server would use.
func TestOpenAdminRepository_FileStorageInADevelopmentEnvironment(t *testing.T) {
	for _, env := range []string{"local", "dev", "test"} {
		t.Run(env, func(t *testing.T) {
			clearEnvironment(t)
			dir := inEmptyDirectory(t)
			t.Setenv("ENV", env)
			t.Setenv("REGISTRAR_DATA_DIR", filepath.Join(dir, "custom-data"))
			repo, closeRepo, err := openAdminRepository(t.Context())
			if err != nil {
				t.Fatalf("the %s environment must get file storage: %v", env, err)
			}
			defer closeRepo()
			if repo.BaseDir() == "" || !strings.HasSuffix(repo.BaseDir(), "custom-data") {
				t.Errorf("base directory %q, want the configured data directory", repo.BaseDir())
			}
		})
	}
}

// A configuration file that cannot be parsed stops the server and the commands with a message
// that names the file; they do not run with the defaults.
func TestLoadConfig_UnparsableFileIsAnError(t *testing.T) {
	clearEnvironment(t)
	dir := inEmptyDirectory(t)
	t.Setenv("ENV", "local")
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("server: [this is: not valid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "config.yaml") {
		t.Fatalf("loadConfig on a malformed file: %v", err)
	}
	if _, _, err := openAdminRepository(t.Context()); err == nil || !strings.Contains(err.Error(), "config.yaml") {
		t.Fatalf("openAdminRepository on a malformed file: %v", err)
	}
	// A missing file is not an error: the environment configures the registrar.
	if err := os.Remove(filepath.Join(dir, "config.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(); err != nil {
		t.Fatalf("a missing config.yaml must not be an error: %v", err)
	}
}

// "admin bootstrap" has no default address.
func TestParseBootstrapArgs(t *testing.T) {
	if _, err := parseBootstrapArgs(nil); err == nil || !strings.Contains(err.Error(), "--email is required") {
		t.Errorf("no argument: %v", err)
	}
	if _, err := parseBootstrapArgs([]string{"--name", "Someone"}); err == nil {
		t.Error("--email missing must be refused")
	}
	if _, err := parseBootstrapArgs([]string{"--email", "  "}); err == nil {
		t.Error("a blank --email must be refused")
	}
	if _, err := parseBootstrapArgs([]string{"--email"}); err == nil || !strings.Contains(err.Error(), "needs a value") {
		t.Errorf("--email without a value: %v", err)
	}
	if _, err := parseBootstrapArgs([]string{"--email", "a@example.org", "--bogus", "x"}); err == nil {
		t.Error("an unknown argument must be refused")
	}
	opts, err := parseBootstrapArgs([]string{"--email", "alice@example.org", "--provider", "keycloak"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Email != "alice@example.org" || opts.Username != "alice" || opts.Provider != "keycloak" || opts.DisplayName != "Initial Administrator" {
		t.Errorf("unexpected options: %+v", opts)
	}
	if strings.Contains(opts.Email, "admin@example.org") {
		t.Error("the former default address is back")
	}
}

func TestWaitFor(t *testing.T) {
	done := make(chan struct{})
	if waitFor(done, 30*time.Millisecond) {
		t.Error("an open channel must time out")
	}
	close(done)
	if !waitFor(done, time.Second) {
		t.Error("a closed channel must return true")
	}
	if !waitFor(nil, time.Second) {
		t.Error("no worker to wait for must return true")
	}
}

func TestParseBootstrapArgs_PromoteExisting(t *testing.T) {
	opts, err := parseBootstrapArgs([]string{"--email", "a@example.org"})
	if err != nil || opts.PromoteExisting {
		t.Fatalf("by default the promotion is not confirmed: %+v, %v", opts, err)
	}
	opts, err = parseBootstrapArgs([]string{"--promote-existing", "--email", "a@example.org"})
	if err != nil || !opts.PromoteExisting || opts.Email != "a@example.org" {
		t.Fatalf("got %+v, %v", opts, err)
	}
}
