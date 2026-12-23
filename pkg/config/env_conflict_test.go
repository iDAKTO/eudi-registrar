// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A generic ENV set by the platform never turns a production registrar into a development one,
// and REGISTRAR_ENV wins when both name a development environment.
func TestEnvironment_RegistrarEnvAndGenericEnvDisagree(t *testing.T) {
	for _, tc := range []struct {
		registrar, generic, config string
		want                       string
		conflict                   bool
	}{
		{"production", "dev", "", "production", true},
		{"production", "local", "", "production", true},
		{"dev", "production", "", "production", true},
		{"local", "staging", "", "production", true},
		{"local", "dev", "", "local", true},
		{"test", "development", "", "test", true},
		{"production", "", "dev", "production", false},
		{"", "dev", "production", "dev", false},
		{"dev", "development", "", "dev", false},
		{"", "", "local", "local", false},
		{"", "", "", "production", false},
	} {
		t.Setenv("REGISTRAR_ENV", tc.registrar)
		t.Setenv("ENV", tc.generic)
		if got := Environment(tc.config); got != tc.want {
			t.Errorf("REGISTRAR_ENV=%q ENV=%q config=%q: environment %q, want %q", tc.registrar, tc.generic, tc.config, got, tc.want)
		}
		if got := EnvironmentConflict() != ""; got != tc.conflict {
			t.Errorf("REGISTRAR_ENV=%q ENV=%q: conflict reported = %v, want %v", tc.registrar, tc.generic, got, tc.conflict)
		}
	}
}

func TestLoadConfig_RegistrarEnvWinsOverGenericEnv(t *testing.T) {
	t.Setenv("REGISTRAR_ENV", "production")
	t.Setenv("ENV", "dev")
	t.Setenv("APP_ENV", "")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Skipf("configuration cannot be loaded in this environment: %v", err)
	}
	if cfg.Env != "production" || !cfg.IsProduction() {
		t.Fatalf("Env = %q, production = %v; REGISTRAR_ENV must win over a generic ENV", cfg.Env, cfg.IsProduction())
	}
}

// A configuration file that exists but cannot be read stops the server; a missing one does not.
func TestLoadConfig_UnreadableFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadConfig(filepath.Join(dir, "absent.yaml")); err != nil && strings.Contains(err.Error(), "config file") {
		t.Fatalf("a missing file must not be an error: %v", err)
	}
	broken := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(broken, []byte("server: [unclosed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(broken); err == nil || !strings.Contains(err.Error(), "parsing config file") {
		t.Fatalf("a file that does not parse must stop the server: %v", err)
	}
	if os.Geteuid() != 0 {
		locked := filepath.Join(dir, "locked.yaml")
		if err := os.WriteFile(locked, []byte("port: 1\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(locked); err == nil || !strings.Contains(err.Error(), "reading config file") {
			t.Fatalf("an unreadable file must stop the server: %v", err)
		}
	}
	if os.Geteuid() != 0 {
		// The file cannot even be looked up: this was taken for "absent" before.
		sealed := filepath.Join(dir, "sealed")
		if err := os.Mkdir(sealed, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sealed, "config.yaml"), []byte("port: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sealed, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(sealed, 0o700)
		if _, err := LoadConfig(filepath.Join(sealed, "config.yaml")); err == nil || !strings.Contains(err.Error(), "reading config file") {
			t.Fatalf("a file that cannot be looked up must stop the server: %v", err)
		}
	}
	// A directory in place of the file is not a missing file either.
	if _, err := LoadConfig(dir); err == nil || !strings.Contains(err.Error(), "reading config file") {
		t.Fatalf("a directory in place of the file must stop the server: %v", err)
	}
}
