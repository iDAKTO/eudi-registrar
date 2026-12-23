// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"errors"
	"strings"
	"testing"
)

func TestConfig_FormatDSN_PasswordMasked(t *testing.T) {
	cfg := Config{
		Host:     "example.org",
		Port:     5432,
		Name:     "registrar",
		User:     "registrar_owner",
		Password: "supersecretpassword123!",
		SSLMode:  "require",
	}

	masked := cfg.FormatDSN(true)
	if strings.Contains(masked, "supersecretpassword123!") {
		t.Fatalf("FormatDSN(true) leaked password: %s", masked)
	}
	if !strings.Contains(masked, "registrar_owner:***@example.org:5432/registrar?sslmode=require") {
		t.Fatalf("Unexpected masked DSN: %s", masked)
	}

	raw := cfg.FormatDSN(false)
	if strings.Contains(raw, "***") {
		t.Fatalf("FormatDSN(false) contained masked password: %s", raw)
	}
	if !strings.Contains(raw, "supersecretpassword123") {
		t.Fatalf("FormatDSN(false) did not contain password: %s", raw)
	}
}

func TestConfig_Validate_SSLModes(t *testing.T) {
	baseCfg := Config{
		Host:     "example.org",
		Port:     5432,
		Name:     "registrar",
		User:     "registrar_owner",
		Password: "pass",
	}

	// 1. Accepted modes on remote host
	validModes := []string{"require", "verify-ca", "verify-full"}
	for _, m := range validModes {
		cfg := baseCfg
		cfg.SSLMode = m
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected sslmode=%s to be accepted, got error: %v", m, err)
		}
	}

	// 2. Prohibited modes on remote host
	rejectedModes := []struct {
		mode string
		err  string
	}{
		{"disable", "sslmode=disable is strictly forbidden"},
		{"allow", "sslmode=allow is forbidden"},
		{"prefer", "sslmode=prefer is forbidden"},
		{"invalid-mode", "unrecognised sslmode"},
	}

	for _, tc := range rejectedModes {
		cfg := baseCfg
		cfg.SSLMode = tc.mode
		err := cfg.Validate()
		if err == nil {
			t.Fatalf("expected sslmode=%s to be rejected, but got nil", tc.mode)
		}
		if !strings.Contains(err.Error(), tc.err) {
			t.Fatalf("expected error containing '%s' for sslmode=%s, got: %v", tc.err, tc.mode, err)
		}
	}

	// 3. Localhost exception: disable is permitted ONLY with AllowDisableSSL=true
	localCfg := Config{
		Host:            "127.0.0.1",
		Port:            5432,
		Name:            "test_registrar",
		User:            "test_user",
		Password:        "pass",
		SSLMode:         "disable",
		AllowDisableSSL: true,
	}
	if err := localCfg.Validate(); err != nil {
		t.Fatalf("expected localhost with AllowDisableSSL=true to pass, got: %v", err)
	}

	// Localhost with AllowDisableSSL=false must be rejected
	localCfg.AllowDisableSSL = false
	if err := localCfg.Validate(); err == nil {
		t.Fatal("expected localhost with AllowDisableSSL=false to be rejected for sslmode=disable, got nil")
	}

	// Localhost with prefer or allow must still be rejected
	localCfg.SSLMode = "prefer"
	localCfg.AllowDisableSSL = true
	if err := localCfg.Validate(); err == nil {
		t.Fatal("expected localhost with sslmode=prefer to be rejected, got nil")
	}

	localCfg.SSLMode = "allow"
	if err := localCfg.Validate(); err == nil {
		t.Fatal("expected localhost with sslmode=allow to be rejected, got nil")
	}
}

func TestLoadConfigFromEnv_DefaultSSLModeIsVerifyFull(t *testing.T) {
	t.Setenv("REGISTRAR_DB_SSLMODE", "")
	if got := LoadConfigFromEnv().SSLMode; got != "verify-full" {
		t.Fatalf("default sslmode = %q, want verify-full", got)
	}
	t.Setenv("REGISTRAR_DB_SSLMODE", "require")
	if got := LoadConfigFromEnv().SSLMode; got != "require" {
		t.Fatalf("explicit sslmode = %q, want require", got)
	}
}

func TestLoadConfigFromEnv_Production(t *testing.T) {
	for _, tc := range []struct {
		env, registrarEnv string
		want              bool
	}{
		// Production is the default: only an explicit local, dev or test environment relaxes it.
		{"", "", true}, {"production", "", true}, {"prod", "", true}, {"", "production", true},
		{"staging", "", true}, {"", " PRODUCTION ", true},
		// A generic ENV set by the platform never relaxes a registrar that asks for production.
		{"development", "production", true}, {"production", "dev", true},
		{"local", "", false}, {"", "test", false}, {"", " DEV ", false}, {"dev", "local", false},
	} {
		t.Setenv("ENV", tc.env)
		t.Setenv("REGISTRAR_ENV", tc.registrarEnv)
		t.Setenv("APP_ENV", "")
		if got := LoadConfigFromEnv().Production; got != tc.want {
			t.Errorf("ENV=%q REGISTRAR_ENV=%q: Production = %v, want %v", tc.env, tc.registrarEnv, got, tc.want)
		}
	}
}

func TestConfig_Validate_RequireRefusedInProduction(t *testing.T) {
	cfg := Config{Host: "db.example.org", Port: 5432, Name: "n", User: "u", Password: "p", SSLMode: "require"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("require outside production should be accepted: %v", err)
	}
	cfg.Production = true
	if err := cfg.Validate(); !errors.Is(err, ErrWeakSSLMode) {
		t.Fatalf("require in production: err = %v, want ErrWeakSSLMode", err)
	}
	for _, m := range []string{"verify-ca", "verify-full"} {
		cfg.SSLMode = m
		if err := cfg.Validate(); err != nil {
			t.Fatalf("%s in production should be accepted: %v", m, err)
		}
	}
}

func TestConfig_Validate_SSLRootCertMustExist(t *testing.T) {
	cfg := Config{Host: "db.example.org", Port: 5432, Name: "n", User: "u", Password: "p", SSLRootCert: "/nonexistent/ca.pem"}
	for _, m := range []string{"verify-ca", "verify-full", "require"} {
		cfg.SSLMode = m
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s with a missing sslrootcert file should be rejected", m)
		}
	}
	cfg.SSLMode, cfg.SSLRootCert = "verify-full", "system"
	if err := cfg.Validate(); err != nil {
		t.Errorf("sslrootcert=system should be accepted: %v", err)
	}
}

func TestConfig_Validate_DisableOnlyOnExactLoopback(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "127.0.0.1": true, "127.0.0.2": true, "::1": true,
		"127.evil.example": false, "127.0.0.1.evil.example": false, "localhost.evil.example": false, "10.0.0.1": false,
	} {
		cfg := Config{Host: host, Port: 5432, Name: "n", User: "u", Password: "p", SSLMode: "disable", AllowDisableSSL: true}
		if got := cfg.Validate() == nil; got != want {
			t.Errorf("sslmode=disable on %q accepted = %v, want %v", host, got, want)
		}
	}
}

// A numeric setting that is set and cannot be read stops the start-up with a message that names
// the variable; it is never replaced by its default.
func TestLoadConfigFromEnv_UnreadableNumbersAreRefused(t *testing.T) {
	for _, name := range []string{"REGISTRAR_DB_PORT", "REGISTRAR_DB_MAX_CONNS", "REGISTRAR_DB_MIN_CONNS"} {
		for _, bad := range []string{"54x29", "abc", "0", "-3"} {
			t.Run(name+"="+bad, func(t *testing.T) {
				t.Setenv(name, bad)
				cfg := LoadConfigFromEnv()
				cfg.Host, cfg.Name, cfg.User, cfg.SSLMode = "db.example.org", "registrar", "app", "verify-full"
				err := cfg.Validate()
				if err == nil || !strings.Contains(err.Error(), name) {
					t.Fatalf("Validate() = %v, want an error that names %s", err, name)
				}
			})
		}
	}
	t.Setenv("REGISTRAR_DB_PORT", " 5433 ")
	if cfg := LoadConfigFromEnv(); cfg.Port != 5433 || cfg.SettingError != nil {
		t.Fatalf("a readable value: port=%d err=%v", cfg.Port, cfg.SettingError)
	}
}
