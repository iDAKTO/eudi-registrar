// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSessionTimeout(t *testing.T) {
	if d, ok := SessionTimeout(0, time.Minute); !ok || d != time.Minute {
		t.Errorf("unset keeps the default: %v %v", d, ok)
	}
	if d, ok := SessionTimeout(10*time.Second, time.Minute); !ok || d != 10*time.Second {
		t.Errorf("a configured value is used: %v %v", d, ok)
	}
	if _, ok := SessionTimeout(-1, time.Minute); ok {
		t.Error("a negative value sends nothing")
	}
}

func TestLoadConfigFromEnv_SessionLimitsAndBooleans(t *testing.T) {
	t.Setenv("REGISTRAR_DB_STATEMENT_TIMEOUT", "90s")
	t.Setenv("REGISTRAR_DB_LOCK_TIMEOUT", "off")
	t.Setenv("REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT", "0")
	cfg := LoadConfigFromEnv()
	if cfg.SettingError != nil {
		t.Fatal(cfg.SettingError)
	}
	if cfg.StatementTimeout != 90*time.Second || cfg.LockTimeout >= 0 {
		t.Errorf("statement %v lock %v", cfg.StatementTimeout, cfg.LockTimeout)
	}
	if d, ok := SessionTimeout(cfg.IdleInTxTimeout, DefaultIdleInTxTimeout); !ok || d.Milliseconds() != 0 {
		t.Errorf("0 means no limit, sent as 0: %v %v", d, ok)
	}

	for name, bad := range map[string]string{
		"REGISTRAR_DB_STATEMENT_TIMEOUT": "soon", "REGISTRAR_DB_LOCK_TIMEOUT": "-5s",
		"REGISTRAR_DB_ALLOW_OWNER": "ture", "REGISTRAR_DB_ALLOW_DISABLE_SSL": "yes",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, bad)
			err := LoadConfigFromEnv().SettingError
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("%s=%q: err = %v, want an error that names the variable", name, bad, err)
			}
		})
	}
	t.Run("port", func(t *testing.T) {
		c := testOwnerConfig("x")
		c.Port = 70000
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_DB_PORT") {
			t.Fatalf("err = %v", err)
		}
	})
}

// An idle-in-transaction limit shorter than the claim of a periodic job would cut the claim and let a
// second replica run the same job: it is refused. The default, "0" (none) and "off" pass.
func TestConfigValidate_IdleInTransactionLimitCoversTheJobClaim(t *testing.T) {
	for _, tc := range []struct {
		name    string
		idle    time.Duration
		refused bool
	}{
		{"unset", 0, false},
		{"none", time.Nanosecond, false},
		{"off", -1, false},
		{"the default", DefaultIdleInTxTimeout, false},
		{"the lowest accepted", MinIdleInTxTimeout, false},
		{"1ms", time.Millisecond, true},
		{"two minutes", 2 * time.Minute, true},
		{"just below", MinIdleInTxTimeout - time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testOwnerConfig("x")
			c.IdleInTxTimeout = tc.idle
			err := c.Validate()
			if tc.refused != (err != nil && strings.Contains(err.Error(), "REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT")) {
				t.Fatalf("err = %v, refused expected: %v", err, tc.refused)
			}
		})
	}
}

// The sessions of the pool carry the limits.
func TestConnect_SetsTheSessionLimits(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, tc := range []struct {
		name                          string
		statement, lock, idle         time.Duration
		wantStatement, wantLock, want string
	}{
		{"defaults", 0, 0, 0, "5min", "30s", "15min"},
		{"configured", 90 * time.Second, 5 * time.Second, 20 * time.Minute, "90s", "5s", "20min"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			c.StatementTimeout, c.LockTimeout, c.IdleInTxTimeout = tc.statement, tc.lock, tc.idle
			pool, err := Connect(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			for param, want := range map[string]string{
				"statement_timeout": tc.wantStatement, "lock_timeout": tc.wantLock, "idle_in_transaction_session_timeout": tc.want,
			} {
				var got string
				if err := pool.QueryRow(ctx, "SHOW "+param).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Errorf("%s = %q, want %q", param, got, want)
				}
			}
		})
	}
}
