// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
)

// "0" and "off" for a session limit are accepted (a deployer may rely on them: a pooler that
// refuses start-up parameters, a limit carried by the role), but in production the server says at
// start-up which limits are not bounded by it.
func TestUnboundedSessionLimitsAreWarnedAboutInProduction(t *testing.T) {
	t.Setenv("REGISTRAR_DB_STATEMENT_TIMEOUT", "0")
	t.Setenv("REGISTRAR_DB_LOCK_TIMEOUT", "off")
	t.Setenv("REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT", "20m")
	cfg := LoadConfigFromEnv()
	cfg.Production = true

	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(log.Writer())
	warnUnboundedSessionLimits(cfg)
	got := out.String()
	for _, name := range []string{"REGISTRAR_DB_STATEMENT_TIMEOUT", "REGISTRAR_DB_LOCK_TIMEOUT"} {
		if !strings.Contains(got, name) {
			t.Errorf("no warning names %s: %q", name, got)
		}
	}
	if strings.Contains(got, "REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT") {
		t.Errorf("a limit that is set is named in the warning: %q", got)
	}

	// Nothing unusual: no warning; and none outside production.
	out.Reset()
	c := testOwnerConfig("x")
	c.Production = true
	c.StatementTimeout, c.LockTimeout, c.IdleInTxTimeout = 90*time.Second, 5*time.Second, 0
	warnUnboundedSessionLimits(c)
	if out.Len() != 0 {
		t.Errorf("unset limits take their defaults: no warning expected, got %q", out.String())
	}
	cfg.Production = false
	warnUnboundedSessionLimits(cfg)
	if out.Len() != 0 {
		t.Errorf("no warning outside production, got %q", out.String())
	}
}
