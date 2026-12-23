// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"
)

// A production registrar refuses the demonstrator wording and the demonstrator organisation
// name of the notices, and refuses to start with the mail gateway off unless that is acknowledged.
func TestValidate_ProductionRefusesDemonstratorNotices(t *testing.T) {
	clearEnv(t)

	cfg := productionConfig()
	cfg.SMTP.ProductionWording = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_NOTIFICATION_PRODUCTION_WORDING") {
		t.Fatalf("the demonstrator wording must be refused in production, got: %v", err)
	}

	for _, name := range []string{"", "  ", DefaultNoticeOrgName} {
		cfg = productionConfig()
		cfg.SMTP.OrgName = name
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_ORG_NAME") {
			t.Fatalf("the organisation name %q must be refused in production, got: %v", name, err)
		}
	}

	cfg = productionConfig()
	cfg.SMTP.Enabled, cfg.SMTP.AllowDisabled = false, false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_SMTP_ALLOW_DISABLED") {
		t.Fatalf("a production registrar must not start silently without mail, got: %v", err)
	}
	cfg.SMTP.AllowDisabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("running without mail is allowed once acknowledged: %v", err)
	}

	cfg = productionConfig()
	cfg.SMTP.Enabled, cfg.SMTP.AllowDisabled = true, false
	cfg.SMTP.From = "registrar@registry.fixture-notices.eu"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a production configuration with mail enabled needs no acknowledgement: %v", err)
	}

	// A dev environment keeps the demonstrator defaults.
	dev := DefaultConfig()
	dev.Env = "dev"
	if dev.SMTP.ProductionWording || dev.SMTP.OrgName != DefaultNoticeOrgName {
		t.Fatalf("the defaults are the demonstrator's: %+v", dev.SMTP)
	}
}

func TestLoadConfig_NoticeSettings(t *testing.T) {
	clearEnv(t)
	t.Setenv("REGISTRAR_NOTIFICATION_PRODUCTION_WORDING", "true")
	t.Setenv("REGISTRAR_SMTP_ALLOW_DISABLED", "1")
	t.Setenv("REGISTRAR_OUTBOX_RETENTION_DAYS", "45")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SMTP.ProductionWording || !cfg.SMTP.AllowDisabled || cfg.SMTP.OutboxRetentionDays != 45 {
		t.Fatalf("settings not read: %+v", cfg.SMTP)
	}
	t.Setenv("REGISTRAR_OUTBOX_RETENTION_DAYS", "-1")
	if _, err := LoadConfig(""); err == nil {
		t.Fatal("a negative retention must be refused")
	}
	t.Setenv("REGISTRAR_OUTBOX_RETENTION_DAYS", "")
	cfg, _ = LoadConfig("")
	if cfg.SMTP.OutboxRetentionDays != 30 {
		t.Fatalf("default retention is 30 days, got %d", cfg.SMTP.OutboxRetentionDays)
	}
}
