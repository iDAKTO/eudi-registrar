// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"
)

// The two contacts of the legal pages have no default: an address that nobody set is never shown.
func TestLoadConfig_LegalContactsHaveNoDefaultAndAreRead(t *testing.T) {
	clearEnv(t)
	t.Setenv("REGISTRAR_ENV", "local")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Deployment.RightsContact != "" || cfg.Deployment.ReportContact != "" {
		t.Errorf("defaults: %q %q, want none", cfg.Deployment.RightsContact, cfg.Deployment.ReportContact)
	}
	if d := DefaultDeployment(); d.RightsContact != "" || d.ReportContact != "" {
		t.Errorf("DefaultDeployment: %q %q, want none", d.RightsContact, d.ReportContact)
	}
	t.Setenv("REGISTRAR_RIGHTS_CONTACT", "privacy@office.fixture-notices.eu")
	t.Setenv("REGISTRAR_REPORT_CONTACT", "reports@office.fixture-notices.eu")
	cfg, err = LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Deployment.RightsContact != "privacy@office.fixture-notices.eu" || cfg.Deployment.ReportContact != "reports@office.fixture-notices.eu" {
		t.Errorf("settings not read: %q %q", cfg.Deployment.RightsContact, cfg.Deployment.ReportContact)
	}
}

// A production registrar names the contact for the rights of the persons concerned, and neither
// contact may be a placeholder or something other than one address.
func TestValidate_ProductionNeedsARealRightsContact(t *testing.T) {
	clearEnv(t)
	for _, tc := range []struct{ rights, report, want string }{
		{"", "", "REGISTRAR_RIGHTS_CONTACT"},
		{"dpo@example.org", "", "REGISTRAR_RIGHTS_CONTACT"},
		{"not an address", "", "REGISTRAR_RIGHTS_CONTACT"},
		{"privacy@office.fixture-notices.eu", "reports@example.org", "REGISTRAR_REPORT_CONTACT"},
		{"privacy@office.fixture-notices.eu", "two@a.fixture-notices.eu, b@a.fixture-notices.eu", "REGISTRAR_REPORT_CONTACT"},
	} {
		cfg := productionConfig()
		cfg.Deployment.RightsContact, cfg.Deployment.ReportContact = tc.rights, tc.report
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("rights %q report %q: err = %v, want a refusal that names %s", tc.rights, tc.report, err, tc.want)
		}
	}
	cfg := productionConfig()
	cfg.Deployment.RightsContact, cfg.Deployment.ReportContact = "privacy@office.fixture-notices.eu", ""
	if err := cfg.Validate(); err != nil {
		t.Errorf("a rights contact and no report contact: %v", err)
	}
	local := productionConfig()
	local.Env = "local"
	local.Deployment.RightsContact, local.Deployment.ReportContact = "", ""
	if err := local.Validate(); err != nil {
		t.Errorf("no contact outside production: %v", err)
	}
}
