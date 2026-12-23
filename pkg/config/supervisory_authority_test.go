// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"
)

func TestLoadConfig_SupervisoryAuthoritySettings(t *testing.T) {
	t.Setenv("REGISTRAR_ENV", "local")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Deployment.SupervisoryAuthorityName != DefaultSupervisoryAuthorityName || cfg.Deployment.SupervisoryAuthorityURI != DefaultSupervisoryAuthorityURI {
		t.Errorf("defaults: %q %q", cfg.Deployment.SupervisoryAuthorityName, cfg.Deployment.SupervisoryAuthorityURI)
	}
	t.Setenv("REGISTRAR_SUPERVISORY_AUTHORITY_NAME", "Example Office")
	t.Setenv("REGISTRAR_SUPERVISORY_AUTHORITY_URI", "https://office.example.net")
	cfg, err = LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Deployment.SupervisoryAuthorityName != "Example Office" || cfg.Deployment.SupervisoryAuthorityURI != "https://office.example.net" {
		t.Errorf("settings not read: %q %q", cfg.Deployment.SupervisoryAuthorityName, cfg.Deployment.SupervisoryAuthorityURI)
	}
}

// A production registrar refuses the placeholder supervisory authority, which the public page
// would show as a link; a local environment keeps it.
func TestValidate_ProductionRefusesPlaceholderSupervisoryAuthority(t *testing.T) {
	clearEnv(t)
	for _, tc := range []struct {
		name, uri, want string
	}{
		{DefaultSupervisoryAuthorityName, "https://dpo.example.net", "REGISTRAR_SUPERVISORY_AUTHORITY_NAME"},
		{"", "https://dpo.example.net", "REGISTRAR_SUPERVISORY_AUTHORITY_NAME"},
		{"Example Data Protection Office", DefaultSupervisoryAuthorityURI, "REGISTRAR_SUPERVISORY_AUTHORITY_URI"},
		{"Example Data Protection Office", DefaultSupervisoryAuthorityURI + "/", "REGISTRAR_SUPERVISORY_AUTHORITY_URI"},
		{"Example Data Protection Office", "", "REGISTRAR_SUPERVISORY_AUTHORITY_URI"},
	} {
		cfg := productionConfig()
		cfg.Deployment.SupervisoryAuthorityName, cfg.Deployment.SupervisoryAuthorityURI = tc.name, tc.uri
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("name %q uri %q: err = %v, want a refusal that names %s", tc.name, tc.uri, err, tc.want)
		}
	}
	cfg := productionConfig()
	if err := cfg.Validate(); err != nil {
		t.Errorf("a named authority is accepted: %v", err)
	}
	local := productionConfig()
	local.Env = "local"
	local.Deployment.SupervisoryAuthorityName, local.Deployment.SupervisoryAuthorityURI = DefaultSupervisoryAuthorityName, DefaultSupervisoryAuthorityURI
	if err := local.Validate(); err != nil {
		t.Errorf("the placeholder outside production: %v", err)
	}
}

// A numeric or duration setting that is set and cannot be read stops the load with a message that
// names the variable, instead of falling back to the default.
func TestLoadConfig_UnreadableNumbersAreRefused(t *testing.T) {
	for _, name := range []string{
		"PORT", "REGISTRAR_PORT", "REGISTRAR_RESPONSE_DAYS", "REGISTRAR_SMTP_PORT", "SMTP_PORT",
		"REGISTRAR_PKI_SIGNER_TIMEOUT", "PKI_SIGNER_TIMEOUT", "REGISTRAR_CRL_CHECK_INTERVAL", "REGISTRAR_CRL_REFRESH_AFTER",
		"REGISTRAR_PUBLIC_RATE_LIMIT", "REGISTRAR_RESPONSE_LIFETIME", "REGISTRAR_CHECK_RESPONSE_LIFETIME",
		"REGISTRAR_TRUSTED_PROXY_HOPS", "REGISTRAR_STATUS_LIST_SIZE", "REGISTRAR_WRPRC_REISSUE_BUDGET",
	} {
		t.Run(name, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("REGISTRAR_ENV", "local")
			t.Setenv(name, "12x")
			cfg, err := LoadConfig("")
			if err == nil {
				err = cfg.Validate()
			}
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("%s=12x: err = %v, want an error that names the variable", name, err)
			}
		})
	}
	for _, name := range []string{"REGISTRAR_PKI_SIGNER_TIMEOUT", "REGISTRAR_CRL_CHECK_INTERVAL", "REGISTRAR_CRL_REFRESH_AFTER"} {
		t.Setenv("REGISTRAR_ENV", "local")
		t.Setenv(name, "-5s")
		if _, err := LoadConfig(""); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s=-5s: err = %v", name, err)
		}
		t.Setenv(name, "")
	}
}
