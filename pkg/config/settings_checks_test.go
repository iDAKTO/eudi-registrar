// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"
	"time"
)

// A boolean that is set and is not one stops the load and names the variable; the documented
// spellings are read as before.
func TestLoadConfig_BooleansAreStrict(t *testing.T) {
	names := []string{
		"REGISTRAR_DEBUG_TOOLS", "REGISTRAR_SMTP_ENABLED", "SMTP_ENABLED", "REGISTRAR_SMTP_ALLOW_DISABLED",
		"REGISTRAR_NOTIFICATION_PRODUCTION_WORDING", "REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM",
		"REGISTRAR_OIDC_ENTRAID_ENABLED", "REGISTRAR_OIDC_KEYCLOAK_ENABLED", "REGISTRAR_OIDC_GOOGLE_ENABLED",
		"REGISTRAR_OIDC_PROVIDERS_GOOGLE_ENABLED",
	}
	for _, name := range names {
		for _, bad := range []string{"ture", "yes", "on", "enabled"} {
			t.Run(name+"="+bad, func(t *testing.T) {
				clearEnv(t)
				t.Setenv("REGISTRAR_ENV", "local")
				t.Setenv(name, bad)
				if _, err := LoadConfig(""); err == nil || !strings.Contains(err.Error(), name) {
					t.Errorf("err = %v, want an error that names the variable", err)
				}
			})
		}
	}
	for value, want := range map[string]bool{"true": true, "TRUE": true, "True": true, "1": true, " true ": true, "false": false, "0": false} {
		t.Run("read "+value, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("REGISTRAR_ENV", "local")
			t.Setenv("REGISTRAR_DEBUG_TOOLS", value)
			cfg, err := LoadConfig("")
			if err != nil {
				t.Fatalf("%q: %v", value, err)
			}
			if cfg.Debug.ToolsEnabled != want {
				t.Errorf("%q read as %v, want %v", value, cfg.Debug.ToolsEnabled, want)
			}
		})
	}
}

func TestValidate_RefusesSettingsThatMakeNoSense(t *testing.T) {
	clearEnv(t)
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"response delay too long", func(c *Config) { c.Policy.ResponseDays = 200000 }, "policy.responseDays"},
		{"negative response delay", func(c *Config) { c.Policy.ResponseDays = -1 }, "policy.responseDays"},
		{"server port 0", func(c *Config) { c.Server.Port = 0 }, "server.port"},
		{"server port too high", func(c *Config) { c.Server.Port = 70000 }, "server.port"},
		{"smtp port too high", func(c *Config) { c.SMTP.Port = 65536 }, "smtp.port"},
		{"check interval not below the refresh margin", func(c *Config) {
			c.CRL.CheckInterval, c.CRL.RefreshAfter = time.Hour, time.Minute
		}, "crl.checkInterval"},
		{"refresh margin not below the validity", func(c *Config) {
			c.CRL.CheckInterval, c.CRL.RefreshAfter = time.Minute, 48*time.Hour
		}, "crl.refreshAfter"},
		{"check interval of a millisecond", func(c *Config) {
			c.CRL.CheckInterval, c.CRL.RefreshAfter = time.Millisecond, 2*time.Millisecond
		}, "crl.checkInterval"},
		{"check interval alone below a minute", func(c *Config) { c.CRL.CheckInterval, c.CRL.RefreshAfter = time.Second, 0 }, "crl.checkInterval"},
		{"public limit of one request a minute", func(c *Config) { c.Server.PublicRateLimit = 1 }, "server.publicRateLimit"},
		{"notices kept for ever by a typing mistake", func(c *Config) { c.SMTP.OutboxRetentionDays = 100000 }, "outboxRetentionDays"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := productionConfig()
			cfg.Env = "local"
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal that names %s", err, tc.want)
			}
		})
	}
	cfg := productionConfig()
	cfg.Policy.ResponseDays, cfg.CRL.CheckInterval, cfg.CRL.RefreshAfter = 30, 15*time.Minute, 12*time.Hour
	if err := cfg.Validate(); err != nil {
		t.Errorf("sound values are accepted: %v", err)
	}
}

func TestStartupWarnings(t *testing.T) {
	cfg := DefaultConfig()
	if w := cfg.StartupWarnings(); len(w) != 0 {
		t.Errorf("the defaults warn: %v", w)
	}
	cfg.Server.PublicRateLimit = 0
	cfg.Server.TrustedProxyRanges = []string{"10.0.0.0/8", "0.0.0.0/0", "::/0"}
	w := strings.Join(cfg.StartupWarnings(), "\n")
	for _, want := range []string{"REGISTRAR_PUBLIC_RATE_LIMIT", `"0.0.0.0/0"`, `"::/0"`} {
		if !strings.Contains(w, want) {
			t.Errorf("no warning that holds %s: %s", want, w)
		}
	}
	if strings.Contains(w, "10.0.0.0/8") {
		t.Errorf("a narrow range must not warn: %s", w)
	}
}

// The production guard on the placeholder supervisory authority does not depend on how the
// placeholder is written.
func TestValidate_PlaceholderSupervisoryAuthorityVariants(t *testing.T) {
	clearEnv(t)
	good := "https://dpo.example.net"
	for _, tc := range []struct{ name, uri, want string }{
		{DefaultSupervisoryAuthorityName, good, "NAME"},
		{"Data  protection supervisory authority", good, "NAME"},
		{" data protection\tsupervisory   authority. ", good, "NAME"},
		{"Real Office", "http://dpo.example.net", "URI"},
		{"Real Office", "ftp://dpo.example.net", "URI"},
		{"Real Office", "dpo.example.net", "URI"},
		{"Real Office", "https://supervisory-authority.example:443", "URI"},
		{"Real Office", "https://www.supervisory-authority.example/#", "URI"},
		{"Real Office", "https://supervisory-authority.example./?", "URI"},
		{"Real Office", "https://dpa.example", "URI"},
		{"Real Office", "https://office.test/path", "URI"},
		{"Real Office", "https://office.invalid", "URI"},
		{"Real Office", "https://office.localhost", "URI"},
		{"Real Office", "https://localhost", "URI"},
		{"Real Office", "https:///nohost", "URI"},
	} {
		cfg := productionConfig()
		cfg.Deployment.SupervisoryAuthorityName, cfg.Deployment.SupervisoryAuthorityURI = tc.name, tc.uri
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "SUPERVISORY_AUTHORITY_"+tc.want) {
			t.Errorf("name %q uri %q: err = %v, want a refusal that names SUPERVISORY_AUTHORITY_%s", tc.name, tc.uri, err, tc.want)
		}
	}
	cfg := productionConfig()
	cfg.Deployment.SupervisoryAuthorityName, cfg.Deployment.SupervisoryAuthorityURI = "Real Office", "https://office.example.net/complaints"
	if err := cfg.Validate(); err != nil {
		t.Errorf("a real address is accepted: %v", err)
	}
}

// Every value the documentation, the example files and the defaults give passes the checks, so
// that the bounds on settings never refuse a documented deployment.
func TestValidate_DocumentedValuesPass(t *testing.T) {
	clearEnv(t)
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"defaults", func(c *Config) {}},
		{"public limit at the lowest accepted", func(c *Config) { c.Server.PublicRateLimit = MinPublicRateLimit }},
		{"crl periods at the lowest accepted", func(c *Config) {
			c.CRL.CheckInterval, c.CRL.RefreshAfter = MinCRLPeriod, 2*MinCRLPeriod
		}},
		{"crl periods of the documentation", func(c *Config) { c.CRL.CheckInterval, c.CRL.RefreshAfter = 15*time.Minute, 12*time.Hour }},
		{"notices kept", func(c *Config) { c.SMTP.OutboxRetentionDays = 0 }},
		{"notices kept ten years", func(c *Config) { c.SMTP.OutboxRetentionDays = 3650 }},
		{"response delay of one day", func(c *Config) { c.Policy.ResponseDays = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := productionConfig()
			tc.mutate(cfg)
			if err := cfg.Validate(); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}
