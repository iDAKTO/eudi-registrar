// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"
)

func TestEnvironment_SourcesAndClassification(t *testing.T) {
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "")

	for _, tc := range []struct {
		value      string
		want       string
		production bool
	}{
		{"local", "local", false},
		{" LOCAL ", "local", false},
		{"dev", "dev", false},
		{"development", "dev", false},
		{"Test", "test", false},
		{"", "production", true},
		{"prod", "production", true},
		{"production", "production", true},
		{"prd", "production", true},
		{"staging", "production", true},
		{"developer", "production", true},
		{"locally", "production", true},
	} {
		if got := Environment(tc.value); got != tc.want {
			t.Errorf("Environment(%q) = %q, want %q", tc.value, got, tc.want)
		}
		if got := IsProductionEnv(tc.value); got != tc.production {
			t.Errorf("IsProductionEnv(%q) = %v, want %v", tc.value, got, tc.production)
		}
	}

	t.Run("priority ENV, REGISTRAR_ENV, config", func(t *testing.T) {
		t.Setenv("REGISTRAR_ENV", "dev")
		if got := Environment("production"); got != "dev" {
			t.Fatalf("REGISTRAR_ENV must beat the config value, got %q", got)
		}
		t.Setenv("ENV", "staging")
		if got := Environment("dev"); got != "production" {
			t.Fatalf("ENV must beat REGISTRAR_ENV, got %q", got)
		}
	})

	t.Run("default configuration is production", func(t *testing.T) {
		if !DefaultConfig().IsProduction() {
			t.Fatal("DefaultConfig must be production: relaxations need an explicit environment")
		}
	})
}

func TestIsLoopback(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://localhost:8080":                      true,
		"http://LOCALHOST/":                          true,
		"http://127.0.0.1:8080/x":                    true,
		"http://127.0.0.2":                           true,
		"http://[::1]:8080":                          true,
		"https://localhost.example.org":              false,
		"https://registrar.localhost.example.org":    false,
		"http://127.0.0.1.example.org":               false,
		"http://127.evil.example":                    false,
		"https://example.org/?next=http://localhost": false,
		"https://evil.example/localhost":             false,
		"http://localhost@evil.example/":             false,
		"https://registrar.example.org":              false,
		"":                                           false,
		"localhost:8080":                             false, // not an absolute URL
	} {
		if got := IsLoopbackURL(raw); got != want {
			t.Errorf("IsLoopbackURL(%q) = %v, want %v", raw, got, want)
		}
	}
	for host, want := range map[string]bool{
		"localhost": true, "127.0.0.1": true, "::1": true, "127.5.5.5": true,
		"127.evil.example": false, "localhost.example.org": false, "10.0.0.1": false, "": false,
	} {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestValidate_LookalikeLocalHostsAreNotLocal(t *testing.T) {
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "")
	base := func() *Config {
		cfg := DefaultConfig()
		withTestEntraID(cfg)
		cfg.Env = "dev"
		cfg.Paths.CADir = "./pki"
		cfg.Catalog.BaseURL = "https://catalog.example.org"
		cfg.Security.KEKSecret = testKEK
		return cfg
	}

	cfg := base()
	cfg.Server.PublicURL = "http://localhost.example.org"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must use HTTPS") {
		t.Fatalf("a public URL on localhost.example.org must need HTTPS, got: %v", err)
	}

	cfg = base()
	cfg.Server.PublicURL = "https://registrar.example.org"
	cfg.OIDC.Providers["entraid"].RedirectURI = "http://127.0.0.1.example.org/oidc/entraid/callback"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must use HTTPS") {
		t.Fatalf("a redirect URI on 127.0.0.1.example.org must need HTTPS, got: %v", err)
	}

	cfg = base()
	cfg.Server.PublicURL = "http://127.0.0.1:8080"
	cfg.OIDC.Providers["entraid"].RedirectURI = "http://localhost:8080/oidc/entraid/callback"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loopback URLs must be accepted over HTTP, got: %v", err)
	}

	// Mock sign-in on a look-alike host is refused even in a dev environment.
	cfg = base()
	cfg.AuthMode = "mock"
	cfg.Server.PublicURL = "https://localhost.example.org"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "mock authentication") {
		t.Fatalf("mock sign-in must be refused on localhost.example.org, got: %v", err)
	}
}

func TestValidate_UnknownOrEmptyEnvironmentIsProduction(t *testing.T) {
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "")
	for _, env := range []string{"", "prd", "staging", "preprod"} {
		t.Run("env="+env, func(t *testing.T) {
			cfg := DefaultConfig()
			withTestEntraID(cfg)
			cfg.Env = env
			cfg.Paths.CADir = "./pki"
			cfg.Catalog.BaseURL = "https://catalog.example.org"
			cfg.Server.PublicURL = "https://registrar.example.org"
			cfg.PKI.WRPRCProviderOrg = "Example Trust Services"
			withTestProviders(cfg)
			cfg.Security.KEKSecret = testKEK

			if err := cfg.Validate(); err != nil {
				t.Fatalf("a complete production configuration must be valid, got: %v", err)
			}

			c := *cfg
			c.Debug.ToolsEnabled = true
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_DEBUG_TOOLS") {
				t.Errorf("debug tools must be refused, got: %v", err)
			}

			c = *cfg
			c.Security.KEKSecret = ""
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_KEK is required") {
				t.Errorf("an empty KEK must be refused (no ephemeral key), got: %v", err)
			}

			c = *cfg
			c.AuthMode = "mock"
			c.Server.PublicURL = "http://localhost:8080"
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "mock authentication") {
				t.Errorf("mock sign-in must be refused, got: %v", err)
			}
		})
	}
}

func TestValidate_KEKStrengthInProduction(t *testing.T) {
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "")
	base := func(env string) *Config {
		cfg := DefaultConfig()
		withTestEntraID(cfg)
		cfg.Env = env
		cfg.Paths.CADir = "./pki"
		cfg.Catalog.BaseURL = "https://catalog.example.org"
		cfg.Server.PublicURL = "https://registrar.example.org"
		cfg.PKI.WRPRCProviderOrg = "Example Trust Services"
		withTestProviders(cfg)
		return cfg
	}
	good := []string{
		"co2ZQZcSLwEaCdVHzxGR/i4lEXakbR9J/RbsFMUFX6s=",                     // base64 of 32 random bytes
		"co2ZQZcSLwEaCdVHzxGR_i4lEXakbR9J_RbsFMUFX6s",                      // URL-safe base64, no padding
		"dcc84cd3057d07371e09c58bdb55db6b3d79a3a5e2efcb07603f8c2938b4ccc7", // hex of 32 random bytes
	}
	bad := []string{
		"short", "changeme", "dGVzdA==",
		"0123456789abcdef0123456789abcde",                     // 31 characters
		"0123456789abcdef0123456789abcdef",                    // 32 characters: a passphrase, not 32 random bytes
		"a much longer passphrase than thirty-two characters", // passphrase
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",        // 32 zero bytes
		"0000000000000000000000000000000000000000000000000000000000000000",
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",                     // counter 0..31
		"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",                     // the same 16 characters twice
		"abababababababababababababababababababababababababababababababab", // repeated pattern in hex
	}

	for _, k := range good {
		cfg := base("production")
		cfg.Security.KEKSecret = k
		if err := cfg.Validate(); err != nil {
			t.Errorf("production KEK %q must be accepted, got: %v", k, err)
		}
	}
	for _, k := range bad {
		cfg := base("production")
		cfg.Security.KEKSecret = k
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_KEK is not acceptable") {
			t.Errorf("production KEK %q must be refused, got: %v", k, err)
		}
		// A short passphrase stays possible in a development environment.
		cfg = base("dev")
		cfg.Security.KEKSecret = k
		if err := cfg.Validate(); err != nil {
			t.Errorf("dev KEK %q must be accepted, got: %v", k, err)
		}
	}
}

func TestValidate_DefaultProviderOrgRefusedInProduction(t *testing.T) {
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "")
	cfg := DefaultConfig()
	withTestEntraID(cfg)
	cfg.Env = "production"
	cfg.Paths.CADir = "./pki"
	cfg.Catalog.BaseURL = "https://catalog.example.org"
	cfg.Server.PublicURL = "https://registrar.example.org"
	cfg.Security.KEKSecret = testKEK

	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "wrprcProviderOrg") {
		t.Fatalf("the default provider organisation must be refused in production, got: %v", err)
	}
	cfg.PKI.WRPRCProviderOrg = "Example Trust Services"
	withTestProviders(cfg)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a named provider organisation must be accepted, got: %v", err)
	}
	cfg.Env = "dev"
	cfg.PKI.WRPRCProviderOrg = defaultWRPRCProviderOrg
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the default provider organisation is accepted in dev, got: %v", err)
	}
}

// The broad test refuses every spelling of the machine itself: trailing dot, any
// "*.localhost", legacy IPv4 forms, unspecified addresses.
func TestIsLocalOnlyHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "localhost.": true, "localhost..": true,
		"app.localhost": true, "app.localhost.": true, "a.b.LocalHost": true,
		"127.0.0.1": true, "127.5.5.5": true, "127.1": true, "127.0.1": true, "0x7f.1": true,
		"0x7f000001": true, "0177.0.0.1": true, "2130706433": true, "127.0.0.1.": true,
		"0.0.0.0": true, "0": true, "0.1": true, "::": true, "[::]": true, "::1": true, "[::1]": true,
		"0:0:0:0:0:0:0:0": true, "::ffff:127.0.0.1": true, "fe80::1%lo0": false,
		"registrar.example.org": false, "localhost.example.org": false, "notlocalhost": false,
		"127.evil.example": false, "127.0.0.1.example.org": false, "10.0.0.1": false, "8.8.8.8": false,
		"128.0.0.1": false, "1.2.3.4.5": false, "0x": false, "256.0.0.1": false, "": false, ".": false,
		"2001:db8::1": false, "4294967296": false,
	} {
		if got := IsLocalOnlyHost(host); got != want {
			t.Errorf("IsLocalOnlyHost(%q) = %v, want %v", host, got, want)
		}
	}
	for raw, want := range map[string]bool{
		"https://localhost./": true, "https://app.localhost/": true, "https://127.1/": true,
		"https://0.0.0.0:8443/": true, "https://[::]:8443/": true, "https://0x7f.0.0.1/": true,
		"https://registrar.example.org/": false, "https://localhost@evil.example/": false,
		"": false, "localhost": false,
	} {
		if got := IsLocalOnlyURL(raw); got != want {
			t.Errorf("IsLocalOnlyURL(%q) = %v, want %v", raw, got, want)
		}
	}
}

// The narrow test, which grants development relaxations, does not follow the broad one: none of
// the extra spellings becomes "loopback", so no relaxation is wider than before.
func TestIsLoopbackHost_StaysNarrow(t *testing.T) {
	for _, host := range []string{
		"localhost.", "app.localhost", "127.1", "0x7f.0.0.1", "0177.0.0.1", "2130706433",
		"0.0.0.0", "[::]", "::", "0", "localhost..",
	} {
		if IsLoopbackHost(host) {
			t.Errorf("IsLoopbackHost(%q) = true: a development relaxation would apply to it", host)
		}
		if IsLoopbackURL("http://" + host + "/") {
			t.Errorf("IsLoopbackURL(http://%s/) = true", host)
		}
	}
}
