// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"os"
	"strings"
	"testing"
)

func TestConfig_Validate_SecurityGuards(t *testing.T) {
	// Base valid config
	baseConfig := func() *Config {
		cfg := DefaultConfig()
		withTestEntraID(cfg)
		cfg.Paths.CADir = "./pki"
		cfg.Catalog.BaseURL = "https://catalog.example.org"
		cfg.Server.PublicURL = "https://registrar.example.org"
		cfg.AuthMode = "oidc"
		cfg.Env = "production"
		cfg.PKI.WRPRCProviderOrg = "Example Trust Services"
		withTestProviders(cfg)
		cfg.Security.KEKSecret = testKEK
		return cfg
	}

	t.Run("Missing paths.caDir is rejected", func(t *testing.T) {
		cfg := baseConfig()
		cfg.Paths.CADir = ""
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error when paths.caDir is empty, got nil")
		}
		if !strings.Contains(err.Error(), "paths.caDir (REGISTRAR_CA_DIR) is required") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Missing pkiSigner.url in remote mode is rejected", func(t *testing.T) {
		cfg := baseConfig()
		cfg.PKISigner.Mode = "remote"
		cfg.PKISigner.URL = ""
		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error when pkiSigner.url is empty in remote mode, got nil")
		}
		if !strings.Contains(err.Error(), "pkiSigner.url (REGISTRAR_PKI_SIGNER_URL) is required") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Valid production HTTPS and OIDC config", func(t *testing.T) {
		cfg := baseConfig()
		_ = os.Setenv("ENV", "production")
		_ = os.Setenv("AUTH_MODE", "oidc")
		defer os.Unsetenv("ENV")
		defer os.Unsetenv("AUTH_MODE")

		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid config, got error: %v", err)
		}
	})

	t.Run("Refusal of AUTH_MODE=mock in production", func(t *testing.T) {
		cfg := baseConfig()
		cfg.AuthMode = "mock"
		_ = os.Setenv("ENV", "production")
		defer os.Unsetenv("ENV")

		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error rejecting AUTH_MODE=mock in production, got nil")
		}
		if !strings.Contains(err.Error(), "strictly refused") && !strings.Contains(err.Error(), "strictly forbidden") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("REGISTRAR_AUTH_MODE env precedence and validation", func(t *testing.T) {
		// 1. REGISTRAR_AUTH_MODE=oidc takes precedence
		_ = os.Setenv("REGISTRAR_AUTH_MODE", "oidc")
		_ = os.Setenv("AUTH_MODE", "mock")
		defer os.Unsetenv("REGISTRAR_AUTH_MODE")
		defer os.Unsetenv("AUTH_MODE")

		cfg, err := LoadConfig("./spec/config.yaml")
		if err == nil && cfg != nil {
			if cfg.AuthMode != "oidc" {
				t.Fatalf("expected AuthMode=oidc, got %s", cfg.AuthMode)
			}
		}

		// 2. Fallback to AUTH_MODE if REGISTRAR_AUTH_MODE is unset
		_ = os.Unsetenv("REGISTRAR_AUTH_MODE")
		_ = os.Setenv("AUTH_MODE", "mock")
		cfg2, err := LoadConfig("./spec/config.yaml")
		if err == nil && cfg2 != nil {
			if cfg2.AuthMode != "mock" {
				t.Fatalf("expected AuthMode=mock via fallback AUTH_MODE, got %s", cfg2.AuthMode)
			}
		}

		// 3. Unknown or empty value defaults to oidc
		_ = os.Setenv("REGISTRAR_AUTH_MODE", "unknown_val")
		cfg3, err := LoadConfig("./spec/config.yaml")
		if err == nil && cfg3 != nil {
			if cfg3.AuthMode != "oidc" {
				t.Fatalf("expected unknown value to default to oidc, got %s", cfg3.AuthMode)
			}
		}
	})

	t.Run("Refusal of mock auth with non-localhost PublicURL", func(t *testing.T) {
		cfg := baseConfig()
		cfg.AuthMode = "mock"
		cfg.Env = "dev"
		cfg.Server.PublicURL = "https://registrar.example.org"

		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error rejecting mock auth with public non-localhost URL, got nil")
		}
		if !strings.Contains(err.Error(), "strictly refused") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Refusal of mock auth when ENV is not local or dev", func(t *testing.T) {
		cfg := baseConfig()
		cfg.AuthMode = "mock"
		cfg.Env = "staging"
		cfg.Server.PublicURL = "http://localhost:8080"

		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error rejecting mock auth with ENV=staging, got nil")
		}
		if !strings.Contains(err.Error(), "strictly refused") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Refusal of non-HTTPS PublicURL in production", func(t *testing.T) {
		cfg := baseConfig()
		cfg.Server.PublicURL = "http://registrar.example.org"
		_ = os.Setenv("ENV", "production")
		defer os.Unsetenv("ENV")

		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error rejecting HTTP publicUrl in production, got nil")
		}
		if !strings.Contains(err.Error(), "must use HTTPS") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Localhost allowed with HTTP", func(t *testing.T) {
		cfg := baseConfig()
		cfg.Server.PublicURL = "http://localhost:8080"
		cfg.Env = "development"
		cfg.AuthMode = "mock"
		_ = os.Setenv("ENV", "development")
		_ = os.Setenv("AUTH_MODE", "mock")
		defer os.Unsetenv("ENV")
		defer os.Unsetenv("AUTH_MODE")

		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected localhost HTTP with mock auth to be allowed in dev, got: %v", err)
		}
	})

	t.Run("Refusal of Entra ID multi-tenant endpoints", func(t *testing.T) {
		cfg := baseConfig()
		cfg.OIDC.Providers["entraid"].TenantID = "common"
		cfg.OIDC.Providers["entraid"].Issuer = "https://login.microsoftonline.com/common/v2.0"

		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error rejecting common tenant in Entra ID, got nil")
		}
		if !strings.Contains(err.Error(), "requires a dedicated single-tenant tenantId") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Refusal of HTTP redirectUri for OIDC outside localhost", func(t *testing.T) {
		cfg := baseConfig()
		cfg.OIDC.Providers["entraid"].RedirectURI = "http://registrar.example.org/oidc/entraid/callback"

		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error rejecting HTTP redirect URI, got nil")
		}
		if !strings.Contains(err.Error(), "must use HTTPS") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Refusal of AUTH_MODE=oidc when no provider is enabled", func(t *testing.T) {
		cfg := baseConfig()
		for _, p := range cfg.OIDC.Providers {
			p.Enabled = false
		}

		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error when zero providers enabled in OIDC mode, got nil")
		}
		if !strings.Contains(err.Error(), "requires at least one enabled provider") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})
}

func TestConfig_IsProduction(t *testing.T) {
	cfg := DefaultConfig()
	withTestEntraID(cfg)
	cfg.Env = "development"
	if cfg.IsProduction() {
		t.Fatal("expected development to not be production")
	}

	cfg.Env = "prod"
	if !cfg.IsProduction() {
		t.Fatal("expected prod to be production")
	}

	cfg.Env = "production"
	if !cfg.IsProduction() {
		t.Fatal("expected production to be production")
	}

	cfg.Env = "development"
	_ = os.Setenv("ENV", "prod")
	defer os.Unsetenv("ENV")
	if !cfg.IsProduction() {
		t.Fatal("expected ENV=prod to override config.Env")
	}
}

func TestConfig_DebugTools(t *testing.T) {
	t.Run("REGISTRAR_DEBUG_TOOLS enables ToolsEnabled", func(t *testing.T) {
		_ = os.Setenv("REGISTRAR_DEBUG_TOOLS", "true")
		defer os.Unsetenv("REGISTRAR_DEBUG_TOOLS")

		cfg, err := LoadConfig("./spec/config.yaml")
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if !cfg.Debug.ToolsEnabled {
			t.Fatal("expected ToolsEnabled=true when REGISTRAR_DEBUG_TOOLS=true")
		}
	})

	t.Run("Refuse REGISTRAR_DEBUG_TOOLS in production", func(t *testing.T) {
		cfg := DefaultConfig()
		withTestEntraID(cfg)
		cfg.Paths.CADir = "./pki"
		cfg.Catalog.BaseURL = "https://catalog.example.org"
		cfg.Server.PublicURL = "https://registrar.example.com"
		cfg.AuthMode = "oidc"
		cfg.Env = "production"
		cfg.Debug.ToolsEnabled = true

		_ = os.Setenv("ENV", "production")
		defer os.Unsetenv("ENV")

		err := cfg.Validate()
		if err == nil {
			t.Fatal("expected error rejecting debug tools in production, got nil")
		}
		if !strings.Contains(err.Error(), "REGISTRAR_DEBUG_TOOLS cannot be enabled in a production environment") {
			t.Fatalf("unexpected error message: %v", err)
		}
	})

	t.Run("Allow REGISTRAR_DEBUG_TOOLS in dev/demo", func(t *testing.T) {
		cfg := DefaultConfig()
		withTestEntraID(cfg)
		cfg.Paths.CADir = "./pki"
		cfg.Catalog.BaseURL = "https://catalog.example.org"
		cfg.Server.PublicURL = "https://registrar.example.com"
		cfg.AuthMode = "oidc"
		cfg.Env = "dev"
		cfg.Debug.ToolsEnabled = true
		cfg.Security.KEKSecret = testKEK

		_ = os.Setenv("ENV", "dev")
		defer os.Unsetenv("ENV")

		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid config in dev with debug tools, got: %v", err)
		}
	})
}

// testKEK is a throwaway key-encryption key for the tests of this package.
const testKEK = "co2ZQZcSLwEaCdVHzxGR/i4lEXakbR9J/RbsFMUFX6s=" // 32 random bytes in base64

// The registrar has no built-in key-encryption key: REGISTRAR_KEK is mandatory,
// except in a local environment where a random key is generated for the run.
func TestConfig_KEK_NoBuiltInKey(t *testing.T) {
	t.Setenv("REGISTRAR_KEK", "")
	t.Setenv("REGISTRAR_KEK_SECRET", "")
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "")

	base := func() *Config {
		cfg := DefaultConfig()
		withTestEntraID(cfg)
		cfg.Paths.CADir = "./pki"
		cfg.Catalog.BaseURL = "https://catalog.example.org"
		cfg.AuthMode = "oidc"
		return cfg
	}

	t.Run("refused outside a local environment", func(t *testing.T) {
		cfg := base()
		cfg.Env = "production"
		cfg.PKI.WRPRCProviderOrg = "Example Trust Services"
		withTestProviders(cfg)
		cfg.Server.PublicURL = "https://registrar.example.com"
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "REGISTRAR_KEK is required") {
			t.Fatalf("expected the KEK to be required, got: %v", err)
		}
	})

	t.Run("refused in dev on a public address", func(t *testing.T) {
		cfg := base()
		cfg.Env = "dev"
		cfg.Server.PublicURL = "https://registrar.example.com"
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_KEK is required") {
			t.Fatalf("expected the KEK to be required, got: %v", err)
		}
	})

	t.Run("random key for a local run", func(t *testing.T) {
		a, b := base(), base()
		a.Env, b.Env = "local", "local"
		a.Server.PublicURL, b.Server.PublicURL = "http://localhost:8080", "http://localhost:8080"
		if err := a.Validate(); err != nil {
			t.Fatalf("local run without KEK: %v", err)
		}
		if err := b.Validate(); err != nil {
			t.Fatalf("local run without KEK: %v", err)
		}
		if a.Security.KEKSecret == "" || a.Security.KEKSecret == b.Security.KEKSecret {
			t.Fatalf("expected a fresh random key per run, got %q and %q", a.Security.KEKSecret, b.Security.KEKSecret)
		}
	})

	t.Run("environment variable is used", func(t *testing.T) {
		t.Setenv("REGISTRAR_KEK", testKEK)
		dir := t.TempDir()
		path := dir + "/config.yaml"
		if err := os.WriteFile(path, []byte("env: production\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Security.KEKSecret != testKEK {
			t.Fatalf("REGISTRAR_KEK ignored: %q", cfg.Security.KEKSecret)
		}
	})
}

// withTestEntraID enables a Microsoft Entra ID provider with placeholder
// identifiers: the default configuration enables no identity provider.
func withTestEntraID(cfg *Config) {
	const tenant = "00000000-0000-4000-8000-000000000001"
	p := cfg.OIDC.Providers["entraid"]
	p.Enabled = true
	p.TenantID = tenant
	p.Issuer = "https://login.microsoftonline.com/" + tenant + "/v2.0"
	p.ClientID = "00000000-0000-4000-8000-000000000002"
	p.AllowedDomains = []string{"example.org"}
}

// withTestProviders sets real-looking addresses for the two certificate
// providers, production wording and an organisation name for the notices, and
// acknowledges the disabled gateway, names a supervisory authority and a contact for the rights of the persons concerned: a production configuration refuses the
// placeholder and demonstrator defaults.
func withTestProviders(cfg *Config) {
	cfg.SMTP.WRPACProviderEmail = "wrpac@ca-provider.fixture-notices.eu"
	cfg.SMTP.WRPRCProviderEmail = "wrprc@ca-provider.fixture-notices.eu"
	cfg.SMTP.ProductionWording = true
	cfg.SMTP.OrgName = "Example Registry"
	cfg.SMTP.AllowDisabled = true
	cfg.Deployment.SupervisoryAuthorityName = "Example Data Protection Office"
	cfg.Deployment.SupervisoryAuthorityURI = "https://dpo.example.net"
	cfg.Deployment.RightsContact = "privacy@office.fixture-notices.eu"
}
