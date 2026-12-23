// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

func productionConfig() *Config {
	cfg := DefaultConfig()
	withTestEntraID(cfg)
	withTestProviders(cfg)
	cfg.Env = "production"
	cfg.Paths.CADir = "./pki"
	cfg.Catalog.BaseURL = "https://catalog.example.org"
	cfg.Server.PublicURL = "https://registrar.example.org"
	cfg.PKI.WRPRCProviderOrg = "Example Trust Services"
	cfg.Security.KEKSecret = testKEK
	return cfg
}

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"ENV", "REGISTRAR_ENV", "APP_ENV", "REGISTRAR_HOST", "REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM"} {
		t.Setenv(k, "")
	}
}

// A production registrar refuses a public URL that points to the machine itself
// or that is not HTTPS: links in e-mails and certificates would be unusable.
func TestValidate_ProductionRefusesLoopbackPublicURL(t *testing.T) {
	clearEnv(t)
	for _, u := range []string{"http://localhost:8080", "https://localhost", "https://127.0.0.1:8443", "http://registrar.example.org", "https://[::1]:8443",
		"https://localhost./", "https://app.localhost/", "https://127.1/", "https://0x7f.0.0.1/", "https://2130706433/", "https://0.0.0.0:8443/", "https://[::]:8443/"} {
		cfg := productionConfig()
		cfg.Server.PublicURL = u
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "public URL") {
			t.Errorf("public URL %q must be refused in production, got: %v", u, err)
		}
	}
	if err := productionConfig().Validate(); err != nil {
		t.Fatalf("a production configuration with an HTTPS public URL must be valid: %v", err)
	}
	// A workstation keeps its loopback URL.
	cfg := productionConfig()
	cfg.Env = "local"
	cfg.Server.PublicURL = "http://localhost:8080"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a local environment accepts a loopback public URL: %v", err)
	}
}

// Plain HTTP towards the signer, the identity provider and the catalogue is refused
// in production unless the platform declares that it protects the transport.
func TestValidate_ProductionRefusesPlainHTTPDependencies(t *testing.T) {
	clearEnv(t)
	cases := map[string]func(*Config){
		"catalogue": func(c *Config) { c.Catalog.BaseURL = "http://catalog.internal:8090" },
		"signer": func(c *Config) {
			c.PKISigner.Mode = "remote"
			c.PKISigner.URL = "http://signer.internal:8080"
		},
		"issuer": func(c *Config) { c.OIDC.Providers["entraid"].Issuer = "http://idp.internal/realms/x" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := productionConfig()
			mutate(cfg)
			if name == "issuer" {
				// An issuer that is not the Entra ID one: use the Keycloak provider.
				cfg.OIDC.Providers["entraid"].Enabled = false
				k := cfg.OIDC.Providers["keycloak"]
				k.Enabled, k.ClientID, k.Issuer = true, "registrar", "http://idp.internal/realms/x"
			}
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "must use HTTPS") || !strings.Contains(err.Error(), "REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM") {
				t.Fatalf("plain HTTP must be refused in production, got: %v", err)
			}
			cfg.TransportSecuredByPlatform = true
			if err := cfg.Validate(); err != nil {
				t.Fatalf("plain HTTP is accepted once the platform secures the transport: %v", err)
			}
			cfg.TransportSecuredByPlatform = false
			cfg.Env = "dev"
			cfg.Server.PublicURL = "http://localhost:8080"
			if err := cfg.Validate(); err != nil {
				t.Fatalf("plain HTTP stays possible in a dev environment: %v", err)
			}
		})
	}
}

func TestLoadConfig_TransportSecuredByPlatformIsOffByDefault(t *testing.T) {
	clearEnv(t)
	cfg, err := LoadConfig("")
	if err != nil || cfg.TransportSecuredByPlatform {
		t.Fatalf("default must be off: %v %v", cfg != nil && cfg.TransportSecuredByPlatform, err)
	}
	t.Setenv("REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM", "true")
	cfg, _ = LoadConfig("")
	if !cfg.TransportSecuredByPlatform {
		t.Fatal("REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM=true is ignored")
	}
}

// Mandatory notices must not go to placeholder or malformed addresses in production.
func TestValidate_ProductionRefusesPlaceholderProviderRecipients(t *testing.T) {
	clearEnv(t)
	bad := []string{
		"provider-wrpac@example.org", "a@example.com", "a@sub.example.net", "a@mail.test", "a@host.invalid",
		"a@localhost", "", "not-an-address", "a@b.internal, c@d.internal", "Name <a@b.internal>", "a@b.internal\r\nBcc: x@y.internal",
	}
	for _, addr := range bad {
		for _, field := range []string{"wrpac", "wrprc"} {
			cfg := productionConfig()
			if field == "wrpac" {
				cfg.SMTP.WRPACProviderEmail = addr
			} else {
				cfg.SMTP.WRPRCProviderEmail = addr
			}
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "PROVIDER_EMAIL") {
				t.Errorf("%s recipient %q must be refused in production, got: %v", field, addr, err)
			}
		}
	}
	cfg := productionConfig()
	cfg.Env = "dev"
	cfg.SMTP.WRPACProviderEmail = "provider-wrpac@example.org"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the placeholder recipients are accepted in a dev environment: %v", err)
	}
}

// With the SMTP gateway enabled, the sender of a production registrar is not a placeholder either.
func TestValidate_ProductionRefusesPlaceholderSender(t *testing.T) {
	clearEnv(t)
	cfg := productionConfig()
	cfg.SMTP.Enabled = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "REGISTRAR_SMTP_FROM") {
		t.Fatalf("the default sender must be refused when SMTP is enabled, got: %v", err)
	}
	cfg.SMTP.From = "registrar@registry.fixture-notices.eu"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a real sender must be accepted: %v", err)
	}
}

func TestValidateMailbox(t *testing.T) {
	good := []string{"a@b.internal", "first.last+tag@sub.domain.example.org"}
	bad := []string{"", " a@b.internal", "a@b.internal ", "a@b.internal,c@d.internal", "a@b.internal;c@d.internal", "a b@c.internal", "A <a@b.internal>", "<a@b.internal>", "a@b.internal\n", "a@b.internal\rBcc: x@y.internal",
		"a@", "@b.internal", "a", "é@b.internal", "a@b.internal\x00", "\"a b\"@c.internal", "a@b.internal (comment)"}
	for _, a := range good {
		if err := ValidateMailbox(a); err != nil {
			t.Errorf("%q must be accepted: %v", a, err)
		}
	}
	for _, a := range bad {
		if err := ValidateMailbox(a); err == nil {
			t.Errorf("%q must be refused", a)
		}
	}
}

// A local, dev or test environment listens on loopback unless a host is set; it warns when it does not.
func TestListenHost_RelaxedEnvironmentListensOnLoopback(t *testing.T) {
	clearEnv(t)
	for _, env := range []string{"local", "dev", "test"} {
		cfg := DefaultConfig()
		cfg.Env = env
		if got := cfg.ListenHost(); got != "127.0.0.1" {
			t.Errorf("env %s: default listen host = %q, want 127.0.0.1", env, got)
		}
		if w := cfg.ListenWarning(); w != "" {
			t.Errorf("env %s: no warning expected on loopback, got %q", env, w)
		}
		cfg.Server.Host = "0.0.0.0"
		if got := cfg.ListenHost(); got != "0.0.0.0" {
			t.Errorf("env %s: explicit host ignored: %q", env, got)
		}
		if w := cfg.ListenWarning(); !strings.Contains(w, "SECURITY WARNING") || !strings.Contains(w, "0.0.0.0") {
			t.Errorf("env %s: a prominent warning is expected on 0.0.0.0, got %q", env, w)
		}
		cfg.Server.Host = "::1"
		if cfg.ListenWarning() != "" {
			t.Errorf("env %s: ::1 is loopback", env)
		}
	}
	prod := DefaultConfig()
	if prod.ListenHost() != "0.0.0.0" || prod.ListenWarning() != "" {
		t.Errorf("production listens on all interfaces without warning, got %q %q", prod.ListenHost(), prod.ListenWarning())
	}
}

func TestLoadConfig_HostFromEnvironment(t *testing.T) {
	clearEnv(t)
	t.Setenv("REGISTRAR_ENV", "local")
	t.Setenv("REGISTRAR_HOST", "10.1.2.3")
	cfg, _ := LoadConfig("")
	if cfg.ListenHost() != "10.1.2.3" {
		t.Fatalf("REGISTRAR_HOST ignored: %q", cfg.ListenHost())
	}
}

// A development environment relaxes HTTPS for the loopback addresses only: the other spellings
// of the local machine get no relaxation (plain HTTP is refused for them).
func TestValidate_DevelopmentRelaxationIsNotBroaderThanLoopback(t *testing.T) {
	clearEnv(t)
	for _, u := range []string{"http://localhost./", "http://app.localhost:8080", "http://127.1:8080", "http://0.0.0.0:8080", "http://[::]:8080"} {
		cfg := productionConfig()
		cfg.Env = "local"
		cfg.Server.PublicURL = u
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "HTTPS") {
			t.Errorf("plain HTTP public URL %q must not get the loopback relaxation, got: %v", u, err)
		}
	}
}

// The notices of a production registrar are not sent to a name that the declared addresses refuse:
// the two checks read one list of reserved names.
func TestPlaceholderMailDomainUsesTheListOfReservedNames(t *testing.T) {
	for _, name := range model.ReservedNames(true) {
		for _, addr := range []string{"a@x." + name, "a@" + name + "."} {
			if !IsPlaceholderMailDomain(addr) {
				t.Errorf("%q is not a placeholder address, but .%s is a reserved name", addr, name)
			}
		}
	}
	for _, name := range []string{"home", "intranet", "private", "alt", "i2p", "internal", "local", "corp", "lan"} {
		if !IsPlaceholderMailDomain("a@mail.example-bank." + name) {
			t.Errorf(".%s is not refused for a production notice address", name)
		}
	}
	// The three documentation domains are in the one list, not added by the guard.
	reserved := strings.Join(model.ReservedNames(true), " ")
	for _, name := range []string{"example.com", "example.net", "example.org"} {
		if !strings.Contains(" "+reserved+" ", " "+name+" ") {
			t.Errorf("%s is not in the list of reserved names that declared addresses use", name)
		}
		if !IsPlaceholderMailDomain("a@" + name) {
			t.Errorf("a@%s is not a placeholder address", name)
		}
	}
	if IsPlaceholderMailDomain("a@mail.fixture-notices.eu") {
		t.Error("a public domain is refused")
	}
}

// A configured address follows the local part rule of every typed address.
func TestValidateMailboxLocalPartRule(t *testing.T) {
	for _, bad := range []string{"a%b@c.internal", "a!b@c.internal", "a|b@c.internal"} {
		if err := ValidateMailbox(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}
