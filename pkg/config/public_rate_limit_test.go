// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"
)

func TestPublicRateLimit_DefaultAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.PublicRateLimit != 120 {
		t.Fatalf("default = %d, want 120", cfg.Server.PublicRateLimit)
	}
	// The default configuration is incomplete for Validate (paths, catalogue): only the
	// message about this setting matters here.
	refused := func(limit int) bool {
		c := DefaultConfig()
		c.Env = "local"
		c.Server.PublicRateLimit = limit
		err := c.Validate()
		return err != nil && strings.Contains(err.Error(), "publicRateLimit")
	}
	if !refused(-1) {
		t.Error("a negative limit must be refused")
	}
	if refused(0) || refused(120) {
		t.Error("0 (no limit) and 120 must be accepted in a local environment")
	}
	// A production environment needs a limit: 0 turns the limit off.
	prod := DefaultConfig()
	prod.Env = "production"
	prod.Server.PublicRateLimit = 0
	if err := prod.Validate(); err == nil || !strings.Contains(err.Error(), "publicRateLimit") {
		t.Errorf("a limit of 0 must be refused in production, got %v", err)
	}
}

func TestPublicRateLimit_Environment(t *testing.T) {
	t.Setenv("REGISTRAR_PUBLIC_RATE_LIMIT", "30")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Skipf("configuration cannot be loaded without a file in this environment: %v", err)
	}
	if cfg.Server.PublicRateLimit != 30 {
		t.Fatalf("got %d, want 30", cfg.Server.PublicRateLimit)
	}
}

func TestTrustedProxyHops_DefaultEnvironmentAndValidation(t *testing.T) {
	if got := DefaultConfig().Server.TrustedProxyHops; got != 1 {
		t.Fatalf("default = %d, want 1", got)
	}
	refused := func(hops int) bool {
		c := DefaultConfig()
		c.Server.TrustedProxyHops = hops
		err := c.Validate()
		return err != nil && strings.Contains(err.Error(), "trustedProxyHops")
	}
	if !refused(-1) || !refused(MaxTrustedProxyHops+1) {
		t.Error("a negative number of hops, or more than the maximum, must be refused")
	}
	if refused(0) || refused(2) || refused(MaxTrustedProxyHops) {
		t.Error("0, 2 and the maximum must be accepted")
	}

	t.Setenv("REGISTRAR_TRUSTED_PROXY_HOPS", "2")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Skipf("configuration cannot be loaded without a file in this environment: %v", err)
	}
	if cfg.Server.TrustedProxyHops != 2 {
		t.Fatalf("got %d, want 2", cfg.Server.TrustedProxyHops)
	}
	t.Setenv("REGISTRAR_TRUSTED_PROXY_HOPS", "many")
	cfg, err = LoadConfig("")
	if err == nil && cfg.Server.TrustedProxyHops >= 0 {
		t.Fatalf("an unreadable number must be refused by Validate, got %d", cfg.Server.TrustedProxyHops)
	}
}

func TestResponseLifetimes_DefaultsEnvironmentAndValidation(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Server.ResponseLifetimeSeconds != 3600 || cfg.Server.CheckResponseLifetimeSeconds != 300 {
		t.Fatalf("defaults = %d and %d, want 3600 and 300", cfg.Server.ResponseLifetimeSeconds, cfg.Server.CheckResponseLifetimeSeconds)
	}
	refused := func(general, check int) bool {
		c := DefaultConfig()
		c.Server.ResponseLifetimeSeconds, c.Server.CheckResponseLifetimeSeconds = general, check
		err := c.Validate()
		return err != nil && strings.Contains(err.Error(), "LifetimeSeconds")
	}
	if !refused(-1, 300) || !refused(3600, 86401) {
		t.Error("a negative or a longer than one day lifetime must be refused")
	}
	if refused(3600, 300) || refused(0, 0) {
		t.Error("valid lifetimes (and 0, the default) must be accepted")
	}
	t.Setenv("REGISTRAR_CHECK_RESPONSE_LIFETIME", "60")
	loaded, err := LoadConfig("")
	if err != nil {
		t.Skipf("configuration cannot be loaded without a file in this environment: %v", err)
	}
	if loaded.Server.CheckResponseLifetimeSeconds != 60 {
		t.Fatalf("got %d, want 60", loaded.Server.CheckResponseLifetimeSeconds)
	}
}
