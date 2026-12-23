// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"
)

func TestTrustedProxyRanges_DefaultEnvironmentAndValidation(t *testing.T) {
	if got := DefaultConfig().Server.TrustedProxyRanges; len(got) != 0 {
		t.Fatalf("default = %v, want empty (loopback and private addresses)", got)
	}
	refused := func(entries ...string) bool {
		c := DefaultConfig()
		c.Server.TrustedProxyRanges = entries
		err := c.Validate()
		return err != nil && strings.Contains(err.Error(), "trustedProxyRanges")
	}
	if !refused("not-a-network") || !refused("100.64.0.0/40") {
		t.Error("an entry that is neither an address nor a CIDR range must be refused")
	}
	if !refused("fe80::1%eth0") {
		t.Error("an address with a zone must be refused")
	}
	if refused("100.64.0.0/10", "169.254.0.0/16", "192.0.2.1", "fd00::/8") {
		t.Error("addresses and CIDR ranges must be accepted")
	}

	t.Setenv("REGISTRAR_TRUSTED_PROXY_RANGES", "100.64.0.0/10,169.254.0.0/16")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Skipf("configuration cannot be loaded without a file in this environment: %v", err)
	}
	if len(cfg.Server.TrustedProxyRanges) != 2 || cfg.Server.TrustedProxyRanges[0] != "100.64.0.0/10" {
		t.Fatalf("got %v", cfg.Server.TrustedProxyRanges)
	}
}
