// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// A local run on another port names itself with that port: the public address that the log, the
// certificates and the sign-in redirects use is the local one that the file gives, moved to the
// port in use. An address that was set (variable or file) for another host is never touched.
func TestLoadConfig_LocalPublicURLFollowsThePort(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(file, []byte("server:\n  port: 8080\n  publicUrl: \"http://localhost:8080\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, port, portVar, publicURL, want string
	}{
		{"default port", "", "", "", "http://localhost:8080"},
		{"REGISTRAR_PORT", "18116", "REGISTRAR_PORT", "", "http://localhost:18116"},
		{"PORT", "18117", "PORT", "", "http://localhost:18117"},
		{"public URL set", "18116", "REGISTRAR_PORT", "https://registrar.example.org", "https://registrar.example.org"},
		{"public URL set to the local default", "18116", "REGISTRAR_PORT", "http://localhost:8080", "http://localhost:8080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearEnv(t)
			t.Setenv("REGISTRAR_ENV", "local")
			t.Setenv("REGISTRAR_PUBLIC_URL", tc.publicURL)
			if tc.portVar != "" {
				t.Setenv(tc.portVar, tc.port)
			}
			for _, path := range []string{"", file} {
				cfg, err := LoadConfig(path)
				if err != nil {
					t.Fatal(err)
				}
				if cfg.Server.PublicURL != tc.want {
					t.Errorf("config file %q: public URL = %q, want %q", path, cfg.Server.PublicURL, tc.want)
				}
			}
		})
	}
}
