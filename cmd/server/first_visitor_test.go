// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Directories that the scan of named scripts does not read: local data and build outputs.
var scriptScanSkips = []string{"public", "dev", "data", "proofs"}

// A stranger who clones the repository has the scripts that the code, the build file, the compose
// file and the documents name: a shell script that is named must exist.
func TestNamedShellScriptsExist(t *testing.T) {
	root := repoRoot(t)
	have := map[string]bool{}
	var sources []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			// Hidden directories hold the tools of a workstation, not what a clone carries.
			if rel != "." && strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			for _, skipped := range scriptScanSkips {
				if rel == skipped {
					return fs.SkipDir
				}
			}
			return nil
		}
		if strings.HasSuffix(p, ".sh") {
			have[filepath.Base(p)] = true
		}
		switch filepath.Ext(p) {
		case ".go", ".md", ".yaml", ".yml", ".sh", ".mjs":
			sources = append(sources, rel)
		default:
			if base := filepath.Base(p); base == "Makefile" || base == "Dockerfile" {
				sources = append(sources, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	named := regexp.MustCompile(`[A-Za-z0-9_-]+\.sh\b`)
	// Scripts that belong to a container image, not to this repository.
	inImage := map[string]bool{"kc.sh": true}
	for _, rel := range sources {
		for _, name := range named.FindAllString(readRepoFile(t, rel), -1) {
			if !have[name] && !inImage[name] {
				t.Errorf("%s names the script %s, which the repository does not have", rel, name)
			}
		}
	}
}

// The Keycloak credentials are written by a script of the repository. The compose file and the
// end-to-end test that read them say which script makes them, so that a stranger who has no
// .secrets directory knows what to run.
func TestKeycloakSecretsFileNamesItsScript(t *testing.T) {
	for _, rel := range []string{"docker/keycloak/compose.yaml", "pkg/oidc/keycloak_e2e_test.go"} {
		text := readRepoFile(t, rel)
		if !strings.Contains(text, "keycloak-test.env") {
			t.Fatalf("%s no longer mentions the secrets file: update this test", rel)
		}
		if !strings.Contains(text, "scripts/setup-keycloak.sh") {
			t.Errorf("%s mentions .secrets/keycloak-test.env without saying that scripts/setup-keycloak.sh creates it", rel)
		}
	}
	if _, err := os.Stat(filepath.Join(repoRoot(t), "scripts", "setup-keycloak.sh")); err != nil {
		t.Error(err)
	}
}

// The README and `make run` agree on the address of the catalogue: the file that `make run`
// reads gives a default, and the README says which one, what is required and what happens when
// nothing answers there.
func TestReadmeStatesTheCatalogueAddressOfMakeRun(t *testing.T) {
	cfg := readRepoFile(t, "config.yaml")
	m := regexp.MustCompile(`(?m)^\s*base_url:\s*"([^"]+)"`).FindStringSubmatch(cfg)
	if m == nil {
		t.Fatal("config.yaml gives no catalogue address: update this test")
	}
	readme := readRepoFile(t, "README.md")
	if strings.Count(readme, m[1]) < 2 {
		t.Errorf("the README does not say, in the start section and in the table of addresses, that config.yaml gives %s to make run", m[1])
	}
	for _, want := range []string{"refuses to start", "nothing listens"} {
		if !strings.Contains(readme, want) {
			t.Errorf("the README does not say %q about the catalogue address", want)
		}
	}
	if strings.Contains(readme, "the address is required at startup. There is no degraded mode") {
		t.Error("the README still says that the address is required without saying that make run has a default")
	}
}
