// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A template carries no national authority, address or site: what depends on the country of a
// deployment is in the translation catalogue, where the README tells a deployer to look.
func TestTemplatesCarryNoNationalAuthority(t *testing.T) {
	banned := regexp.MustCompile(`(?i)Défenseur des droits|defenseurdesdroits|CNIL\b|cnil\.fr|accessibilite@|\.gouv\.fr`)
	scanned := 0
	err := filepath.WalkDir("templates", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for n, line := range strings.Split(string(b), "\n") {
			if m := banned.FindString(line); m != "" {
				t.Errorf("%s:%d carries %q: put it in the catalogue entry of the page", filepath.ToSlash(path), n+1, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 20 {
		t.Fatalf("only %d templates scanned", scanned)
	}
}
