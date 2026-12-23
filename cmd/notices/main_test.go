// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Every module compiled into the server is in THIRD-PARTY-NOTICES.md with its version.
func TestNoticesFileListsEveryCompiledModule(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	if err := os.Chdir("../.."); err != nil {
		t.Fatal(err)
	}
	mods, err := compiledModules()
	if err != nil {
		t.Skipf("cannot list the modules: %v", err)
	}
	data, err := os.ReadFile(noticesFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := Missing(mods, string(data)); err != nil {
		t.Fatal(err)
	}
	for _, m := range mods {
		if _, ok := licences[m.Path]; !ok {
			t.Errorf("licence of %s not recorded", m.Path)
		}
	}
}

func TestMissingReportsAModule(t *testing.T) {
	mods := []module{{"example.org/a", "v1.0.0", ""}, {"example.org/b", "v2.0.0", ""}}
	err := Missing(mods, "### example.org/a v1.0.0\ntext\n")
	if err == nil || !strings.Contains(err.Error(), "example.org/b v2.0.0") || strings.Contains(err.Error(), "example.org/a") {
		t.Fatalf("got %v", err)
	}
	if err := Missing(mods[:1], "### example.org/a v1.1.0\n"); err == nil {
		t.Fatal("another version must be reported")
	}
}

// Every file of spec/ that is not ours is listed in the notices, and the notices say that the
// copies were not compared with the source.
func TestSpecFilesAreAllListed(t *testing.T) {
	listed := map[string]bool{}
	for _, f := range specFiles {
		listed[f.Ours] = true
	}
	root := "../.." // another test may have changed to the root of the repository
	if _, err := os.Stat("spec"); err == nil {
		root = "."
	}
	err := filepath.WalkDir(filepath.Join(root, "spec"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel := "spec/" + strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(filepath.Join(root, "spec"))+"/")
		if rel == "spec/ts5/embed.go" || rel == "spec/README.md" {
			return nil
		}
		if !listed[rel] {
			t.Errorf("%s is not listed in specFiles", rel)
		}
		delete(listed, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for f := range listed {
		t.Errorf("specFiles lists %s, which does not exist", f)
	}
	n := specNotice()
	for _, want := range []string{"\u00a9 European Union, 2025-2026", "CC BY 4.0", "not been compared with the source", "creativecommons.org/licenses/by/4.0/legalcode"} {
		if !strings.Contains(n, want) {
			t.Errorf("spec notice lacks %q", want)
		}
	}
}
