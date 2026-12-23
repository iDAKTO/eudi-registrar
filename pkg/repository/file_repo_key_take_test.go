// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"eudi-registrar/pkg/repository"
)

// A key that cannot be read after it was moved aside is put back: the error means "still
// stored", and the next call can take it.
func TestFileRepository_TakeKeyPutsTheKeyBackWhenItCannotBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file permissions do not apply to root")
	}
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const wrpID, serial = "FR-SIREN-000000026", "0a0b0c"
	if err := repo.SaveWRPACKeyEnc(wrpID, serial, []byte("sealed-key")); err != nil {
		t.Fatal(err)
	}
	var keyPath string
	_ = filepath.Walk(repo.BaseDir(), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && filepath.Ext(p) == ".enc" {
			keyPath = p
		}
		return nil
	})
	if keyPath == "" {
		t.Fatal("key file not found")
	}
	if err := os.Chmod(keyPath, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.TakeWRPACKeyEnc(wrpID, serial); err == nil || errors.Is(err, repository.ErrNotFound) || errors.Is(err, repository.ErrKeyTakenNotRestored) {
		t.Fatalf("take of an unreadable key: %v, want a plain error (key put back)", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("the key was not put back: %v", err)
	}
	leftovers, _ := filepath.Glob(keyPath + ".taken-*")
	if len(leftovers) != 0 {
		t.Errorf("leftover files: %v", leftovers)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := repo.TakeWRPACKeyEnc(wrpID, serial)
	if err != nil || string(got) != "sealed-key" {
		t.Fatalf("second take: %q, %v", got, err)
	}
	if _, err := repo.TakeWRPACKeyEnc(wrpID, serial); !errors.Is(err, repository.ErrNotFound) {
		t.Errorf("third take: %v, want ErrNotFound", err)
	}
}
