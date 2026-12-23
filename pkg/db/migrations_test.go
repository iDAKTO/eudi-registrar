// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"strings"
	"testing"
)

func TestVerifyMigrationChecksums(t *testing.T) {
	if err := VerifyMigrationChecksums(); err != nil {
		t.Fatalf("VerifyMigrationChecksums failed on valid migrations: %v", err)
	}
	t.Logf("✓ All existing migrations match their SHA-256 hashes in CHECKSUMS")
}

func TestMigrateDown_LocalhostGuard(t *testing.T) {
	ctx := context.Background()

	// 1. Remote host must be strictly rejected
	remoteHosts := []string{"example.org", "10.0.0.1", "postgres.prod", "192.168.1.50"}
	for _, h := range remoteHosts {
		err := MigrateDown(ctx, nil, h)
		if err == nil {
			t.Fatalf("expected MigrateDown to be rejected on remote host %s, but got nil", h)
		}
		if !strings.Contains(err.Error(), "forbidden outside localhost") {
			t.Fatalf("unexpected error message for host %s: %v", h, err)
		}
	}
	t.Logf("✓ 'migrate down' is always refused outside localhost")
}

func TestCheckMigrationVersion_Guard(t *testing.T) {
	if ExpectedMigrationVersion != 10 {
		t.Fatalf("expected ExpectedMigrationVersion to be 10, got %d", ExpectedMigrationVersion)
	}
}
