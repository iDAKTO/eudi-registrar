// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// Migration 00006 keeps an audit chain written under the narrow columns verifiable, the new
// columns accept the values that failed before, and the append-only trigger still refuses
// UPDATE and DELETE.
func TestMigration00006_WidensAuditColumnsAndKeepsTheChain(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := openScratch(t, cfg)

	provider, err := newMigrationProvider(conn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 5); err != nil {
		t.Fatalf("migrating to version 5: %v", err)
	}
	pool, err := Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := repository.NewPostgresRepository(pool)

	long := &model.AuditEntry{Actor: strings.Repeat("a", 60) + "@example.org", Action: "LONG_ACTOR", TargetType: "T", TargetID: "x"}
	if err := repo.LogAudit(long); err == nil {
		t.Fatal("precondition: a 72-character actor must not fit the version 5 schema")
	}
	for i := 0; i < 3; i++ {
		e := &model.AuditEntry{Actor: "before", Action: "BEFORE_MIGRATION", TargetType: "T", TargetID: "x", Details: map[string]string{"i": "1"}}
		if err := repo.LogAudit(e); err != nil {
			t.Fatalf("writing under version 5: %v", err)
		}
	}

	if err := RunMigrations(ctx, conn); err != nil {
		t.Fatalf("migrating to the current version: %v", err)
	}
	if n, err := repo.VerifyAuditChain(ctx); err != nil || n != 3 {
		t.Fatalf("chain written before the migration: verified=%d err=%v", n, err)
	}
	for _, e := range []*model.AuditEntry{
		{Actor: strings.Repeat("a", 60) + "@example.org", Action: "LONG_ACTOR", TargetType: "T", TargetID: "x"},
		{Actor: "u", Action: strings.Repeat("A", 65), TargetType: "T", TargetID: strings.Repeat("t", 129)},
	} {
		if err := repo.LogAudit(e); err != nil {
			t.Fatalf("writing a long value after the migration: %v", err)
		}
	}
	if n, err := repo.VerifyAuditChain(ctx); err != nil || n != 5 {
		t.Fatalf("chain after the migration: verified=%d err=%v", n, err)
	}
	for _, stmt := range []string{"UPDATE audit_log SET result = 'X'", "DELETE FROM audit_log"} {
		if _, err := conn.ExecContext(ctx, stmt); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: the trigger must refuse it, got %v", stmt, err)
		}
	}
}
