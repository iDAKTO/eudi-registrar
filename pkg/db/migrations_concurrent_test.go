// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"sync"
	"testing"
	"time"
)

// Two "migrate up" started at the same time on an empty database both succeed: the second
// waits for the first, finds nothing left to apply, and the version table holds each
// migration exactly once.
func TestRunMigrations_ConcurrentRunsAreSerialised(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Each run has its own connection pool, like two replicas or two jobs.
	const runs = 3
	errs := make(chan error, runs)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < runs; i++ {
		conn := openScratch(t, cfg)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs <- RunMigrations(ctx, conn)
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a concurrent migrate up failed: %v", err)
		}
	}

	check := openScratch(t, cfg)
	version, err := GetMigrationVersion(ctx, check)
	if err != nil || version != ExpectedMigrationVersion {
		t.Fatalf("schema version = %d, err = %v; want %d", version, err, ExpectedMigrationVersion)
	}
	// Every version appears once (plus the initial row 0), all applied.
	rows, err := check.QueryContext(ctx, "SELECT version_id, count(*), bool_and(is_applied) FROM goose_db_version GROUP BY version_id ORDER BY version_id")
	if err != nil {
		t.Fatalf("reading the version table: %v", err)
	}
	defer rows.Close()
	var seen []int64
	for rows.Next() {
		var id, n int64
		var applied bool
		if err := rows.Scan(&id, &n, &applied); err != nil {
			t.Fatal(err)
		}
		if n != 1 || !applied {
			t.Errorf("version %d recorded %d time(s), applied=%v; want once and applied", id, n, applied)
		}
		seen = append(seen, id)
	}
	if len(seen) != int(ExpectedMigrationVersion)+1 {
		t.Errorf("versions recorded = %v, want 0..%d", seen, ExpectedMigrationVersion)
	}
	if err := CheckMigrationVersion(ctx, check); err != nil {
		t.Errorf("the start-up check refuses the migrated schema: %v", err)
	}
}

// While another session holds the migration lock, "migrate up" does not apply anything: it
// waits, then goes on when the lock is released.
func TestRunMigrations_WaitsForTheMigrationLock(t *testing.T) {
	cfg := scratchDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	holder, err := openScratch(t, cfg).Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.ExecContext(ctx, "SELECT pg_advisory_lock($1)", migrationLockID); err != nil {
		t.Fatalf("taking the lock: %v", err)
	}

	done := make(chan error, 1)
	runner := openScratch(t, cfg)
	go func() { done <- RunMigrations(ctx, runner) }()

	select {
	case err := <-done:
		t.Fatalf("migrate up ran while the lock was held (err = %v)", err)
	case <-time.After(2500 * time.Millisecond):
	}
	var tables int
	if err := holder.QueryRowContext(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_name = 'wrp_entities'").Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("migrations were applied while the lock was held: tables=%d err=%v", tables, err)
	}

	if _, err := holder.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", migrationLockID); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("migrate up failed after the lock was released: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("migrate up did not go on after the lock was released")
	}
	if v, err := GetMigrationVersion(ctx, runner); err != nil || v != ExpectedMigrationVersion {
		t.Fatalf("version = %d, err = %v", v, err)
	}
}
