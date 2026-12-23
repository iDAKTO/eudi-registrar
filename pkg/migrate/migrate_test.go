// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package migrate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/repository"
)

// localMigrationConfig is the database of the test. With REGISTRAR_DB_HOST set, it is the one the
// environment describes. Without it, it is an empty database made next to the test one on the
// PostgreSQL container of "make test-postgres" (127.0.0.1:54329), dropped at the end; the test
// skips when that container is not there. Either way it runs under "make test-postgres".
func localMigrationConfig(t *testing.T) db.Config {
	t.Helper()
	if os.Getenv("REGISTRAR_DB_HOST") != "" {
		return db.LoadConfigFromEnv()
	}
	owner := db.Config{
		Host: "127.0.0.1", Port: 54329, Name: "test_registrar", User: "registrar_owner", Password: "testpass",
		SSLMode: "disable", AllowDisableSSL: true, AllowOwner: true, MaxConns: 5, MinConns: 1,
	}
	admin, err := db.OpenSQLDB(owner)
	if err != nil {
		t.Skipf("local PostgreSQL not reachable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		admin.Close()
		t.Skipf("local PostgreSQL not reachable: %v", err)
	}
	name := fmt.Sprintf("migrate_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		admin.Close()
		t.Fatalf("creating the scratch database: %v", err)
	}
	t.Cleanup(func() {
		defer admin.Close()
		_, _ = admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	owner.Name = name
	return owner
}

func TestRunFileMigration_LocalIntegration(t *testing.T) {
	dbCfg := localMigrationConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sqlDB, err := db.OpenSQLDB(dbCfg)
	if err != nil {
		t.Fatalf("OpenSQLDB: %v", err)
	}
	defer sqlDB.Close()

	if err := db.RunMigrations(ctx, sqlDB); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	pool, err := db.Connect(ctx, dbCfg)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer pool.Close()

	repo := repository.NewPostgresRepository(pool)

	// Seed a temporary data directory from registrar/data/seed (never touch registrar/data)
	seedDir := filepath.Join("..", "..", "data", "seed")
	if _, err := os.Stat(seedDir); os.IsNotExist(err) {
		t.Skipf("Seed directory %s does not exist", seedDir)
	}
	dataDir := t.TempDir()
	if usersData, err := os.ReadFile(filepath.Join(seedDir, "users.json")); err == nil {
		_ = os.WriteFile(filepath.Join(dataDir, "users.json"), usersData, 0644)
	}
	_ = os.MkdirAll(filepath.Join(dataDir, "wrp"), 0755)
	if entries, err := os.ReadDir(filepath.Join(seedDir, "wrp")); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				if raw, err := os.ReadFile(filepath.Join(seedDir, "wrp", e.Name())); err == nil {
					_ = os.WriteFile(filepath.Join(dataDir, "wrp", e.Name()), raw, 0644)
				}
			}
		}
	}

	var buf bytes.Buffer
	// 1st run
	rep1, err := RunFileMigration(ctx, dataDir, repo, &buf)
	if err != nil {
		t.Fatalf("1st RunFileMigration failed: %v", err)
	}
	t.Log("\n" + buf.String())
	if rep1.WRPCountAfter == 0 {
		t.Fatalf("expected WRPs to be migrated, got 0")
	}
	if rep1.StatusListSHA256Before != rep1.StatusListSHA256After {
		t.Fatalf("Status list hash mismatch: before=%s after=%s", rep1.StatusListSHA256Before, rep1.StatusListSHA256After)
	}
	if rep1.CRLSHA256Before != rep1.CRLSHA256After {
		t.Fatalf("CRL hash mismatch: before=%s after=%s", rep1.CRLSHA256Before, rep1.CRLSHA256After)
	}

	// 2nd run: Idempotence test
	buf.Reset()
	rep2, err := RunFileMigration(ctx, dataDir, repo, &buf)
	if err != nil {
		t.Fatalf("2nd RunFileMigration (idempotency) failed: %v", err)
	}
	if rep2.WRPCountAfter != rep1.WRPCountAfter {
		t.Fatalf("idempotency broken: run1 WRPs=%d, run2 WRPs=%d", rep1.WRPCountAfter, rep2.WRPCountAfter)
	}
	if rep2.StatusListSHA256After != rep1.StatusListSHA256After {
		t.Fatalf("status list hash differed across runs")
	}
}
