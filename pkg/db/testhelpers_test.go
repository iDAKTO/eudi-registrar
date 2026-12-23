// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"
)

// testOwnerConfig is the connection of the throw-away PostgreSQL container started by
// "make test-postgres": a superuser that owns the schema, on 127.0.0.1 only.
func testOwnerConfig(database string) Config {
	return Config{
		Host:            "127.0.0.1",
		Port:            54329,
		Name:            database,
		User:            "registrar_owner",
		Password:        "testpass",
		SSLMode:         "disable",
		AllowDisableSSL: true,
		AllowOwner:      true,
		MaxConns:        10,
		MinConns:        1,
	}
}

// scratchDatabase creates an empty database next to the test one and drops it at the end of
// the test. It skips the test when the PostgreSQL container is not reachable.
func scratchDatabase(t *testing.T) Config {
	t.Helper()
	admin, err := OpenSQLDB(testOwnerConfig("test_registrar"))
	if err != nil {
		t.Skipf("local PostgreSQL not reachable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := admin.PingContext(ctx); err != nil {
		admin.Close()
		t.Skipf("local PostgreSQL not reachable: %v", err)
	}
	name := fmt.Sprintf("scratch_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		admin.Close()
		t.Fatalf("creating the scratch database: %v", err)
	}
	t.Cleanup(func() {
		defer admin.Close()
		_, _ = admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	return testOwnerConfig(name)
}

// openScratch opens a connection to the database of cfg.
func openScratch(t *testing.T, cfg Config) *sql.DB {
	t.Helper()
	conn, err := OpenSQLDB(cfg)
	if err != nil {
		t.Fatalf("opening %s: %v", cfg.Name, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}
