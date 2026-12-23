// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"eudi-registrar/pkg/config"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// ExpectedMigrationVersion is the migration version required by this binary.
const ExpectedMigrationVersion int64 = 10

//go:embed migrations/*.sql migrations/CHECKSUMS
var EmbedMigrations embed.FS

// VerifyMigrationChecksums checks that every embedded SQL migration matches the recorded SHA-256 hash in CHECKSUMS.
func VerifyMigrationChecksums() error {
	data, err := EmbedMigrations.ReadFile("migrations/CHECKSUMS")
	if err != nil {
		return fmt.Errorf("reading migrations/CHECKSUMS: %w", err)
	}

	checksumMap := make(map[string]string)
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			checksumMap[parts[1]] = parts[0]
		}
	}

	entries, err := EmbedMigrations.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("reading migrations dir: %w", err)
	}

	sqlCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		sqlCount++
		expectedHash, ok := checksumMap[name]
		if !ok {
			return fmt.Errorf("migration file %s is missing from migrations/CHECKSUMS (forward-only rule violation)", name)
		}

		content, err := EmbedMigrations.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("reading migration %s: %w", name, err)
		}

		h := sha256.Sum256(content)
		actualHash := hex.EncodeToString(h[:])
		if actualHash != expectedHash {
			return fmt.Errorf("migration file %s checksum mismatch (expected %s, got %s): existing migrations are immutable and forward-only", name, expectedHash, actualHash)
		}
	}

	if sqlCount == 0 {
		return errors.New("no SQL migration files found in embedded migrations")
	}

	return nil
}

// migrationLockID is the key of the PostgreSQL session-level advisory lock that serialises
// concurrent runs of RunMigrations. It is the default key of the migration library, so that
// any other run of that library against the same database also waits.
const migrationLockID = lock.DefaultLockID

// migrationLockWaitSeconds is how long a run waits for the migration lock before it gives up.
const migrationLockWaitSeconds = 600

// newMigrationProvider returns a migration provider over the embedded migrations. When
// withLock is true, the provider holds a PostgreSQL session-level advisory lock for the whole
// run, so that two concurrent runs never apply the same migration twice.
func newMigrationProvider(db *sql.DB, withLock bool) (*goose.Provider, error) {
	fsys, err := fs.Sub(EmbedMigrations, "migrations")
	if err != nil {
		return nil, fmt.Errorf("opening the embedded migrations: %w", err)
	}
	var opts []goose.ProviderOption
	if withLock {
		locker, err := lock.NewPostgresSessionLocker(
			lock.WithLockID(migrationLockID),
			// Poll every second, for up to ten minutes: a run that waits for another one
			// normally finds nothing left to apply.
			lock.WithLockTimeout(1, migrationLockWaitSeconds),
		)
		if err != nil {
			return nil, fmt.Errorf("creating the migration lock: %w", err)
		}
		opts = append(opts, goose.WithSessionLocker(locker))
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, fsys, opts...)
	if err != nil {
		return nil, fmt.Errorf("creating the migration provider: %w", err)
	}
	return provider, nil
}

// RunMigrations applies all pending migrations. The embedded files are checked against
// migrations/CHECKSUMS first. The run holds a PostgreSQL session-level advisory lock, so
// concurrent runs are serialised: the second one waits, then finds nothing left to apply.
// The server itself never migrates at start-up: run this once per release, before the new
// replicas start (see docs/DB.md).
func RunMigrations(ctx context.Context, db *sql.DB) error {
	if err := VerifyMigrationChecksums(); err != nil {
		return fmt.Errorf("migration checksum validation failed: %w", err)
	}

	provider, err := newMigrationProvider(db, true)
	if err != nil {
		return err
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("applying goose migrations: %w", err)
	}

	return nil
}

// MigrateStatus prints the status of migrations.
func MigrateStatus(ctx context.Context, db *sql.DB) error {
	goose.SetBaseFS(EmbedMigrations)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("setting goose dialect: %w", err)
	}

	if err := goose.StatusContext(ctx, db, "migrations"); err != nil {
		return fmt.Errorf("getting goose status: %w", err)
	}

	return nil
}

// MigrateDown rolls back the most recent migration.
// Strictly forbidden unless the database host is localhost or a loopback address.
func MigrateDown(ctx context.Context, db *sql.DB, host string) error {
	if !config.IsLoopbackHost(host) {
		return fmt.Errorf("refused: 'migrate down' is forbidden outside localhost (current host: %s)", host)
	}

	goose.SetBaseFS(EmbedMigrations)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("setting goose dialect: %w", err)
	}

	if err := goose.DownContext(ctx, db, "migrations"); err != nil {
		return fmt.Errorf("rolling back goose migration: %w", err)
	}

	return nil
}

// GetMigrationVersion returns the current database migration version.
func GetMigrationVersion(ctx context.Context, db *sql.DB) (int64, error) {
	goose.SetBaseFS(EmbedMigrations)
	if err := goose.SetDialect("postgres"); err != nil {
		return 0, fmt.Errorf("setting goose dialect: %w", err)
	}

	version, err := goose.GetDBVersionContext(ctx, db)
	if err != nil {
		return 0, fmt.Errorf("fetching goose db version: %w", err)
	}

	return version, nil
}

// CheckMigrationVersion verifies that the database has at least ExpectedMigrationVersion applied.
func CheckMigrationVersion(ctx context.Context, db *sql.DB) error {
	version, err := GetMigrationVersion(ctx, db)
	if err != nil {
		return fmt.Errorf("checking the schema version: %w", err)
	}

	if version < ExpectedMigrationVersion {
		return fmt.Errorf("database schema is outdated: current version = %d, minimum required version = %d; run 'registrar migrate up'", version, ExpectedMigrationVersion)
	}

	return nil
}
