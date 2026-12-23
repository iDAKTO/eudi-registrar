// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"fmt"
	"io"
)

// CheckResult contains diagnostics from the database connectivity check.
type CheckResult struct {
	Host             string
	Port             int
	Database         string
	User             string
	DSNMasked        string
	PGVersion        string
	CurrentDatabase  string
	CurrentUser      string
	SSLStatus        string
	MigrationVersion int64
}

// RunCheck executes db diagnostics and writes a formatted report to out.
// Passwords are strictly masked and never printed.
func RunCheck(ctx context.Context, cfg Config, out io.Writer) (*CheckResult, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	db, err := OpenSQLDB(cfg)
	if err != nil {
		return nil, fmt.Errorf("opening connection: %w", err)
	}
	defer db.Close()

	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("pinging PostgreSQL (%s:%d): %w", cfg.Host, cfg.Port, err)
	}

	var pgVersion string
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&pgVersion); err != nil {
		return nil, fmt.Errorf("query version(): %w", err)
	}

	var currentUser, currentDatabase string
	if err := db.QueryRowContext(ctx, "SELECT current_user, current_database()").Scan(&currentUser, &currentDatabase); err != nil {
		return nil, fmt.Errorf("query current_user, current_database(): %w", err)
	}

	var sslStatus string
	if err := db.QueryRowContext(ctx, "SHOW ssl").Scan(&sslStatus); err != nil {
		sslStatus = fmt.Sprintf("unavailable (%v)", err)
	}

	migrationVersion, err := GetMigrationVersion(ctx, db)
	if err != nil {
		migrationVersion = 0
	}

	res := &CheckResult{
		Host:             cfg.Host,
		Port:             cfg.Port,
		Database:         cfg.Name,
		User:             cfg.User,
		DSNMasked:        cfg.FormatDSN(true),
		PGVersion:        pgVersion,
		CurrentDatabase:  currentDatabase,
		CurrentUser:      currentUser,
		SSLStatus:        sslStatus,
		MigrationVersion: migrationVersion,
	}

	fmt.Fprintln(out, "=== EUDI Registrar DB Check ===")
	fmt.Fprintf(out, "Host                 : %s:%d\n", res.Host, res.Port)
	fmt.Fprintf(out, "Requested database   : %s\n", res.Database)
	fmt.Fprintf(out, "current_database()   : %s\n", res.CurrentDatabase)
	fmt.Fprintf(out, "current_user         : %s\n", res.CurrentUser)
	fmt.Fprintf(out, "SHOW ssl             : %s\n", res.SSLStatus)
	fmt.Fprintf(out, "DSN                  : %s\n", res.DSNMasked)
	fmt.Fprintf(out, "PostgreSQL version() : %s\n", res.PGVersion)
	fmt.Fprintf(out, "Goose version        : %d (expected: %d)\n", res.MigrationVersion, ExpectedMigrationVersion)
	if res.MigrationVersion >= ExpectedMigrationVersion {
		fmt.Fprintln(out, "Database schema      : UP TO DATE")
	} else {
		fmt.Fprintf(out, "Database schema      : OUTDATED (run 'registrar migrate up')\n")
	}
	fmt.Fprintln(out, "Status               : CONNECTION SUCCEEDED")
	fmt.Fprintln(out, "===============================")

	return res, nil
}
