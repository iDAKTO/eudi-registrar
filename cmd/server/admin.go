// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/db"
	"eudi-registrar/pkg/repository"
)

// keyPurgerStopTimeout bounds the wait for the purge of stored private keys at shutdown.
const keyPurgerStopTimeout = 15 * time.Second

// waitFor waits until done is closed or the timeout elapses, and reports whether done was closed.
func waitFor(done <-chan struct{}, timeout time.Duration) bool {
	if done == nil {
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// requireDatabaseInProduction is the rule of the server and of the administration commands:
// in a production environment the PostgreSQL database is mandatory, and file storage is never
// a silent fall-back for missing database settings.
func requireDatabaseInProduction(cfg *config.Config, dbCfg db.Config) error {
	if !cfg.IsProduction() {
		return nil
	}
	if dbCfg.Host == "" || dbCfg.Name == "" || dbCfg.User == "" {
		return fmt.Errorf("in a production environment (ENV=%s) the PostgreSQL database is mandatory (REGISTRAR_DB_HOST, REGISTRAR_DB_NAME and REGISTRAR_DB_USER are required). No silent fallback to file storage is allowed", cfg.Env)
	}
	return nil
}

// loadConfig reads config.yaml and the environment. A file that cannot be read or parsed is an
// error: there is no fall-back to the default configuration, which would ignore what the file
// says and hide that the operator's settings are not applied. A missing file is not an error
// (the environment variables alone configure the registrar).
func loadConfig() (*config.Config, error) {
	cfg, err := config.LoadConfig("config.yaml")
	if err != nil {
		return nil, fmt.Errorf("%w. Fix config.yaml or remove it to use the environment variables only", err)
	}
	return cfg, nil
}

// openAdminRepository opens the storage of an administration command ("admin ...", "audit ...")
// under the same rules as the server: the configuration file and the environment variables
// decide the environment, a production environment needs the PostgreSQL settings and never
// falls back to file storage, and the application role check applies. File storage is only
// used in an explicit local, dev or test environment, when no database host is set.
// The returned function closes the storage.
func openAdminRepository(ctx context.Context) (repository.Repository, func(), error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, nil, fmt.Errorf("refusing to run: %w", err)
	}
	dbCfg := db.LoadConfigFromEnv()
	dbCfg.Production = cfg.IsProduction()
	if err := requireDatabaseInProduction(cfg, dbCfg); err != nil {
		return nil, nil, fmt.Errorf("refusing to run: %w", err)
	}
	if dbCfg.Host != "" {
		pool, err := db.Connect(ctx, dbCfg)
		if err != nil {
			return nil, nil, fmt.Errorf("connecting to PostgreSQL: %w", err)
		}
		return repository.NewPostgresRepository(pool), pool.Close, nil
	}
	fRepo, err := repository.NewFileRepository(cfg.Paths.DataDir)
	if err != nil {
		return nil, nil, fmt.Errorf("initializing the file repository: %w", err)
	}
	return fRepo, func() {}, nil
}

// bootstrapOptions are the settings of "registrar admin bootstrap".
type bootstrapOptions struct {
	Email       string
	Username    string
	DisplayName string
	Provider    string
	// PromoteExisting confirms that an existing account that is not an administrator becomes one.
	PromoteExisting bool
}

// parseBootstrapArgs reads the arguments of "registrar admin bootstrap". The e-mail address of
// the administrator is required: there is no default address, so that a forgotten option cannot
// create an account for an address nobody chose.
func parseBootstrapArgs(args []string) (bootstrapOptions, error) {
	opts := bootstrapOptions{DisplayName: "Initial Administrator"}
	for i := 0; i < len(args); i++ {
		var target *string
		switch args[i] {
		case "--email":
			target = &opts.Email
		case "--username":
			target = &opts.Username
		case "--name":
			target = &opts.DisplayName
		case "--provider":
			target = &opts.Provider
		case "--promote-existing":
			opts.PromoteExisting = true
			continue
		default:
			return opts, fmt.Errorf("unknown argument %q", args[i])
		}
		if i+1 >= len(args) {
			return opts, fmt.Errorf("%s needs a value", args[i])
		}
		*target = args[i+1]
		i++
	}
	opts.Email = strings.TrimSpace(opts.Email)
	if opts.Email == "" {
		return opts, errors.New("--email is required: the administrator's e-mail address has no default")
	}
	if opts.Username == "" {
		opts.Username = strings.Split(opts.Email, "@")[0]
	}
	return opts, nil
}
