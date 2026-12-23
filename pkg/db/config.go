// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"eudi-registrar/pkg/config"
)

var (
	ErrInsecureSSLMode = errors.New("insecure configuration: sslmode=disable is strictly forbidden (must use require, verify-ca, or verify-full)")
	ErrMissingDBParam  = errors.New("missing required database parameter")
	// ErrWeakSSLMode is returned for sslmode=require in production: it encrypts but does not authenticate the server.
	ErrWeakSSLMode = errors.New("insecure configuration: sslmode=require does not authenticate the server")
)

// Config holds PostgreSQL database connection parameters.
// Password is never serialized into logs or reports without masking.
type Config struct {
	Host            string
	Port            int
	Name            string
	User            string
	Password        string
	SSLMode         string
	SSLRootCert     string
	AllowOwner      bool
	AllowDisableSSL bool // Only for local testcontainers / localhost testing
	Production      bool // Production environment (every environment that is not an explicit local, dev or test): sslmode=require is refused
	MaxConns        int
	MinConns        int
	// Session limits of the connections the server opens (see SessionTimeout). Zero keeps the
	// default, a negative value sends nothing (the limit of the role or of the server applies).
	StatementTimeout time.Duration
	LockTimeout      time.Duration
	IdleInTxTimeout  time.Duration
	// SettingError is set when a numeric setting of the environment is set and cannot be read;
	// Validate returns it.
	SettingError error
}

// Default session limits of the pool connections (REGISTRAR_DB_STATEMENT_TIMEOUT,
// REGISTRAR_DB_LOCK_TIMEOUT, REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT). The longest statements of
// the application are the page reads of 30 seconds at most and the pass over the whole audit log of
// the chain verification (which lifts the limit for itself); the longest transaction that stays
// open between two statements is the claim of a periodic job, which holds its transaction for the
// job's time limit of 10 minutes (pkg/issuance), hence the 15 minutes of the last limit.
const (
	DefaultStatementTimeout = 5 * time.Minute
	DefaultLockTimeout      = 30 * time.Second
	DefaultIdleInTxTimeout  = 15 * time.Minute
)

// MinIdleInTxTimeout is the lowest idle-in-transaction limit accepted: the claim of a periodic job
// is a transaction that stays open, idle between statements, for the whole job (10 minutes at
// most, renewalJobTimeout in pkg/issuance), and a shorter limit would cut the claim and let a
// second replica run the same job. "0" (none) and "off" are accepted.
const MinIdleInTxTimeout = 11 * time.Minute

// SessionTimeout returns the value to set for a session limit: the default when configured is
// zero, the configured value, or false when it is negative (nothing is sent).
func SessionTimeout(configured, def time.Duration) (time.Duration, bool) {
	switch {
	case configured < 0:
		return 0, false
	case configured == 0:
		return def, true
	}
	return configured, true
}

// LoadConfigFromEnv reads PostgreSQL configuration from environment variables. The production
// flag follows config.Environment, like the server: REGISTRAR_ENV, then the generic ENV, then
// APP_ENV; production when none of them says otherwise. The commands that migrate or administer
// read it the same way (the server then replaces it with the setting of the configuration file).
func LoadConfigFromEnv() Config {
	var settingErrs []error
	// A numeric setting that is set and unreadable is not replaced by its default: it is kept
	// in SettingError, which Validate returns, so that the start-up stops and names the variable.
	positive := func(name string, def int) int {
		v, ok := os.LookupEnv(name)
		if !ok || strings.TrimSpace(v) == "" {
			return def
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n <= 0 {
			settingErrs = append(settingErrs, fmt.Errorf("configuration error: %s (%q) must be a positive whole number", name, v))
			return def
		}
		return n
	}
	port := positive("REGISTRAR_DB_PORT", 5432)
	maxConns := positive("REGISTRAR_DB_MAX_CONNS", 25)
	minConns := positive("REGISTRAR_DB_MIN_CONNS", 5)

	sslMode := os.Getenv("REGISTRAR_DB_SSLMODE")
	if sslMode == "" {
		sslMode = "verify-full"
	}

	// A limit is a Go duration ("90s", "10m"), "0" for none (the session runs unlimited) or "off" to
	// send nothing (the limit of the role, set with ALTER ROLE, or of the server applies: for a
	// pooler that refuses start-up parameters).
	limit := func(name string) time.Duration {
		v, ok := os.LookupEnv(name)
		v = strings.ToLower(strings.TrimSpace(v))
		if !ok || v == "" {
			return 0
		}
		if v == "off" {
			return -1
		}
		if v == "0" {
			return time.Nanosecond // sent as 0: no limit
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Millisecond {
			settingErrs = append(settingErrs, fmt.Errorf("configuration error: %s (%q) must be a duration of 1ms or more such as \"90s\" or \"10m\", \"0\" for no limit, or \"off\"", name, v))
			return 0
		}
		return d
	}
	statementTimeout := limit("REGISTRAR_DB_STATEMENT_TIMEOUT")
	lockTimeout := limit("REGISTRAR_DB_LOCK_TIMEOUT")
	idleInTxTimeout := limit("REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT")

	// A boolean that is set and is not one (a typing mistake) stops the start-up, like a number.
	boolean := func(name string) bool {
		v, ok := os.LookupEnv(name)
		if !ok || strings.TrimSpace(v) == "" {
			return false
		}
		b, err := strconv.ParseBool(strings.ToLower(strings.TrimSpace(v)))
		if err != nil {
			settingErrs = append(settingErrs, fmt.Errorf("configuration error: %s (%q) must be true or false", name, v))
		}
		return b
	}
	allowOwner := boolean("REGISTRAR_DB_ALLOW_OWNER")
	allowDisableSSL := boolean("REGISTRAR_DB_ALLOW_DISABLE_SSL")

	return Config{
		Host:            os.Getenv("REGISTRAR_DB_HOST"),
		Port:            port,
		Name:            os.Getenv("REGISTRAR_DB_NAME"),
		User:            os.Getenv("REGISTRAR_DB_USER"),
		Password:        os.Getenv("REGISTRAR_DB_PASSWORD"),
		SSLMode:         sslMode,
		SSLRootCert:     os.Getenv("REGISTRAR_DB_SSLROOTCERT"),
		AllowOwner:      allowOwner,
		AllowDisableSSL: allowDisableSSL,
		Production:      config.IsProductionEnv(os.Getenv("APP_ENV")),
		MaxConns:        maxConns,
		MinConns:        minConns,

		StatementTimeout: statementTimeout,
		LockTimeout:      lockTimeout,
		IdleInTxTimeout:  idleInTxTimeout,
		SettingError:     errors.Join(settingErrs...),
	}
}

// Validate checks configuration soundness according to EUDI Registrar security rules.
func (c *Config) Validate() error {
	if c.SettingError != nil {
		return c.SettingError
	}
	if c.IdleInTxTimeout > time.Nanosecond && c.IdleInTxTimeout < MinIdleInTxTimeout {
		return fmt.Errorf("configuration error: REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT (%s) must be at least %s, \"0\" or \"off\": the claim of a periodic job holds a transaction open for the whole job, and a shorter limit would cut it", c.IdleInTxTimeout, MinIdleInTxTimeout)
	}
	if c.Host == "" {
		return fmt.Errorf("%w: REGISTRAR_DB_HOST is required", ErrMissingDBParam)
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("configuration error: REGISTRAR_DB_PORT (%d) must be between 1 and 65535", c.Port)
	}
	if c.Name == "" {
		return fmt.Errorf("%w: REGISTRAR_DB_NAME is required", ErrMissingDBParam)
	}
	if c.User == "" {
		return fmt.Errorf("%w: REGISTRAR_DB_USER is required", ErrMissingDBParam)
	}

	normalizedSSL := strings.ToLower(strings.TrimSpace(c.SSLMode))
	switch normalizedSSL {
	case "verify-ca", "verify-full":
		// Accepted secure modes: the server certificate is verified (and its name for verify-full)
	case "require":
		// Encrypts without authenticating the server: only outside production, when set explicitly.
		if c.Production {
			return fmt.Errorf("%w: use verify-full (or verify-ca) with REGISTRAR_DB_SSLROOTCERT in production", ErrWeakSSLMode)
		}
	case "disable":
		if !config.IsLoopbackHost(c.Host) || !c.AllowDisableSSL {
			return fmt.Errorf("%w: sslmode=disable is strictly forbidden (required modes: require, verify-ca, verify-full)", ErrInsecureSSLMode)
		}
	case "allow", "prefer":
		return fmt.Errorf("%w: sslmode=%s is forbidden (encryption not guaranteed, required modes: require, verify-ca, verify-full)", ErrInsecureSSLMode, normalizedSSL)
	default:
		return fmt.Errorf("%w: unrecognised sslmode '%s' (allowed modes: require, verify-ca, verify-full)", ErrInsecureSSLMode, c.SSLMode)
	}

	// An empty sslrootcert means the system trust store; "system" is the driver's keyword for it.
	if normalizedSSL != "disable" && c.SSLRootCert != "" && c.SSLRootCert != "system" {
		if _, err := os.Stat(c.SSLRootCert); err != nil {
			return fmt.Errorf("sslrootcert file not found at %s: %w", c.SSLRootCert, err)
		}
	}

	return nil
}

// FormatDSN constructs a standard PostgreSQL connection URL.
// When maskPassword is true, the password component is replaced with literal "***".
func (c *Config) FormatDSN(maskPassword bool) string {
	pass := c.Password
	if maskPassword {
		pass = "***"
	}

	userInfo := url.UserPassword(c.User, pass)

	q := url.Values{}
	if c.SSLMode != "" {
		q.Set("sslmode", c.SSLMode)
	}
	if c.SSLRootCert != "" {
		q.Set("sslrootcert", c.SSLRootCert)
	}

	u := url.URL{
		Scheme:   "postgres",
		User:     userInfo,
		Host:     fmt.Sprintf("%s:%d", c.Host, c.Port),
		Path:     c.Name,
		RawQuery: q.Encode(),
	}

	dsn := u.String()
	if maskPassword {
		dsn = strings.ReplaceAll(dsn, "%2A%2A%2A", "***")
	}
	return dsn
}
