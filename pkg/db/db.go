// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

var (
	// ErrOwnerRoleForbidden is returned when the application connects with a role that owns the
	// application tables (or is a member of the role that does) or is a superuser: such a role
	// bypasses the append-only grants and the audit trigger.
	ErrOwnerRoleForbidden = errors.New("refusal to start: the application role owns the application tables or is a superuser (or carries a privilege beyond the application grants: CREATEROLE, BYPASSRLS, pg_write_all_data); connect with the restricted role created by db/sql/create_registrar_app.sql (REGISTRAR_DB_ALLOW_OWNER=true is for migrations and tests only)")
)

// sqlLockTimeout bounds the wait for a lock of every session opened by OpenSQLDB (the migration
// command, the schema check). A migration that queues behind a long transaction would block
// every writer queued behind it; it gives up instead and the run can be repeated. It applies to
// the migrations that set no limit of their own (the sixth and earlier ones).
const sqlLockTimeout = "30s"

// OpenSQLDB opens a standard database/sql connection using pgx stdlib driver. Its sessions wait
// at most sqlLockTimeout for a lock. The connection must go to PostgreSQL directly: the
// migration command needs session-level advisory locks and session settings, which a pooler in
// transaction mode (PgBouncer) does not keep (docs/DB.md).
func OpenSQLDB(cfg Config) (*sql.DB, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating db config: %w", err)
	}

	connConfig, err := pgx.ParseConfig(cfg.FormatDSN(false))
	if err != nil {
		return nil, fmt.Errorf("parsing db connection string: %w", err)
	}
	if connConfig.RuntimeParams == nil {
		connConfig.RuntimeParams = map[string]string{}
	}
	connConfig.RuntimeParams["lock_timeout"] = sqlLockTimeout
	db := stdlib.OpenDB(*connConfig)

	db.SetMaxOpenConns(cfg.MaxConns)
	db.SetMaxIdleConns(cfg.MinConns)
	db.SetConnMaxLifetime(30 * time.Minute)

	return db, nil
}

// warnUnboundedSessionLimits logs, in production, each session limit that the settings remove:
// "0" (no limit) or "off" (nothing sent, so that the limit of the role or of the server applies, if
// there is one). Both are accepted, a deployer may rely on them, but the registrar then does not
// bound the statement, the wait for a lock or the idle transaction itself.
func warnUnboundedSessionLimits(cfg Config) {
	if !cfg.Production {
		return
	}
	for _, l := range []struct {
		name  string
		value time.Duration
	}{
		{"REGISTRAR_DB_STATEMENT_TIMEOUT", cfg.StatementTimeout},
		{"REGISTRAR_DB_LOCK_TIMEOUT", cfg.LockTimeout},
		{"REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT", cfg.IdleInTxTimeout},
	} {
		switch {
		case l.value < 0:
			log.Printf("[WARN] %s=off: the registrar sends no limit for this setting; only a limit set on the database role or on the server bounds it", l.name)
		case l.value == time.Nanosecond:
			log.Printf("[WARN] %s=0: this limit is removed; a statement, a wait for a lock or an idle transaction is not bounded", l.name)
		}
	}
}

// Connect creates a pgxpool.Pool configured according to Config.
// It performs a ping and verifies role restrictions.
func Connect(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating db config: %w", err)
	}

	dsn := cfg.FormatDSN(false)
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parsing db connection string: %w", err)
	}

	warnUnboundedSessionLimits(cfg)

	// The limits of every session of the pool: a statement, a wait for a lock (advisory locks
	// included) or a transaction left idle cannot hold a connection, and the locks it holds, for ever.
	if poolConfig.ConnConfig.RuntimeParams == nil {
		poolConfig.ConnConfig.RuntimeParams = map[string]string{}
	}
	for param, limit := range map[string]struct{ configured, def time.Duration }{
		"statement_timeout":                   {cfg.StatementTimeout, DefaultStatementTimeout},
		"lock_timeout":                        {cfg.LockTimeout, DefaultLockTimeout},
		"idle_in_transaction_session_timeout": {cfg.IdleInTxTimeout, DefaultIdleInTxTimeout},
	} {
		if d, ok := SessionTimeout(limit.configured, limit.def); ok {
			poolConfig.ConnConfig.RuntimeParams[param] = fmt.Sprintf("%d", d.Milliseconds())
		}
	}

	poolConfig.MaxConns = int32(cfg.MaxConns)
	poolConfig.MinConns = int32(cfg.MinConns)
	poolConfig.MaxConnLifetime = 30 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("creating db connection pool: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pinging postgresql at %s:%d: %w", cfg.Host, cfg.Port, err)
	}

	// Verify role restrictions (schema owner or superuser versus restricted application role)
	if err := VerifyRole(ctx, pool, cfg); err != nil {
		pool.Close()
		return nil, err
	}

	return pool, nil
}

// VerifyRole checks the active PostgreSQL role against the security policy, whatever its name:
// unless cfg.AllowOwner is set (migrations and tests), the role must not be a superuser, must
// not own the database, the public schema, or a table, sequence, view or function of that schema
// (the owner of the database is a member of pg_database_owner, which owns the schema from
// PostgreSQL 15 and can drop every table), must not be a member of a role that does, and must not
// carry a privilege that goes beyond the grants of the application role: CREATEROLE (it can
// create roles and give itself rights), BYPASSRLS, or membership in a predefined role that
// writes or executes everywhere (pg_write_all_data, pg_write_server_files,
// pg_execute_server_program).
//
// Membership is what counts, not inheritance: a member of the owner role that was created with
// NOINHERIT (or granted with INHERIT FALSE) does not use the owner's rights by itself, but it can
// take them with SET ROLE, so it is refused too (pg_has_role with MEMBER is true for any direct or
// indirect membership, whatever the INHERIT and SET options of PostgreSQL 16).
//
// In a production environment the role is also refused when it can UPDATE, DELETE, TRUNCATE, create
// triggers on or reference the audit log or the table of register versions (on the table or on a
// column, by itself or through a role it is a member of), can CREATE in the schema, has the
// replication attribute, or when a trigger that protects those two tables is missing or disabled (a
// warning elsewhere): none of these is needed by the application, and each defeats a protection
// that the grants and the triggers give. The trigger on the audit log refuses UPDATE and DELETE row
// by row and TRUNCATE by statement (db/sql/create_registrar_app.sql); the one on the register
// versions refuses UPDATE (migration 10).
//
// It also reads, from the catalogue, row-level security enabled on either table, a trigger on
// either table that fires before its protection triggers (BEFORE ROW, enabled, sorting before them
// by name, the order in which PostgreSQL fires them), a table that inherits either, and a
// search_path (of the role, the database or the connection) that names a schema other than
// pg_catalog and pg_temp in front of public, or no public at all; it counts the right to create
// in the database through a membership as well as for the role itself. A production environment
// refuses each of these states. Enabled event triggers are logged and do not stop the start. The
// body of the protection functions is not read, nor are the tables that are not those two.
//
// The check cannot tell which tables of the public schema belong to the registrar: a role that
// owns any table of that schema is refused, even one that is unrelated to the registrar. The
// registrar's schema is therefore a dedicated one (docs/DB.md). The restricted application role
// created by db/sql/create_registrar_app.sql passes.
func VerifyRole(ctx context.Context, pool *pgxpool.Pool, cfg Config) error {
	if cfg.AllowOwner {
		if cfg.Production {
			log.Printf("[WARN] REGISTRAR_DB_ALLOW_OWNER is set in a production environment: the check that the database role is the restricted application role is off, and the append-only grants of the tables are not enforced. This setting is for migrations and tests only.")
		}
		return nil
	}
	const query = `
		SELECT current_user,
		       COALESCE((SELECT rolsuper OR rolcreaterole OR rolbypassrls FROM pg_roles WHERE rolname = current_user), false)
		       OR EXISTS (
		           SELECT 1 FROM pg_roles r
		           WHERE r.rolname IN ('pg_write_all_data', 'pg_write_server_files', 'pg_execute_server_program')
		             AND pg_has_role(current_user, r.oid, 'MEMBER')
		       ),
		       (
		           EXISTS (
		               SELECT 1 FROM pg_class c
		               JOIN pg_namespace n ON n.oid = c.relnamespace
		               WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S', 'v', 'm')
		                 AND pg_has_role(current_user, c.relowner, 'MEMBER')
		           )
		           OR EXISTS (
		               SELECT 1 FROM pg_proc p
		               JOIN pg_namespace n ON n.oid = p.pronamespace
		               WHERE n.nspname = 'public' AND pg_has_role(current_user, p.proowner, 'MEMBER')
		           )
		           OR EXISTS (
		               SELECT 1 FROM pg_namespace n
		               WHERE n.nspname = 'public' AND pg_has_role(current_user, n.nspowner, 'MEMBER')
		           )
		           OR EXISTS (
		               SELECT 1 FROM pg_database d
		               WHERE d.datname = current_database() AND pg_has_role(current_user, d.datdba, 'MEMBER')
		           )
		           OR EXISTS (
		               SELECT 1 FROM pg_roles r
		               WHERE r.rolname = 'pg_database_owner' AND pg_has_role(current_user, r.oid, 'MEMBER')
		           )
		       )`
	var currentUser string
	var superuser, ownsTables bool
	if err := pool.QueryRow(ctx, query).Scan(&currentUser, &superuser, &ownsTables); err != nil {
		return fmt.Errorf("checking the privileges of the database role: %w", err)
	}
	if superuser || ownsTables {
		return fmt.Errorf("%w (current_user=%s, superuser or role-creating or row-security-bypassing or write-everywhere role=%t, owns the database, the schema, or a table, sequence, view or function of it, or is a member of such an owner=%t)", ErrOwnerRoleForbidden, currentUser, superuser, ownsTables)
	}

	// What the role may do without owning anything: rewrite or empty the append-only tables (with a
	// table right, a right on one column, or by taking the place of a role that holds one: it can
	// SET ROLE to every role it is a member of, whether or not it inherits its rights), stop their
	// protection (TRIGGER lets it add a trigger that refuses every insert; REFERENCES lets it lock
	// the table), create objects in the schema (a function or a table that shadows one of the
	// application's), or replicate the whole database. Last, the triggers that protect the two
	// tables must be there and enabled.
	const rightsQuery = `
		SELECT COALESCE((SELECT rolreplication FROM pg_roles WHERE rolname = current_user), false),
		       has_schema_privilege(current_user, 'public', 'CREATE'),
		       COALESCE((SELECT bool_or(has_table_privilege(h.oid, c.oid, 'UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
		                                OR has_any_column_privilege(h.oid, c.oid, 'UPDATE,REFERENCES'))
		                   FROM pg_class c
		                   JOIN pg_namespace n ON n.oid = c.relnamespace
		                   CROSS JOIN (SELECT r.oid FROM pg_roles r
		                                WHERE r.rolname = current_user OR pg_has_role(current_user, r.oid, 'MEMBER')) h
		                  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
		                    AND c.relname IN ('audit_log', 'wrp_versions')), false),
		       COALESCE((SELECT string_agg(e.rel || '.' || e.trg, ', ' ORDER BY e.rel, e.trg)
		                   FROM (VALUES ('audit_log', 'trg_prevent_audit_tampering', 27, 'prevent_audit_tampering'),
		                                ('audit_log', 'trg_prevent_audit_truncate', 34, 'prevent_audit_tampering'),
		                                ('wrp_versions', 'trg_prevent_wrp_versions_update', 19, 'prevent_wrp_versions_rewrite')) AS e(rel, trg, typ, fn)
		                  WHERE NOT EXISTS (
		                        SELECT 1 FROM pg_trigger t
		                          JOIN pg_class c ON c.oid = t.tgrelid
		                          JOIN pg_namespace n ON n.oid = c.relnamespace
		                          JOIN pg_proc p ON p.oid = t.tgfoid
		                          JOIN pg_namespace pn ON pn.oid = p.pronamespace
		                         WHERE n.nspname = 'public' AND pn.nspname = 'public' AND c.relname = e.rel AND t.tgname = e.trg
		                           AND t.tgtype::int = e.typ AND p.proname = e.fn
		                           AND t.tgenabled IN ('O', 'A') AND NOT t.tgisinternal)), ''),
		       COALESCE((SELECT string_agg(c.relname || '.' || t.tgname, ', ' ORDER BY c.relname, t.tgname)
		                   FROM pg_trigger t
		                   JOIN pg_class c ON c.oid = t.tgrelid
		                   JOIN pg_namespace n ON n.oid = c.relnamespace
		                  WHERE n.nspname = 'public' AND NOT t.tgisinternal
		                    AND c.relname IN ('audit_log', 'wrp_versions')
		                    AND t.tgname IN ('trg_prevent_audit_tampering', 'trg_prevent_audit_truncate', 'trg_prevent_wrp_versions_update')
		                    AND (t.tgqual IS NOT NULL OR t.tgattr::text <> '')), ''),
		       COALESCE((SELECT string_agg(c.relname || '.' || r.rulename, ', ' ORDER BY c.relname, r.rulename)
		                   FROM pg_rewrite r
		                   JOIN pg_class c ON c.oid = r.ev_class
		                   JOIN pg_namespace n ON n.oid = c.relnamespace
		                  WHERE n.nspname = 'public' AND c.relname IN ('audit_log', 'wrp_versions')), ''),
		       COALESCE((SELECT string_agg(u.s, ', ' ORDER BY u.i)
		                   FROM unnest(current_schemas(false)) WITH ORDINALITY AS u(s, i)
		                  WHERE u.s <> 'public'
		                    AND u.s <> 'pg_catalog' AND u.s NOT LIKE 'pg\_temp\_%' AND u.s NOT LIKE 'pg\_toast\_temp\_%'
		                    AND u.i < COALESCE(array_position(current_schemas(false), 'public'), 1000000)), ''),
		       COALESCE((SELECT bool_or(has_database_privilege(h.oid, current_database(), 'CREATE'))
		                   FROM (SELECT r.oid FROM pg_roles r
		                          WHERE r.rolname = current_user OR pg_has_role(current_user, r.oid, 'MEMBER')) h), false),
		       COALESCE((SELECT string_agg(c.relname, ', ' ORDER BY c.relname)
		                   FROM pg_class c
		                   JOIN pg_namespace n ON n.oid = c.relnamespace
		                  WHERE n.nspname = 'public' AND c.relname IN ('audit_log', 'wrp_versions')
		                    AND (c.relrowsecurity OR c.relforcerowsecurity)), ''),
		       COALESCE((SELECT string_agg(c.relname || '.' || t.tgname, ', ' ORDER BY c.relname, t.tgname)
		                   FROM pg_trigger t
		                   JOIN pg_class c ON c.oid = t.tgrelid
		                   JOIN pg_namespace n ON n.oid = c.relnamespace
		                  WHERE n.nspname = 'public' AND c.relname IN ('audit_log', 'wrp_versions')
		                    AND NOT t.tgisinternal AND t.tgenabled IN ('O', 'A')
		                    AND t.tgtype::int & 3 = 3
		                    AND t.tgname NOT IN ('trg_prevent_audit_tampering', 'trg_prevent_audit_truncate', 'trg_prevent_wrp_versions_update')
		                    AND t.tgname COLLATE "C" < (SELECT min(p.tgname COLLATE "C") FROM pg_trigger p
		                                                 WHERE p.tgrelid = t.tgrelid AND NOT p.tgisinternal
		                                                   AND p.tgname IN ('trg_prevent_audit_tampering', 'trg_prevent_audit_truncate', 'trg_prevent_wrp_versions_update'))), ''),
		       COALESCE((SELECT string_agg(pn.nspname || '.' || p.relname || ' <- ' || cn.nspname || '.' || ch.relname, ', ' ORDER BY p.relname, ch.relname)
		                   FROM pg_inherits i
		                   JOIN pg_class p ON p.oid = i.inhparent
		                   JOIN pg_namespace pn ON pn.oid = p.relnamespace
		                   JOIN pg_class ch ON ch.oid = i.inhrelid
		                   JOIN pg_namespace cn ON cn.oid = ch.relnamespace
		                  WHERE pn.nspname = 'public' AND p.relname IN ('audit_log', 'wrp_versions')), '')`
	var replication, createInSchema, rewritesAppendOnly, createInDatabase bool
	var missingTriggers, inertTriggers, rules, shadowingSchemas, rowSecurity, earlyTriggers, inheritors string
	if err := pool.QueryRow(ctx, rightsQuery).Scan(&replication, &createInSchema, &rewritesAppendOnly, &missingTriggers, &inertTriggers, &rules, &shadowingSchemas, &createInDatabase, &rowSecurity, &earlyTriggers, &inheritors); err != nil {
		return fmt.Errorf("checking the rights of the database role: %w", err)
	}
	// A session in replica mode (session_replication_role other than origin) does not fire the
	// protection triggers. The role gets there by a setting made for it (ALTER ROLE ... SET, or the
	// database), which the current value shows, or by the right to set the parameter (PostgreSQL 15
	// and later: GRANT SET ON PARAMETER, held by the role or by a role it is a member of).
	var replicaMode bool
	if err := pool.QueryRow(ctx, `SELECT current_setting('session_replication_role') <> 'origin'`).Scan(&replicaMode); err != nil {
		return fmt.Errorf("checking the replication mode of the session: %w", err)
	}
	if !replicaMode {
		var version int
		if err := pool.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&version); err != nil {
			return fmt.Errorf("reading the server version: %w", err)
		}
		if version >= 150000 {
			const paramQuery = `
				SELECT COALESCE(bool_or(has_parameter_privilege(r.oid, 'session_replication_role', 'SET')), false)
				  FROM pg_roles r
				 WHERE r.rolname = current_user OR pg_has_role(current_user, r.oid, 'MEMBER')`
			if err := pool.QueryRow(ctx, paramQuery).Scan(&replicaMode); err != nil {
				return fmt.Errorf("checking the right to set the replication mode: %w", err)
			}
		}
	}
	// An event trigger runs for the statements of the owner (DDL), not for the role's: it is
	// listed in the log and does not stop the start. Managed services and extensions install some.
	var eventTriggers string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(string_agg(evtname || ' (' || evtevent || ')', ', ' ORDER BY evtname), '') FROM pg_event_trigger WHERE evtenabled <> 'D'`).Scan(&eventTriggers); err != nil {
		return fmt.Errorf("reading the event triggers: %w", err)
	}
	if eventTriggers != "" {
		log.Printf("[WARN] The database has enabled event triggers: %s. They run for data definition statements of the database owner and are not read by the check of the database role.", eventTriggers)
	}
	if replication || createInSchema || rewritesAppendOnly || missingTriggers != "" || replicaMode ||
		inertTriggers != "" || rules != "" || shadowingSchemas != "" || createInDatabase ||
		rowSecurity != "" || earlyTriggers != "" || inheritors != "" {
		detail := fmt.Sprintf("current_user=%s, replication attribute=%t, CREATE on the schema public=%t, CREATE on the database (the role could make a schema that shadows audit_log)=%t, UPDATE, DELETE, TRUNCATE, TRIGGER or REFERENCES on audit_log or wrp_versions (on the table or on a column, held by the role or by a role it is a member of)=%t, protection triggers missing, disabled, enabled for replica sessions only, of another type, or running another function=[%s], protection triggers with a WHEN condition or a column list, which do not fire for every change=[%s], rewrite rules on audit_log or wrp_versions, which replace the statement before a trigger sees it=[%s], search_path of the role, of the database or of the connection that puts schemas in front of public (they could hold a table that shadows audit_log; set search_path so that public comes first; pg_catalog and pg_temp, which are searched first whatever the path says, do not count)=[%s], row-level security enabled on audit_log or wrp_versions, which could hide or refuse rows=[%s], triggers on audit_log or wrp_versions that fire before the protection triggers (by name) and could stop them from running=[%s], tables that inherit audit_log or wrp_versions, which a read of them would include=[%s], session_replication_role not origin or the right to set it=%t; connect with the restricted role created by db/sql/create_registrar_app.sql, which has none of these rights and installs the triggers of audit_log (run it again as the owner after each release; before PostgreSQL 15 the schema public grants CREATE to every role: REVOKE CREATE ON SCHEMA public FROM PUBLIC)", currentUser, replication, createInSchema, createInDatabase, rewritesAppendOnly, missingTriggers, inertTriggers, rules, shadowingSchemas, rowSecurity, earlyTriggers, inheritors, replicaMode)
		if cfg.Production {
			return fmt.Errorf("%w (%s)", ErrOwnerRoleForbidden, detail)
		}
		log.Printf("[WARN] The database role has rights beyond the application grants (%s). A production environment refuses to start with it.", detail)
	}
	return nil
}
