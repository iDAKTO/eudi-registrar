-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- ==============================================================================
-- create_registrar_app.sql
-- Initialisation script for the restricted application role 'registrar_app'.
--
-- Run it with psql, as a PostgreSQL superuser, AFTER the first
-- 'registrar migrate up' (the tables it grants on must exist) and again after
-- each release that adds a table. Running it again is safe: it resets the
-- password and the grants of registrar_app to the state described below. It runs
-- as one transaction with a lock timeout of 10 seconds: when a session of the
-- application holds a lock on audit_log it stops with a lock-timeout error and
-- changes nothing. Run it in a quiet period.
--
--   REGISTRAR_APP_PASSWORD="$(cat /run/secrets/registrar-db-app)" \
--   psql -h <host> -U <superuser> \
--        -v db_name=<database> -v owner_name=<owner role of the schema> \
--        -f db/sql/create_registrar_app.sql
--
-- The password can also be given as -v app_password=<password> (visible in the list of
-- processes while psql runs; the environment variable needs psql 15 or later).
-- The three variables are required. 'owner_name' is the role that runs the
-- migrations (the one that owns the tables): the script checks that it exists.
-- ==============================================================================

\set ON_ERROR_STOP on

-- The variables are checked on the client side, before anything is sent to the server.
\if :{?db_name}
\else
    \echo 'ERROR: the database name is required: run psql with -v db_name=<database>'
    DO $$ BEGIN RAISE EXCEPTION 'db_name is not set'; END $$;
\endif
\if :{?owner_name}
\else
    \echo 'ERROR: the owner role of the schema is required: run psql with -v owner_name=<role>'
    DO $$ BEGIN RAISE EXCEPTION 'owner_name is not set'; END $$;
\endif
-- The password of the application role is not stored in this file. Give it in the
-- environment of psql (REGISTRAR_APP_PASSWORD, read here with \getenv, psql 15 or later), which
-- keeps it out of the list of processes, or with -v app_password=<password> on the command line,
-- where every user of the machine can read it for as long as psql runs. The command line wins.
\if :{?app_password}
\else
    \getenv app_password REGISTRAR_APP_PASSWORD
\endif
\if :{?app_password}
\else
    \echo 'ERROR: the password of registrar_app is required: set REGISTRAR_APP_PASSWORD in the environment of psql, or run psql with -v app_password=<password>'
    DO $$ BEGIN RAISE EXCEPTION 'app_password is not set'; END $$;
\endif

-- 1. Connect to the application database: the grants below are per database.
\c :"db_name"

-- 2. Keep the password out of the server log. The statements of this script that
-- carry it are not logged and are not echoed in an error message of the server
-- (log_statement and log_min_error_statement apply to this session only and need
-- the superuser the script is run with; a refusal is reported and ignored, so that
-- a managed service that does not allow them can still run the script). A server
-- extension that audits statements, such as pgaudit, has its own settings and must
-- be configured by the operator.
DO $$
BEGIN
    PERFORM set_config('log_statement', 'none', false);
    PERFORM set_config('log_min_error_statement', 'panic', false);
    PERFORM set_config('log_min_duration_statement', '-1', false);
EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'the logging settings of this session could not be changed: check that the server log does not record the statements of this script';
END
$$;

-- 2b. Everything below is one transaction, and no statement waits longer than 10 seconds for a lock
-- (the trigger and revoke statements take ACCESS EXCLUSIVE locks on audit_log and wrp_versions: a
-- statement that queued behind a long transaction of the application would stop every reader and
-- writer of the audit log behind it). If a lock cannot be had, the script stops, changes nothing
-- and can be run again: run it in a quiet period.
BEGIN;
SET LOCAL lock_timeout = '10s';

-- 3. The schema must have been migrated by the owner role first.
-- (psql does not expand variables inside a dollar-quoted body: they go through settings.)
SELECT set_config('registrar.owner_name', :'owner_name', false) AS tmp
\gset
DO $$
DECLARE
    owner_role text := current_setting('registrar.owner_name');
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = owner_role) THEN
        RAISE EXCEPTION 'the owner role % does not exist', owner_role;
    END IF;
    IF to_regclass('public.goose_db_version') IS NULL OR to_regclass('public.wrp_entities') IS NULL THEN
        RAISE EXCEPTION 'the schema of database % is not migrated: run "registrar migrate up" with the owner account (%) before this script', current_database(), owner_role;
    END IF;
END
$$;

-- 4. Create the application role, or reset its password if it already exists.
-- The statements are built with format(%L) so that the password is quoted as a literal.
-- (\gset keeps the value out of the output of the script.)
SELECT set_config('registrar.app_password', :'app_password', false) AS tmp
\gset
DO $$
DECLARE
    pw text := current_setting('registrar.app_password');
BEGIN
    IF pw IS NULL OR length(pw) < 12 THEN
        RAISE EXCEPTION 'the password of registrar_app must have at least 12 characters';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'registrar_app') THEN
        EXECUTE format('CREATE ROLE registrar_app WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', pw);
    ELSE
        EXECUTE format('ALTER ROLE registrar_app WITH PASSWORD %L', pw);
    END IF;
END
$$;
SELECT set_config('registrar.app_password', '', false) AS tmp
\gset

-- 3. Usage rights on the public schema
GRANT USAGE ON SCHEMA public TO registrar_app;

-- 4. Preventively revoke all default rights
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM registrar_app;

-- 5. Group 1: strictly append-only tables (SELECT and INSERT only, no UPDATE or DELETE)
-- Legal retention of 10 years and integrity of the audit log
-- audit_log: the application serialises its writers with a transaction-level advisory
-- lock (pg_advisory_xact_lock, no privilege needed) and reads the chain head with a
-- plain SELECT. Do not grant UPDATE for SELECT ... FOR UPDATE: the log is append-only.
GRANT SELECT, INSERT ON TABLE
    wrp_versions,
    audit_log
TO registrar_app;

-- 6. Group 2: registry and entity tables (SELECT, INSERT, UPDATE; no DELETE)
-- No entity, certificate, token or request can be physically deleted. The development-only
-- debug tools (DeleteWRP, DeleteCertificate, PurgeEntityCascade, DeleteRequest) delete from
-- these tables and from wrp_versions: under this role they fail with "permission denied",
-- which is intended (see docs/DB.md).
GRANT SELECT, INSERT, UPDATE ON TABLE
    wrp_entities,
    registration_requests,
    users,
    certificates,
    wrprc_tokens,
    status_lists,
    crls,
    attachments,
    api_keys
TO registrar_app;

-- 7. Group 3: tables that allow DELETE (SELECT, INSERT, UPDATE, DELETE)
-- ==============================================================================
-- WHY THESE DELETIONS ARE ALLOWED:
-- • sessions: natural expiry and immediate invalidation on sign-out
--   or when a user account is disabled.
-- • user_identities: "invite again" removes the identity linked to an account, so
--   that the next sign-in links a new one.
-- • outbox: the delivery worker deletes the rows that were sent more than
--   REGISTRAR_OUTBOX_RETENTION_DAYS days ago (retention of delivered e-mails).
--   Rows that were not sent are never deleted.
-- • encrypted_keys: MANDATORY SECURITY PURGE after the first and only
--   download of the private key by the declarant. The registrar
--   never keeps a client private key permanently (ETSI TS 119 411-8).
-- ==============================================================================
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    sessions,
    user_identities,
    outbox,
    encrypted_keys
TO registrar_app;

-- 7a. Read-only lookup of the identifiers of each organisation. A trigger of wrp_entities
-- (running with the rights of the owner) maintains it; the application only reads it.
GRANT SELECT ON TABLE wrp_identifier_index TO registrar_app;
-- The look-up queries normalise identifiers with these functions (migrations 8, 9 and 10).
GRANT EXECUTE ON FUNCTION wrp_normalize_identifier_value(text) TO registrar_app;
GRANT EXECUTE ON FUNCTION wrp_normalize_identifier_type(text) TO registrar_app;
GRANT EXECUTE ON FUNCTION wrp_fold_identifier(text) TO registrar_app;

-- 7b. Schema version table of the migration tool: the server reads it at start-up
-- to refuse a database whose schema is older than the binary (read only: only the
-- owner account applies migrations).
GRANT SELECT ON TABLE goose_db_version TO registrar_app;

-- 8. Rights on sequences (identifiers, status list index, audit sequence_id)
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO registrar_app;

-- NOTE: there is no generic ALTER DEFAULT PRIVILEGES ... ON TABLES statement,
-- to keep to the principle of least privilege.
-- Each new table or migration must grant its rights to registrar_app explicitly.

-- 9. Anti-tampering SQL trigger on the audit_log table
-- This trigger forbids any UPDATE or DELETE on audit_log, even if a privilege remains, and a
-- statement trigger forbids TRUNCATE (a row trigger never fires on TRUNCATE). registrar_app has
-- none of the three privileges: the revoke below makes it explicit.
-- SECURITY NOTE:
-- The trigger is a safeguard against accidental queries.
-- Reliable detection of tampering rests on the SHA-256 hash chaining
-- of the log, verifiable with 'registrar audit verify'.
CREATE OR REPLACE FUNCTION prevent_audit_tampering()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Forbidden: audit_log is strictly append-only (neither UPDATE, DELETE nor TRUNCATE is allowed).';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_prevent_audit_tampering ON audit_log;
CREATE TRIGGER trg_prevent_audit_tampering
BEFORE UPDATE OR DELETE ON audit_log
FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering();

DROP TRIGGER IF EXISTS trg_prevent_audit_truncate ON audit_log;
CREATE TRIGGER trg_prevent_audit_truncate
BEFORE TRUNCATE ON audit_log
FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_tampering();

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_log, wrp_versions FROM registrar_app;
-- The application role creates nothing in the schema (before PostgreSQL 15 the schema grants CREATE
-- to every role: run REVOKE CREATE ON SCHEMA public FROM PUBLIC as the schema owner).
REVOKE CREATE ON SCHEMA public FROM registrar_app;
ALTER ROLE registrar_app NOREPLICATION;

COMMIT;

-- Show the result
SELECT rolname, rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname IN (current_setting('registrar.owner_name'), 'registrar_app');
