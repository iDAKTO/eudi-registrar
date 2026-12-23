-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Migration 00006: widen the columns that hold values the application accepts
-- but that were narrower than the validation rules.
--
-- * audit_log: the actor, the action and the target are bounded by the
--   application (256 characters), not by the column. A value longer than its
--   column made the audit write fail, and with it the action that was audited.
--   The hash chain is computed from the values, never from the column types,
--   and the append-only trigger fires on UPDATE and DELETE only: existing
--   chains still verify.
-- * the identifiers of an organisation accept 128 characters, the columns held
--   64; e-mail addresses and display names, the client address of a session and
--   the file name of a mandate had the same kind of limit.
--
-- Safe for a rolling update: VARCHAR(n) to TEXT is a change of type without
-- rewriting the table or its indexes, the replicas of the previous version keep
-- working on the new schema (they only ever write shorter values), and the
-- rows are not touched.
-- =============================================================================

ALTER TABLE audit_log
    ALTER COLUMN actor_provider TYPE TEXT,
    ALTER COLUMN actor_account_id TYPE TEXT,
    ALTER COLUMN actor_role TYPE TEXT,
    ALTER COLUMN ip TYPE TEXT,
    ALTER COLUMN request_id TYPE TEXT,
    ALTER COLUMN action TYPE TEXT,
    ALTER COLUMN target_type TYPE TEXT,
    ALTER COLUMN target_id TYPE TEXT,
    ALTER COLUMN result TYPE TEXT;

ALTER TABLE wrp_versions ALTER COLUMN entity_id TYPE TEXT;
ALTER TABLE wrprc_tokens ALTER COLUMN entity_id TYPE TEXT;
ALTER TABLE wrp_entities
    ALTER COLUMN id TYPE TEXT,
    ALTER COLUMN sub TYPE TEXT;
ALTER TABLE certificates ALTER COLUMN entity_id TYPE TEXT;
ALTER TABLE encrypted_keys ALTER COLUMN entity_id TYPE TEXT;
ALTER TABLE attachments
    ALTER COLUMN entity_id TYPE TEXT,
    ALTER COLUMN filename TYPE TEXT;
ALTER TABLE registration_requests
    ALTER COLUMN wrp_identifier TYPE TEXT,
    ALTER COLUMN applicant_email TYPE TEXT,
    ALTER COLUMN applicant_name TYPE TEXT,
    ALTER COLUMN assigned_to TYPE TEXT;
ALTER TABLE users
    ALTER COLUMN email TYPE TEXT,
    ALTER COLUMN name TYPE TEXT;
ALTER TABLE user_identities
    ALTER COLUMN provider TYPE TEXT,
    ALTER COLUMN email_at_link TYPE TEXT;
ALTER TABLE sessions ALTER COLUMN ip TYPE TEXT;

-- Re-inviting an account removes its linked identities: the application role
-- needs DELETE on that table (see db/sql/create_registrar_app.sql, which grants
-- the same). Granted here too, when the role exists, so that a deployment whose
-- role was created by an earlier version of the script works after the migration.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'registrar_app') THEN
        GRANT DELETE ON TABLE user_identities TO registrar_app;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- =============================================================================
-- Rollback migration 00006 (allowed on localhost only). Narrowing a column
-- fails when a stored value is longer than the old width; the grant is kept.
-- =============================================================================

ALTER TABLE sessions ALTER COLUMN ip TYPE VARCHAR(45);
ALTER TABLE user_identities
    ALTER COLUMN provider TYPE VARCHAR(32),
    ALTER COLUMN email_at_link TYPE VARCHAR(255);
ALTER TABLE users
    ALTER COLUMN email TYPE VARCHAR(255),
    ALTER COLUMN name TYPE VARCHAR(255);
ALTER TABLE registration_requests
    ALTER COLUMN wrp_identifier TYPE VARCHAR(64),
    ALTER COLUMN applicant_email TYPE VARCHAR(255),
    ALTER COLUMN applicant_name TYPE VARCHAR(255),
    ALTER COLUMN assigned_to TYPE VARCHAR(255);
ALTER TABLE attachments
    ALTER COLUMN entity_id TYPE VARCHAR(64),
    ALTER COLUMN filename TYPE VARCHAR(255);
ALTER TABLE encrypted_keys ALTER COLUMN entity_id TYPE VARCHAR(64);
ALTER TABLE certificates ALTER COLUMN entity_id TYPE VARCHAR(64);
ALTER TABLE wrp_entities
    ALTER COLUMN id TYPE VARCHAR(64),
    ALTER COLUMN sub TYPE VARCHAR(128);
ALTER TABLE wrprc_tokens ALTER COLUMN entity_id TYPE VARCHAR(64);
ALTER TABLE wrp_versions ALTER COLUMN entity_id TYPE VARCHAR(64);
ALTER TABLE audit_log
    ALTER COLUMN result TYPE VARCHAR(16),
    ALTER COLUMN target_id TYPE VARCHAR(128),
    ALTER COLUMN target_type TYPE VARCHAR(32),
    ALTER COLUMN action TYPE VARCHAR(64),
    ALTER COLUMN request_id TYPE VARCHAR(64),
    ALTER COLUMN ip TYPE VARCHAR(45),
    ALTER COLUMN actor_role TYPE VARCHAR(32),
    ALTER COLUMN actor_account_id TYPE VARCHAR(64),
    ALTER COLUMN actor_provider TYPE VARCHAR(32);
