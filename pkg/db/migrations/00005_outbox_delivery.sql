-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Migration 00005: delivery tracking in the e-mail queue
-- The queue also carries the mandatory notices (Article 9(5)): each row keeps
-- every recipient, the kind of notice, the WRP and history entry it belongs to,
-- the number of attempts and the time of the next one, so that a notice is
-- retried until it is delivered and its status is recorded.
-- =============================================================================

ALTER TABLE outbox ALTER COLUMN to_email TYPE TEXT;

ALTER TABLE outbox
    ADD COLUMN IF NOT EXISTS recipients JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS is_mandatory BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS wrp_identifier TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS history_index INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_attempts INTEGER NOT NULL DEFAULT 12,
    ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ;

-- Mandatory notices that are not delivered (pending, or not sent for lack of a recipient).
CREATE INDEX IF NOT EXISTS idx_outbox_undelivered_mandatory ON outbox (created_at)
    WHERE is_mandatory AND status <> 'SENT';

-- +goose Down
-- =============================================================================
-- Rollback migration 00005 (allowed on localhost only)
-- =============================================================================

DROP INDEX IF EXISTS idx_outbox_undelivered_mandatory;
ALTER TABLE outbox
    DROP COLUMN IF EXISTS last_attempt_at,
    DROP COLUMN IF EXISTS next_attempt_at,
    DROP COLUMN IF EXISTS max_attempts,
    DROP COLUMN IF EXISTS history_index,
    DROP COLUMN IF EXISTS wrp_identifier,
    DROP COLUMN IF EXISTS is_mandatory,
    DROP COLUMN IF EXISTS category,
    DROP COLUMN IF EXISTS recipients;
