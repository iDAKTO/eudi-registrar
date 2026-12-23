-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Migration 00003: Shared Status List, index uniqueness, and token revocation
-- =============================================================================

CREATE SEQUENCE IF NOT EXISTS status_list_idx_seq START WITH 1 INCREMENT BY 1 NO CYCLE;

ALTER TABLE wrprc_tokens
    ADD COLUMN IF NOT EXISTS revoked BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS revocation_reason TEXT;

CREATE INDEX IF NOT EXISTS idx_wrprc_revoked ON wrprc_tokens (revoked) WHERE revoked = TRUE;

-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'uq_wrprc_status_list_idx'
    ) THEN
        ALTER TABLE wrprc_tokens
            ADD CONSTRAINT uq_wrprc_status_list_idx UNIQUE (status_list_uri, status_list_idx);
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- =============================================================================
-- Rollback migration 00003 (allowed on localhost only)
-- =============================================================================

ALTER TABLE wrprc_tokens DROP CONSTRAINT IF EXISTS uq_wrprc_status_list_idx;
DROP INDEX IF EXISTS idx_wrprc_revoked;
ALTER TABLE wrprc_tokens DROP COLUMN IF EXISTS revocation_reason;
ALTER TABLE wrprc_tokens DROP COLUMN IF EXISTS revoked_at;
ALTER TABLE wrprc_tokens DROP COLUMN IF EXISTS revoked;
