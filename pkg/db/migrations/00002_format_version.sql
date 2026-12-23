-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Migration 00002: Add format_version column to all JSONB document tables
-- Enables forward/backward compatibility (expand / contract pattern).
-- Default value: 1.
-- Snapshots in wrp_versions are immutable and are never rewritten.
-- =============================================================================

ALTER TABLE wrp_entities
    ADD COLUMN IF NOT EXISTS format_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE wrp_versions
    ADD COLUMN IF NOT EXISTS format_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE registration_requests
    ADD COLUMN IF NOT EXISTS format_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS format_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE user_identities
    ADD COLUMN IF NOT EXISTS format_version INTEGER NOT NULL DEFAULT 1;

ALTER TABLE audit_log
    ADD COLUMN IF NOT EXISTS format_version INTEGER NOT NULL DEFAULT 1;

-- +goose Down
-- =============================================================================
-- Rollback migration 00002 (allowed on localhost only)
-- =============================================================================

ALTER TABLE audit_log DROP COLUMN IF EXISTS format_version;
ALTER TABLE user_identities DROP COLUMN IF EXISTS format_version;
ALTER TABLE users DROP COLUMN IF EXISTS format_version;
ALTER TABLE registration_requests DROP COLUMN IF EXISTS format_version;
ALTER TABLE wrp_versions DROP COLUMN IF EXISTS format_version;
ALTER TABLE wrp_entities DROP COLUMN IF EXISTS format_version;
