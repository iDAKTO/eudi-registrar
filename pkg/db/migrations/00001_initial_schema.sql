-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Initial schema for EUDI Registrar
-- =============================================================================

-- 1. WRP entities (current state)
CREATE TABLE IF NOT EXISTS wrp_entities (
    id VARCHAR(64) PRIMARY KEY,
    sub VARCHAR(128) NOT NULL UNIQUE,
    country VARCHAR(2) NOT NULL,
    legal_name TEXT NOT NULL,
    trade_name TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'REGISTERED',
    version INTEGER NOT NULL DEFAULT 1,
    is_psb BOOLEAN NOT NULL DEFAULT FALSE,
    is_intermediary BOOLEAN NOT NULL DEFAULT FALSE,
    registered_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    data JSONB NOT NULL,
    CONSTRAINT chk_wrp_status CHECK (status IN ('REGISTERED', 'SUSPENDED', 'CANCELLED'))
);

CREATE INDEX IF NOT EXISTS idx_wrp_country ON wrp_entities (country);
CREATE INDEX IF NOT EXISTS idx_wrp_status ON wrp_entities (status);
CREATE INDEX IF NOT EXISTS idx_wrp_data_gin ON wrp_entities USING gin (data jsonb_path_ops);

-- 2. Immutable history of WRP versions (kept for 10 years)
CREATE TABLE IF NOT EXISTS wrp_versions (
    entity_id VARCHAR(64) NOT NULL REFERENCES wrp_entities(id),
    version INTEGER NOT NULL,
    status VARCHAR(32) NOT NULL,
    reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    snapshot JSONB NOT NULL,
    PRIMARY KEY (entity_id, version)
);

CREATE INDEX IF NOT EXISTS idx_wrp_versions_created ON wrp_versions (entity_id, created_at DESC);

-- 3. Registration and modification requests
CREATE TABLE IF NOT EXISTS registration_requests (
    id VARCHAR(64) PRIMARY KEY,
    type VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    wrp_identifier VARCHAR(64),
    applicant_email VARCHAR(255) NOT NULL,
    applicant_name VARCHAR(255),
    assigned_to VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    data JSONB NOT NULL,
    CONSTRAINT chk_req_type CHECK (type IN ('CREATE', 'UPDATE_IDENTITY', 'UPDATE_TRANSPARENCY', 'RENEW_WRPAC', 'SUSPEND_SELF', 'DEREGISTER')),
    CONSTRAINT chk_req_status CHECK (status IN ('DRAFT', 'SUBMITTED', 'AUTO_CHECKS', 'AUTO_REJECTED', 'UNDER_REVIEW', 'INFO_REQUIRED', 'ACCEPTED', 'APPLIED', 'REFUSED', 'ABANDONED'))
);

CREATE INDEX IF NOT EXISTS idx_req_status ON registration_requests (status);
CREATE INDEX IF NOT EXISTS idx_req_wrp ON registration_requests (wrp_identifier);
CREATE INDEX IF NOT EXISTS idx_req_email ON registration_requests (applicant_email);

-- 4. User accounts and internal role management
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(64) PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'invited',
    allowed_providers TEXT[] NOT NULL DEFAULT '{"entraid"}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at TIMESTAMPTZ,
    data JSONB NOT NULL,
    CONSTRAINT chk_user_role CHECK (role IN ('admin', 'operator', 'declarant')),
    CONSTRAINT chk_user_status CHECK (status IN ('invited', 'active', 'disabled'))
);

CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);
CREATE INDEX IF NOT EXISTS idx_users_status ON users (status);

-- 5. Linked federated identities (multi-provider OIDC)
CREATE TABLE IF NOT EXISTS user_identities (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider VARCHAR(32) NOT NULL,
    iss TEXT NOT NULL,
    sub TEXT NOT NULL,
    email_at_link VARCHAR(255) NOT NULL,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claims_snapshot JSONB NOT NULL,
    CONSTRAINT uq_provider_sub UNIQUE (provider, iss, sub),
    CONSTRAINT uq_user_provider UNIQUE (user_id, provider)
);

CREATE INDEX IF NOT EXISTS idx_identities_lookup ON user_identities (provider, iss, sub);

-- 6. Server-side user sessions
CREATE TABLE IF NOT EXISTS sessions (
    id VARCHAR(64) PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    ip VARCHAR(45) NOT NULL,
    user_agent TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions (expires_at);

-- 7. X.509 certificates and chains
CREATE TABLE IF NOT EXISTS certificates (
    serial_number VARCHAR(128) PRIMARY KEY,
    entity_id VARCHAR(64) NOT NULL,
    role VARCHAR(32) NOT NULL,
    cert_pem TEXT NOT NULL,
    chain_pem TEXT NOT NULL,
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'VALID',
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_cert_status CHECK (status IN ('VALID', 'REVOKED', 'EXPIRED'))
);

CREATE INDEX IF NOT EXISTS idx_certs_entity ON certificates (entity_id);
CREATE INDEX IF NOT EXISTS idx_certs_status ON certificates (status);

-- 8. Private keys encrypted by the KEK
CREATE TABLE IF NOT EXISTS encrypted_keys (
    key_id VARCHAR(128) PRIMARY KEY,
    entity_id VARCHAR(64) NOT NULL,
    encrypted_key BYTEA NOT NULL,
    algorithm VARCHAR(32) NOT NULL DEFAULT 'EC-P256',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_keys_entity ON encrypted_keys (entity_id);

-- 9. Signed WRPRC tokens
CREATE TABLE IF NOT EXISTS wrprc_tokens (
    id VARCHAR(64) PRIMARY KEY,
    entity_id VARCHAR(64) NOT NULL REFERENCES wrp_entities(id),
    status_list_idx INTEGER NOT NULL,
    status_list_uri TEXT NOT NULL,
    jwt TEXT NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    iat TIMESTAMPTZ NOT NULL,
    exp TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_wrprc_entity ON wrprc_tokens (entity_id);

-- 10. Status list and index allocation
CREATE SEQUENCE IF NOT EXISTS status_list_idx_seq START WITH 1 INCREMENT BY 1 NO CYCLE;

CREATE TABLE IF NOT EXISTS status_lists (
    id VARCHAR(64) PRIMARY KEY,
    uri TEXT NOT NULL UNIQUE,
    allocated_count INTEGER NOT NULL DEFAULT 0,
    bitset BYTEA NOT NULL,
    current_jwt TEXT,
    etag VARCHAR(64),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 11. CRLs (PEM & DER)
CREATE TABLE IF NOT EXISTS crls (
    id VARCHAR(64) PRIMARY KEY,
    ca_id VARCHAR(64) NOT NULL UNIQUE,
    crl_number BIGINT NOT NULL,
    crl_pem TEXT NOT NULL,
    crl_der BYTEA NOT NULL,
    this_update TIMESTAMPTZ NOT NULL,
    next_update TIMESTAMPTZ NOT NULL,
    etag VARCHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 12. Mandates and attachments (direct bytea storage, max 10 MB)
CREATE TABLE IF NOT EXISTS attachments (
    id VARCHAR(64) PRIMARY KEY,
    request_id VARCHAR(64) REFERENCES registration_requests(id) ON DELETE SET NULL,
    entity_id VARCHAR(64),
    filename VARCHAR(255) NOT NULL,
    mime_type VARCHAR(100) NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    data BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_attachment_size CHECK (size_bytes <= 10485760),
    CONSTRAINT chk_attachment_mime CHECK (mime_type IN ('application/pdf', 'image/png', 'image/jpeg'))
);

CREATE INDEX IF NOT EXISTS idx_att_request ON attachments (request_id);
CREATE INDEX IF NOT EXISTS idx_att_entity ON attachments (entity_id);

-- 13. E-mail queue (transactional outbox)
CREATE TABLE IF NOT EXISTS outbox (
    id VARCHAR(64) PRIMARY KEY,
    to_email VARCHAR(255) NOT NULL,
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    body_html TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    attempts INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sent_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox (status, created_at) WHERE status = 'PENDING';

-- 14. Immutable audit log with cryptographic hash chaining
CREATE TABLE IF NOT EXISTS audit_log (
    sequence_id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_provider VARCHAR(32),
    actor_iss TEXT,
    actor_sub TEXT,
    actor_account_id VARCHAR(64),
    actor_role VARCHAR(32) NOT NULL,
    ip VARCHAR(45) NOT NULL,
    user_agent TEXT NOT NULL,
    request_id VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    target_type VARCHAR(32) NOT NULL,
    target_id VARCHAR(128) NOT NULL,
    result VARCHAR(16) NOT NULL,
    details JSONB,
    prev_hash VARCHAR(64) NOT NULL,
    curr_hash VARCHAR(64) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log (action);
CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log (target_type, target_id);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log (actor_account_id);

-- Anti-tampering trigger on audit_log
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION prevent_audit_tampering()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Forbidden: audit_log is strictly append-only (neither UPDATE nor DELETE is allowed).';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_prevent_audit_tampering ON audit_log;
CREATE TRIGGER trg_prevent_audit_tampering
BEFORE UPDATE OR DELETE ON audit_log
FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering();

-- +goose Down
DROP TRIGGER IF EXISTS trg_prevent_audit_tampering ON audit_log;
DROP FUNCTION IF EXISTS prevent_audit_tampering();
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS outbox;
DROP TABLE IF EXISTS attachments;
DROP TABLE IF EXISTS crls;
DROP TABLE IF EXISTS status_lists;
DROP SEQUENCE IF EXISTS status_list_idx_seq;
DROP TABLE IF EXISTS wrprc_tokens;
DROP TABLE IF EXISTS encrypted_keys;
DROP TABLE IF EXISTS certificates;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS user_identities;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS registration_requests;
DROP TABLE IF EXISTS wrp_versions;
DROP TABLE IF EXISTS wrp_entities;
