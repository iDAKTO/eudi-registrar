-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Migration 00007: the submitting account of a request, a normalised lookup of
-- the identifiers of an organisation, and an index for paging in byte order.
--
-- * registration_requests.submitted_by holds the account that filed the request.
--   applicant_email holds the contact address of the declaration when there is
--   one, so it cannot tell whose request it is. The column is filled by a trigger
--   from the stored document whenever the writer leaves it empty, so a replica of
--   the previous version (which does not know the column) keeps working during a
--   rolling update.
-- * wrp_identifier_index lists the identifiers of each organisation in their
--   normalised form (type and value in upper case, spaces removed), maintained by
--   a trigger on wrp_entities. The check "no other organisation has this
--   identifier" looks them up with an index instead of reading the register.
-- * idx_wrp_entities_id_c and idx_wrp_entities_sub_upper serve the paging of the
--   register in byte order (COLLATE "C", the order of the application) and the
--   look-up of an organisation identifier without regard to case.
--
-- Rolling update: only columns, a table, triggers and indexes are added; nothing
-- the previous version uses changes. The first statement bounds the wait for a
-- lock, so that the migration gives up instead of queueing behind a long
-- transaction and blocking every writer behind itself.
-- =============================================================================

SET LOCAL lock_timeout = '15s';

ALTER TABLE registration_requests ADD COLUMN IF NOT EXISTS submitted_by TEXT;

UPDATE registration_requests
   SET submitted_by = COALESCE(data->>'submittedBy', '')
 WHERE submitted_by IS NULL;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION registration_requests_fill_submitted_by()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.submitted_by IS NULL THEN
        NEW.submitted_by := COALESCE(NEW.data->>'submittedBy', '');
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_registration_requests_submitted_by ON registration_requests;
CREATE TRIGGER trg_registration_requests_submitted_by
BEFORE INSERT OR UPDATE ON registration_requests
FOR EACH ROW EXECUTE FUNCTION registration_requests_fill_submitted_by();

CREATE INDEX IF NOT EXISTS idx_req_submitted_by ON registration_requests (submitted_by);

CREATE TABLE IF NOT EXISTS wrp_identifier_index (
    entity_id TEXT NOT NULL REFERENCES wrp_entities(id) ON DELETE CASCADE,
    id_type TEXT NOT NULL,
    id_value TEXT NOT NULL,
    PRIMARY KEY (entity_id, id_type, id_value)
);

CREATE INDEX IF NOT EXISTS idx_wrp_identifier_lookup ON wrp_identifier_index (id_type, id_value);

-- The trigger runs with the rights of the account that applied the migration, so that the
-- application account only needs to read the lookup table.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_identifier_index_sync()
RETURNS TRIGGER AS $$
BEGIN
    DELETE FROM public.wrp_identifier_index WHERE entity_id = NEW.id;
    IF jsonb_typeof(NEW.data->'identifiers') = 'array' THEN
        INSERT INTO public.wrp_identifier_index (entity_id, id_type, id_value)
        SELECT DISTINCT NEW.id,
               upper(btrim(COALESCE(i->>'type', ''), E' \t\r\n\f\v')),
               upper(replace(btrim(i->>'value', E' \t\r\n\f\v'), ' ', ''))
          FROM jsonb_array_elements(NEW.data->'identifiers') AS i
         WHERE jsonb_typeof(i) = 'object'
           AND replace(btrim(COALESCE(i->>'value', ''), E' \t\r\n\f\v'), ' ', '') <> '';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_wrp_identifier_index ON wrp_entities;
CREATE TRIGGER trg_wrp_identifier_index
AFTER INSERT OR UPDATE OF data ON wrp_entities
FOR EACH ROW EXECUTE FUNCTION wrp_identifier_index_sync();

-- Fill the lookup for the organisations that exist: a no-op update fires the trigger.
UPDATE wrp_entities SET data = data;

CREATE INDEX IF NOT EXISTS idx_wrp_entities_id_c ON wrp_entities ((id COLLATE "C"));
CREATE INDEX IF NOT EXISTS idx_wrp_entities_sub_upper ON wrp_entities (upper(sub));

-- Least privilege for the application role, when it exists (see db/sql/create_registrar_app.sql).
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'registrar_app') THEN
        GRANT SELECT ON TABLE wrp_identifier_index TO registrar_app;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- =============================================================================
-- Rollback migration 00007 (allowed on localhost only)
-- =============================================================================

DROP INDEX IF EXISTS idx_wrp_entities_sub_upper;
DROP INDEX IF EXISTS idx_wrp_entities_id_c;
DROP TRIGGER IF EXISTS trg_wrp_identifier_index ON wrp_entities;
DROP FUNCTION IF EXISTS wrp_identifier_index_sync();
DROP TABLE IF EXISTS wrp_identifier_index;
DROP INDEX IF EXISTS idx_req_submitted_by;
DROP TRIGGER IF EXISTS trg_registration_requests_submitted_by ON registration_requests;
DROP FUNCTION IF EXISTS registration_requests_fill_submitted_by();
ALTER TABLE registration_requests DROP COLUMN IF EXISTS submitted_by;
