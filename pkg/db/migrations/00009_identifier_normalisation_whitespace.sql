-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Migration 00009: the normalisation of identifiers no longer removes the letter "v".
--
-- Migrations 7 and 8 trimmed the ends of a type or a value with btrim(x, E' \t\r\n\f\v'). In a
-- PostgreSQL E'' string "\v" is not a vertical tab but the letter "v": "vx12v" became "x12" (and
-- the identifier type "vat" became "at"), while the Go code (model.SharedIdentifier) compares
-- "VX12V" and "VAT". Two organisations whose identifiers differed only by that letter were seen
-- as the same, and a real duplicate could be missed. The shipped migrations are not edited:
-- this one replaces the functions.
--
-- * wrp_normalize_identifier_value(text): upper case, then everything that is not a letter or a
--   digit removed. No trimming is needed first (spaces are removed with the rest).
-- * wrp_normalize_identifier_type(text) (new): trimmed of the characters that Go's
--   strings.TrimSpace trims (written with chr(), never with an escape string), then upper case.
--   The look-up of the application uses it for the type of an identifier.
-- * the trigger function of the lookup uses both; wrp_identifier_index is rebuilt from the stored
--   organisations, and the index on the normalised organisation identifier is built again (an
--   index on an expression keeps the old results when the function changes).
--
-- Rows that now collide. The lookup was filled with the wrong keys, so two stored organisations
-- can differ in it and be the same identifier under the right normalisation (for example
-- "vx12v" and "VX12V", or the types "vat" and "VAT"). The migration stops with a message that
-- lists examples, like migration 8; correct or merge the organisations, then run it again
-- (docs/DB.md has the query).
--
-- Rows that no longer collide. Under the old normalisation the database refused the second of two
-- organisations whose identifiers differed only by that letter ("vx12v" and "x12"): that one was
-- never stored, so there is nothing to repair in the register; its declarant files the
-- registration again (the refused attempt is in the history of the requests). Pairs that are
-- already stored cannot be affected, since the lookup is unique.
--
-- The database must be encoded in UTF-8 (chr() of a code point above 127 needs it).
-- Rolling update: no column changes. A replica of the previous version keeps its own queries,
-- which still work on the new functions. The first statement bounds the wait for a lock.
-- =============================================================================

SET LOCAL lock_timeout = '15s';

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_normalize_identifier_value(v text)
RETURNS text AS $$
    SELECT regexp_replace(upper(COALESCE(v, '')), '[^[:alnum:]]', '', 'g')
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
-- +goose StatementEnd

-- White space as Go's unicode.IsSpace defines it: tab, line feed, vertical tab (11), form feed,
-- carriage return, space, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F,
-- U+205F and U+3000.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_normalize_identifier_type(t text)
RETURNS text AS $$
    SELECT upper(btrim(COALESCE(t, ''),
        chr(9) || chr(10) || chr(11) || chr(12) || chr(13) || chr(32) || chr(133) || chr(160) || chr(5760) ||
        chr(8192) || chr(8193) || chr(8194) || chr(8195) || chr(8196) || chr(8197) || chr(8198) || chr(8199) ||
        chr(8200) || chr(8201) || chr(8202) || chr(8232) || chr(8233) || chr(8239) || chr(8287) || chr(12288)))
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
-- +goose StatementEnd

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
               public.wrp_normalize_identifier_type(i->>'type'),
               public.wrp_normalize_identifier_value(i->>'value')
          FROM jsonb_array_elements(NEW.data->'identifiers') AS i
         WHERE jsonb_typeof(i) = 'object'
           AND public.wrp_normalize_identifier_value(i->>'value') <> '';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_wrp_identifier_index ON wrp_entities;
CREATE TRIGGER trg_wrp_identifier_index
AFTER INSERT OR UPDATE OF data ON wrp_entities
FOR EACH ROW EXECUTE FUNCTION wrp_identifier_index_sync();

-- Stop, with a message, when two stored organisations are the same identifier under the right
-- normalisation: the unique index would refuse the rebuild with a less helpful message.
-- +goose StatementBegin
DO $$
DECLARE
    conflicts integer;
    sample text;
BEGIN
    SELECT count(*), string_agg(t || ' ' || v, ', ' ORDER BY t, v)
      INTO conflicts, sample
      FROM (
        SELECT x.t, x.v
          FROM (
            SELECT e.id,
                   wrp_normalize_identifier_type(i->>'type') AS t,
                   wrp_normalize_identifier_value(i->>'value') AS v
              FROM wrp_entities e, jsonb_array_elements(e.data->'identifiers') AS i
             WHERE jsonb_typeof(e.data->'identifiers') = 'array' AND jsonb_typeof(i) = 'object'
          ) x
         WHERE x.v <> ''
         GROUP BY x.t, x.v
        HAVING count(DISTINCT x.id) > 1
         LIMIT 10
      ) d;
    IF conflicts > 0 THEN
        RAISE EXCEPTION 'migration 9: organisations of the register share an identifier under the corrected normalisation (for example: %). Correct or merge them, then run the migration again.', sample;
    END IF;
END $$;
-- +goose StatementEnd

-- Rebuild the lookup from the stored organisations: a no-op update fires the trigger.
DELETE FROM wrp_identifier_index;
UPDATE wrp_entities SET data = data;

DROP INDEX IF EXISTS idx_wrp_entities_sub_normalized;
CREATE INDEX idx_wrp_entities_sub_normalized ON wrp_entities (wrp_normalize_identifier_value(sub));

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'registrar_app') THEN
        GRANT EXECUTE ON FUNCTION wrp_normalize_identifier_value(text) TO registrar_app;
        GRANT EXECUTE ON FUNCTION wrp_normalize_identifier_type(text) TO registrar_app;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- =============================================================================
-- Rollback migration 00009 (allowed on localhost only): back to the functions of migration 8
-- (with the defect that the letter "v" is trimmed from the ends).
-- =============================================================================

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_normalize_identifier_value(v text)
RETURNS text AS $$
    SELECT regexp_replace(upper(btrim(COALESCE(v, ''), E' \t\r\n\f\v')), '[^[:alnum:]]', '', 'g')
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_identifier_index_sync()
RETURNS TRIGGER AS $$
BEGIN
    DELETE FROM public.wrp_identifier_index WHERE entity_id = NEW.id;
    IF jsonb_typeof(NEW.data->'identifiers') = 'array' THEN
        INSERT INTO public.wrp_identifier_index (entity_id, id_type, id_value)
        SELECT DISTINCT NEW.id,
               upper(btrim(COALESCE(i->>'type', ''), E' \t\r\n\f\v')),
               public.wrp_normalize_identifier_value(i->>'value')
          FROM jsonb_array_elements(NEW.data->'identifiers') AS i
         WHERE jsonb_typeof(i) = 'object'
           AND public.wrp_normalize_identifier_value(i->>'value') <> '';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;
-- +goose StatementEnd

DELETE FROM wrp_identifier_index;
UPDATE wrp_entities SET data = data;
DROP INDEX IF EXISTS idx_wrp_entities_sub_normalized;
CREATE INDEX idx_wrp_entities_sub_normalized ON wrp_entities (wrp_normalize_identifier_value(sub));
DROP FUNCTION IF EXISTS wrp_normalize_identifier_type(text);
