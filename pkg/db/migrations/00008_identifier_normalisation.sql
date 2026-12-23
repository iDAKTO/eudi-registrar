-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Migration 00008: one normalisation of identifiers, the same in SQL and in Go.
--
-- Two identifiers are the same when their types are equal in upper case and their values are
-- equal once reduced to their letters and digits, in upper case (model.SharedIdentifier).
-- Migration 7 removed spaces only, so "000.000.018" and "000000018" did not meet in the database.
--
-- * wrp_normalize_identifier_value(text) is the normalisation of a value (upper case first, then
--   everything that is not a letter or a digit removed, in that order like the Go code). For
--   letters outside ASCII, the classes of characters come from the locale of the database.
-- * the lookup trigger fills wrp_identifier_index with it, and the table is rebuilt from the
--   stored organisations.
-- * wrp_identifier_index becomes unique on (id_type, id_value): two organisations cannot hold
--   the same identifier, whatever the punctuation, even when two declarations are saved at the
--   same instant (the workflow check alone cannot close that race). The identifiers of one
--   organisation are listed once per organisation, so an identifier shared by an organisation
--   and its own services is not affected: only identifiers of different organisations conflict.
--   The migration stops with an explanatory message when the register already holds two
--   organisations that conflict; correct them, then run it again (docs/DB.md).
-- * an index on the normalised organisation identifier (wrp_entities.sub).
--
-- Rolling update: no column changes. Replicas of the previous version keep working on the new
-- schema: their look-ups still run (with the old, weaker comparison, so they find fewer
-- duplicates than this version until they are replaced), and a conflicting save is refused by
-- the database like any other duplicate. The first statement bounds the wait for a lock, so
-- that the migration gives up instead of queueing behind a long transaction. The rebuild
-- rewrites the lookup table and fires the trigger once per organisation (a no-op update of
-- each row, which locks the rows until the migration commits): for a register of a few
-- thousand organisations this is a matter of seconds.
-- =============================================================================

SET LOCAL lock_timeout = '15s';

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_normalize_identifier_value(v text)
RETURNS text AS $$
    SELECT regexp_replace(upper(btrim(COALESCE(v, ''), E' \t\r\n\f\v')), '[^[:alnum:]]', '', 'g')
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

-- Rebuild the lookup from the stored organisations: a no-op update fires the trigger.
DELETE FROM wrp_identifier_index;
UPDATE wrp_entities SET data = data;

-- +goose StatementBegin
DO $$
DECLARE
    conflicts integer;
    sample text;
BEGIN
    SELECT count(*), string_agg(t || ' ' || v, ', ' ORDER BY t, v)
      INTO conflicts, sample
      FROM (
        SELECT id_type AS t, id_value AS v
          FROM wrp_identifier_index
         GROUP BY id_type, id_value
        HAVING count(*) > 1
         LIMIT 10
      ) d;
    IF conflicts > 0 THEN
        RAISE EXCEPTION 'migration 8: organisations of the register share an identifier once punctuation and case are ignored (for example: %). Correct or merge them, then run the migration again.', sample;
    END IF;
END $$;
-- +goose StatementEnd

DROP INDEX IF EXISTS idx_wrp_identifier_lookup;
CREATE UNIQUE INDEX IF NOT EXISTS uq_wrp_identifier_index ON wrp_identifier_index (id_type, id_value);

CREATE INDEX IF NOT EXISTS idx_wrp_entities_sub_normalized ON wrp_entities (wrp_normalize_identifier_value(sub));

-- The application role only reads the lookup table (see db/sql/create_registrar_app.sql); it
-- calls the function in its queries.
-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'registrar_app') THEN
        GRANT EXECUTE ON FUNCTION wrp_normalize_identifier_value(text) TO registrar_app;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- =============================================================================
-- Rollback migration 00008 (allowed on localhost only): back to the comparison of migration 7.
-- =============================================================================

DROP INDEX IF EXISTS idx_wrp_entities_sub_normalized;
DROP INDEX IF EXISTS uq_wrp_identifier_index;
CREATE INDEX IF NOT EXISTS idx_wrp_identifier_lookup ON wrp_identifier_index (id_type, id_value);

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

DELETE FROM wrp_identifier_index;
UPDATE wrp_entities SET data = data;
DROP FUNCTION IF EXISTS wrp_normalize_identifier_value(text);
