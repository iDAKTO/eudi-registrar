-- Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
-- SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

-- +goose Up
-- =============================================================================
-- Migration 00010: one definition of the comparison form of identifiers, over an explicit set of
-- characters; a fold function for names compared up to case; the references to intermediaries
-- written by the previous version; a trigger on the history of register versions.
--
-- 1. Comparison form. Migrations 8 and 9 kept whatever the locale of the database calls a letter
--    or a digit (and upper-cased with the locale's rules), which Go, with its own tables, does not
--    agree with: some 265,000 code points are written differently by the two. From this migration
--    the form is defined by the characters themselves, with no library or locale in it:
--      value  = the ASCII letters and digits of the value, ASCII letters in upper case; every
--               other character (ASCII punctuation, spaces, anything outside ASCII) is dropped
--               (model.NormalIdentifierValue);
--      type   = trimmed of the white space of unicode.IsSpace, ASCII letters in upper case, every
--               other character kept as it is (model.NormalIdentifierType).
--    A test runs every code point of Unicode through the two sides.
--    wrp_fold_identifier(text) lowers the ASCII letters only (model.FoldIdentifier): the register
--    compares an identifier with an organisation identifier up to case with it.
--
-- 2. Rows that collide. The lookup table was filled with the old keys. Two stored organisations
--    that differ only by characters outside ASCII (a Roman numeral, a combining mark) were two
--    identifiers and are now the same: the migration stops with a message that lists examples and
--    changes nothing (the whole migration is one transaction); correct or merge the organisations,
--    then run it again (docs/DB.md has the query that finds them).
--
-- 3. References to intermediaries. The previous version's PostgreSQL look-up answered to the
--    organisation identifier (sub) of an organisation as well as to its identifier; the register no
--    longer does (an identifier and an organisation identifier never designate two records). A
--    usesIntermediaries entry that is not the identifier of an organisation but is the
--    organisation identifier of exactly one is rewritten to that organisation's identifier, in
--    place (the version of the organisation does not change: the entry names the same intermediary).
--    Entries that already are identifiers, or match nothing, are left alone. The rewritten record
--    is read by the previous version too. Requests keep the copy of the organisation they were
--    filed with: a request filed before the migration that names an intermediary by its
--    organisation identifier is refused at review ("intermediary not found") and the declarant
--    files it again with the identifier.
--
-- 4. wrp_versions gets the trigger audit_log already has for UPDATE: the history of register
--    versions is written once (INSERT ... ON CONFLICT DO NOTHING) and never rewritten. DELETE is not
--    refused: the development tools and the clean-up of tests delete as the owner, and the
--    application role has no DELETE or UPDATE privilege on the table. A later migration that has to
--    correct rows of this table disables the trigger (ALTER TABLE ... DISABLE TRIGGER) for its own
--    transaction.
--
-- Rolling update: no column changes. A replica of the previous version keeps working: its
-- statements run on the new functions (its Go comparison differs from the database only for
-- characters outside ASCII, which the validator refuses in new identifiers), and it does not
-- take the lock that serialises the creation of organisations (docs/DB.md). The first statement
-- bounds the wait for a lock, so that the migration gives up instead of queueing behind a long
-- transaction.
-- =============================================================================

SET LOCAL lock_timeout = '15s';

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_normalize_identifier_value(v text)
RETURNS text AS $$
    SELECT translate(
        regexp_replace(COALESCE(v, ''), '[^abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789]', '', 'g'),
        'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
-- +goose StatementEnd

-- White space as Go's unicode.IsSpace defines it (the list of migration 9).
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_normalize_identifier_type(t text)
RETURNS text AS $$
    SELECT translate(
        btrim(COALESCE(t, ''),
            chr(9) || chr(10) || chr(11) || chr(12) || chr(13) || chr(32) || chr(133) || chr(160) || chr(5760) ||
            chr(8192) || chr(8193) || chr(8194) || chr(8195) || chr(8196) || chr(8197) || chr(8198) || chr(8199) ||
            chr(8200) || chr(8201) || chr(8202) || chr(8232) || chr(8233) || chr(8239) || chr(8287) || chr(12288)),
        'abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_fold_identifier(x text)
RETURNS text AS $$
    SELECT translate(COALESCE(x, ''), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
-- +goose StatementEnd

-- Stop, with a message, when two stored organisations are the same identifier under the new form.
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
        RAISE EXCEPTION 'migration 10: organisations of the register share an identifier under the comparison form of this version (only ASCII letters and digits count; for example: %). Correct or merge them, then run the migration again.', sample;
    END IF;
END $$;
-- +goose StatementEnd

-- Rebuild the lookup from the stored organisations: a no-op update fires the trigger.
DELETE FROM wrp_identifier_index;
UPDATE wrp_entities SET data = data;

DROP INDEX IF EXISTS idx_wrp_entities_sub_normalized;
CREATE INDEX idx_wrp_entities_sub_normalized ON wrp_entities (wrp_normalize_identifier_value(sub));

-- The creation of an organisation compares its identifier and its organisation identifier with those
-- of the others up to case (the file storage does the same).
CREATE INDEX IF NOT EXISTS idx_wrp_entities_id_folded ON wrp_entities (wrp_fold_identifier(id));
CREATE INDEX IF NOT EXISTS idx_wrp_entities_sub_folded ON wrp_entities (wrp_fold_identifier(sub));

-- References to an intermediary by its organisation identifier become references by identifier.
UPDATE wrp_entities e
   SET data = jsonb_set(e.data, '{usesIntermediaries}', fixed.arr)
  FROM (
    SELECT w.id,
           jsonb_agg(
               CASE
                   WHEN jsonb_typeof(u.val) = 'string'
                        AND NOT EXISTS (SELECT 1 FROM wrp_entities x WHERE x.id = (u.val #>> '{}'))
                        AND EXISTS (SELECT 1 FROM wrp_entities x WHERE x.sub = (u.val #>> '{}'))
                   THEN to_jsonb((SELECT x.id FROM wrp_entities x WHERE x.sub = (u.val #>> '{}') LIMIT 1))
                   ELSE u.val
               END
               ORDER BY u.ord) AS arr
      FROM wrp_entities w, jsonb_array_elements(w.data->'usesIntermediaries') WITH ORDINALITY AS u(val, ord)
     WHERE jsonb_typeof(w.data->'usesIntermediaries') = 'array'
     GROUP BY w.id
  ) fixed
 WHERE e.id = fixed.id AND e.data->'usesIntermediaries' IS DISTINCT FROM fixed.arr;

-- The history of register versions is never rewritten.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION prevent_wrp_versions_rewrite()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Forbidden: wrp_versions is the history of the register and is written once (UPDATE is not allowed).';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_prevent_wrp_versions_update ON wrp_versions;
CREATE TRIGGER trg_prevent_wrp_versions_update
BEFORE UPDATE ON wrp_versions
FOR EACH ROW EXECUTE FUNCTION prevent_wrp_versions_rewrite();

-- +goose StatementBegin
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'registrar_app') THEN
        GRANT EXECUTE ON FUNCTION wrp_normalize_identifier_value(text) TO registrar_app;
        GRANT EXECUTE ON FUNCTION wrp_normalize_identifier_type(text) TO registrar_app;
        GRANT EXECUTE ON FUNCTION wrp_fold_identifier(text) TO registrar_app;
    END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
-- =============================================================================
-- Rollback migration 00010 (allowed on localhost only): back to the functions of migration 9. The
-- references rewritten from organisation identifiers to identifiers are not put back.
-- =============================================================================

DROP TRIGGER IF EXISTS trg_prevent_wrp_versions_update ON wrp_versions;
DROP FUNCTION IF EXISTS prevent_wrp_versions_rewrite();
DROP INDEX IF EXISTS idx_wrp_entities_id_folded;
DROP INDEX IF EXISTS idx_wrp_entities_sub_folded;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_normalize_identifier_value(v text)
RETURNS text AS $$
    SELECT regexp_replace(upper(COALESCE(v, '')), '[^[:alnum:]]', '', 'g')
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION wrp_normalize_identifier_type(t text)
RETURNS text AS $$
    SELECT upper(btrim(COALESCE(t, ''),
        chr(9) || chr(10) || chr(11) || chr(12) || chr(13) || chr(32) || chr(133) || chr(160) || chr(5760) ||
        chr(8192) || chr(8193) || chr(8194) || chr(8195) || chr(8196) || chr(8197) || chr(8198) || chr(8199) ||
        chr(8200) || chr(8201) || chr(8202) || chr(8232) || chr(8233) || chr(8239) || chr(8287) || chr(12288)))
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
-- +goose StatementEnd

DROP INDEX IF EXISTS idx_wrp_entities_sub_normalized;
DELETE FROM wrp_identifier_index;
UPDATE wrp_entities SET data = data;
CREATE INDEX idx_wrp_entities_sub_normalized ON wrp_entities (wrp_normalize_identifier_value(sub));
DROP FUNCTION IF EXISTS wrp_fold_identifier(text);
