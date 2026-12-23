<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# PostgreSQL storage and stateless architecture

> **Component**: `eudi-registrar`
> **Normative framework**: Implementing Regulation (EU) 2025/848 as consolidated (Article 10), ETSI TS 119 475, ARF TS5 v1.5.

The registrar stores its state in PostgreSQL in production. File storage (`data/`) exists for local development
and tests only: it is refused in a production environment (section 10.2).

---

## 1. Technology and migrations

### 1.1 Engine and driver
- **Target engine**: PostgreSQL 15 or later.
- **Go driver**: `github.com/jackc/pgx/v5` with the `github.com/jackc/pgx/v5/pgxpool` connection pool and the
  `stdlib` adapter for compatibility with the migration tool.
- **Network security and SSL**:
  - `sslmode` defaults to `verify-full`: the server certificate and its host name are verified. Accepted modes: `verify-full`, `verify-ca` and `require`.
  - `require` encrypts but does not authenticate the server (a machine on the path receives the credentials). It must be set explicitly and is refused in production, which is every environment other than an explicit `local`, `dev`, `development` or `test` (an unset value, `prod`, `production`, `staging` and any unknown value are all production; see section 10.2).
  - `REGISTRAR_DB_SSLROOTCERT` names the CA file used to verify the server. Left empty, the system trust store is used (`system` is accepted too). A file that does not exist is refused.
  - `sslmode=disable` is refused, except when the host is exactly `localhost` or a loopback IP address (`127.0.0.1`, `::1`, ...) with `REGISTRAR_DB_ALLOW_DISABLE_SSL=true`
    (local tests on a throwaway container).
  - The connection settings come from the environment at runtime:

    | Variable | Meaning | Default |
    |---|---|---|
    | `REGISTRAR_DB_HOST` | server host (required) | |
    | `REGISTRAR_DB_PORT` | port | `5432` |
    | `REGISTRAR_DB_NAME` | database name (required) | |
    | `REGISTRAR_DB_USER` | user (required) | |
    | `REGISTRAR_DB_PASSWORD` | password | |
    | `REGISTRAR_DB_SSLMODE` | TLS mode: `verify-full`, `verify-ca` or `require` (not in production) | `verify-full` |
    | `REGISTRAR_DB_SSLROOTCERT` | CA certificate file for `verify-ca` / `verify-full` (empty: system trust store) | |
    | `REGISTRAR_DB_MAX_CONNS` / `REGISTRAR_DB_MIN_CONNS` | pool size | `25` / `5` |
    | | a port or a pool size that is set and is not a positive whole number stops the start-up with a message that names the variable | |
    | `REGISTRAR_DB_ALLOW_OWNER` | allow connecting with the owner account (used by `registrar migrate`) | `false` |

  - The password never appears in versioned files, logs or error traces.

### 1.2 Embedded SQL migrations and lifecycle
- **Tool**: `github.com/pressly/goose/v3` (native support for `embed.FS` and the `pgx/v5` driver).
- **Storage and forward-only integrity**:
  - Versioned SQL files in `pkg/db/migrations/*.sql`, embedded with `//go:embed`.
  - Integrity check: the `pkg/db/migrations/CHECKSUMS` file records the SHA-256 hash of each migration. A unit
    test (`TestVerifyMigrationChecksums`) fails if an existing migration is modified.
  - `registrar migrate down` is **refused for any host other than localhost**.
- **Execution rule**:
  - **The application never migrates at startup.**
  - At launch, the service only checks that the goose version of the database is greater than or equal to the
    version expected by the binary (`ExpectedMigrationVersion`, currently 9), using `CheckMigrationVersion()`.
    If the database is behind, the service refuses to start with an explicit message.
  - `registrar db check` prints the applied goose version and the version expected by the binary.
- **Running migrations (owner account)**:
  - Migrations are applied from the CLI:
    ```bash
    registrar migrate up
    registrar migrate status
    ```
  - These commands use the database **owner** account (distinct from the application account described in
    section 10.3).
  - `migrate up` holds a PostgreSQL session-level advisory lock (the `goose` provider with a session locker)
    for the whole run: two runs started at the same time are serialised, the second one waits (up to ten
    minutes), then finds nothing left to apply. The embedded checksums are checked before anything is applied.
  - **`migrate up` needs a direct connection to PostgreSQL, not a pooler in transaction mode** (PgBouncer in
    `transaction` mode, an RDS Proxy, a cloud "connection pooler" port). The run holds a session-level advisory
    lock and sets session parameters (`lock_timeout`), and a pooler in transaction mode hands each statement to
    another server connection: the lock is then not held, two runs can apply the same migration, and the
    session parameter is lost or refused. Point `REGISTRAR_DB_HOST` and `REGISTRAR_DB_PORT` of the migration job
    at the database itself (the application replicas may go through a pooler, which only needs ordinary
    statements; they never use session-level locks, only transaction-level advisory locks, which a pooler in
    transaction mode keeps for the duration of the transaction).
  - **Periodic renewal job and idle transactions.** The job that renews registration certificates (every six
    hours, one replica at a time, at most ten minutes per run, in its own goroutine apart from the CRL refresh)
    holds one transaction and one connection for its whole run: the claim on the job is a transaction-level
    advisory lock (`pg_try_advisory_xact_lock`). Do not set `idle_in_transaction_session_timeout` on the
    application role below the longest run (ten minutes, longer with a slow remote signer): the server would end
    the transaction, release the lock, and let two replicas run the job together. The registrar's own limit for
    its sessions (15 minutes by default, section 4.6) is above that run. The job is safe to run twice
    (each renewal is checked again under the issuance lock and the register's version check), but the duplicate
    run wastes signatures.
  - **Lock timeout.** Every connection the migration command opens waits at most 30 seconds for a lock
    (`lock_timeout`), and every migration after the sixth sets its own (`SET LOCAL lock_timeout`, checked by
    `TestMigrationsAfterTheSixthSetALockTimeout`). A migration that cannot get its lock because a replica holds a
    long transaction fails with "canceling statement due to lock timeout" instead of queueing in front of every
    writer; nothing is half applied (each migration is one transaction), and the run can be repeated. Migration 6
    takes exclusive locks on many tables in one transaction and is the one to run at a quiet time.
  - **Run the migration once per release, before the new replicas start**: a Kubernetes `Job`, or a Helm
    `pre-upgrade` hook, started with the owner credentials and the image of the new version. Do not run it in
    the start-up command of every replica. The replicas never migrate; the previous version keeps working on the
    new schema (see section 8), and a replica of the new version refuses to start until the migration is done.

| Migration | Content |
|---|---|
| `00001_initial_schema.sql` | initial schema (section 3) and the append-only trigger on `audit_log` |
| `00002_format_version.sql` | `format_version` column on the six JSONB document tables |
| `00003_shared_status_list.sql` | status list index sequence, revocation columns and a uniqueness constraint on `wrprc_tokens` |
| `00004_api_keys.sql` | `api_keys` table (hashed API keys for scripts and test clients) |
| `00005_outbox_delivery.sql` | delivery tracking in the `outbox` table (all recipients, kind of notice, WRP and history entry, attempts, next attempt), so that the mandatory notices are queued in PostgreSQL |
| `00006_widen_text_columns.sql` | the audit columns (actor, action, target, result, address) and the columns that hold an organisation identifier, an e-mail address, a display name or a file name become `TEXT`, so that no value accepted by the application is longer than its column; grants `DELETE` on `user_identities` to `registrar_app` when the role exists |
| `00007_request_owner_and_identifier_lookup.sql` | `registration_requests.submitted_by` (the account that filed the request, backfilled from the stored document and kept by a trigger when a writer leaves it empty); `wrp_identifier_index` (the identifiers of each organisation in normalised form, kept by a trigger of `wrp_entities`); indexes for paging in byte order and for the organisation identifier; `SET LOCAL lock_timeout` |
| `00008_identifier_normalisation.sql` | one normalisation of identifiers, the same in SQL and in Go **for ASCII** (section 4.3): `wrp_normalize_identifier_value()` keeps the letters and digits, in upper case; the lookup trigger uses it and `wrp_identifier_index` is rebuilt from the stored organisations; the lookup becomes **unique** on (`id_type`, `id_value`); an index on the normalised organisation identifier; `SET LOCAL lock_timeout` |
| `00009_identifier_normalisation_whitespace.sql` | corrects the normalisation of identifiers: migrations 7 and 8 trimmed with `E' \t\r\n\f\v'`, where `\v` is the letter `v` in a PostgreSQL escape string (`vx12v` became `x12`, the type `vat` became `at`). `wrp_normalize_identifier_value()` no longer trims; the new `wrp_normalize_identifier_type()` trims the characters that Go's `strings.TrimSpace` trims, written with `chr()`; the lookup trigger uses both; `wrp_identifier_index` and `idx_wrp_entities_sub_normalized` are rebuilt; stops with a message when two stored organisations are the same identifier under the corrected rule (see the paragraph on the identifier lookup in section 2) |
| `00010_identifier_forms_and_history_trigger.sql` | the comparison form of identifiers defined over an explicit ASCII set, no locale (`wrp_normalize_identifier_value()`, `wrp_normalize_identifier_type()` replaced; new `wrp_fold_identifier()` and the indexes `idx_wrp_entities_id_folded`, `idx_wrp_entities_sub_folded`); stops with a message when two stored organisations are the same identifier under it; the lookup and the index on the organisation identifier rebuilt; a `usesIntermediaries` entry that is the organisation identifier of exactly one organisation (and not an identifier) rewritten to that organisation's identifier, in place; trigger `trg_prevent_wrp_versions_update` (UPDATE of `wrp_versions` refused); `SET LOCAL lock_timeout` |

---

## 2. Repository implementation and internal format

### 2.1 The `pkg/repository.Repository` interface
All storage goes through the `Repository` interface defined in `pkg/repository/repository.go`. It covers
WRPs and their versions, registration requests, users and identities, sessions, API keys, certificates,
encrypted keys, WRPRC tokens, status lists, CRLs, attachments, the e-mail outbox and the audit log.

- `FileRepository` is used for local unit tests that do not depend on Docker, for local development, and as the
  source of the file-to-database migration tool.
  It is for development only and has limits that PostgreSQL storage does not have: `WithTx` excludes other
  transactions but does **not roll back**, so a change made before the function returns an error stays applied
  (for example an action whose audit write failed); the file names are derived from the identifiers (a character
  that is not valid in a file name, such as `:` or a space, is written as `%3A` or `%20`, so two identifiers never
  share a file), and an identifier or a serial number that holds a path separator or `..` is refused. Two organisation identifiers
  that differ only by case are refused too (they would share a file on a file system that ignores case), and the
  organisation identifier is compared without case, which is stricter than PostgreSQL (a unique column compares
  exactly; the check on the identifiers of an organisation compares without case in both storages). What file
  storage still does not do, and will not: the hash chain of the audit log is not kept (`ErrAuditChainUnavailable`);
  data written by a version before the injective file names is renamed when it is read, which cannot tell that two
  identifiers (`A:1` and `A_1`) once shared one directory of certificates, so the directory goes to the organisation
  whose document survived; the field separator of the audit hash chain (docs/AUDIT.md, section 2.2) may appear in a field, and the chain hash does not change for it.
  Use PostgreSQL for anything that is not a workstation.
- `PostgresRepository` implements the interface with parameterised SQL queries using `pgxpool.Pool`.

### 2.2 Internal format: JSONB documents
The complete `WalletRelyingParty`, `Request`, `User` and `AuditEntry` structures are stored **as they are in
`data JSONB` columns** (same fields and serialisation as the JSON files of the file storage). Only the
attributes needed for uniqueness constraints, foreign keys and search criteria (`WRPFilter`, `RequestFilter`,
`AuditFilter`) are extracted into indexed columns:

```sql
-- Example excerpt for wrp_entities:
CREATE TABLE wrp_entities (
    id TEXT PRIMARY KEY,                         -- e.g. FR-SIREN-000000018
    sub TEXT NOT NULL UNIQUE,                    -- e.g. NTRFR-000000018
    country VARCHAR(2) NOT NULL,                 -- e.g. FR
    legal_name TEXT NOT NULL,                    -- e.g. Acme Bank & Trust S.A.
    trade_name TEXT,                             -- e.g. Acme Bank
    status VARCHAR(32) NOT NULL DEFAULT 'REGISTERED', -- REGISTERED, SUSPENDED, CANCELLED
    version INTEGER NOT NULL DEFAULT 1,          -- current version, monotonic
    is_psb BOOLEAN NOT NULL DEFAULT FALSE,
    is_intermediary BOOLEAN NOT NULL DEFAULT FALSE,
    registered_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    data JSONB NOT NULL                          -- complete WalletRelyingParty document
);
```

#### Evolving the business model without a schema migration
Because the documents live in JSONB columns, new fields of the business model are serialised inside the
existing `data` columns (`wrp_entities.data`, `registration_requests.data`) and need no `ALTER TABLE` and no
extra goose migration. This is how the following are stored, for example:
- the domain names declared per service (`services[].dns_names`);
- the DNS validation state of the domains (`domain_validations`: statuses `pending`, `verified`,
  `manual_override`, TXT challenge tokens);
- the operator-modification and initiator-role flags of a request (`operator_modified`, `initiator_role`);
- the contact details of the supervisory authority (`supervisory_authority.email`,
  `supervisory_authority.phone`).

---

## 3. Relational schema

The authoritative DDL is in `pkg/db/migrations/`. Summary of the tables:

| Table | Purpose | Notable columns and constraints |
|---|---|---|
| `wrp_entities` | current state of each WRP | `status` in (`REGISTERED`, `SUSPENDED`, `CANCELLED`), `version`, `data JSONB`; GIN index on `data` |
| `wrp_versions` | immutable history of WRP versions (10-year retention) | primary key (`entity_id`, `version`), `snapshot JSONB` |
| `registration_requests` | registration and update requests | `submitted_by` is the account that filed the request (`applicant_email` holds the contact address of the declaration when there is one, so it never identifies the account); `type` in (`CREATE`, `UPDATE_IDENTITY`, `UPDATE_TRANSPARENCY`, `RENEW_WRPAC`, `SUSPEND_SELF`, `DEREGISTER`); `status` in (`DRAFT`, `SUBMITTED`, `AUTO_CHECKS`, `AUTO_REJECTED`, `UNDER_REVIEW`, `INFO_REQUIRED`, `ACCEPTED`, `APPLIED`, `REFUSED`, `ABANDONED`) |
| `wrp_identifier_index` | normalised identifiers of each organisation (type in upper case, value reduced to its letters and digits, in upper case), for the check that an identifier is not held by another organisation | maintained by a trigger of `wrp_entities`; unique index on (`id_type`, `id_value`); read-only for `registrar_app` |
| `users` | user accounts and roles | `role` in (`admin`, `operator`, `declarant`); `status` in (`invited`, `active`, `disabled`); `allowed_providers TEXT[]` |
| `user_identities` | linked federated identities | `UNIQUE (provider, iss, sub)`, `UNIQUE (user_id, provider)` |
| `sessions` | server-side sessions | `expires_at`, `last_activity_at`, `ip`, `user_agent` |
| `api_keys` | API keys (SHA-256 hash only) | `token_hash` unique, `expires_at`, `revoked_at` |
| `certificates` | X.509 certificates and chains (WRPAC and WRPRC signers) | `status` in (`VALID`, `REVOKED`, `EXPIRED`) |
| `encrypted_keys` | private keys encrypted with the KEK | AES-256-GCM through `REGISTRAR_KEK`; default algorithm `EC-P256`. A new ciphertext starts with the marker `EKB2` and is bound (as additional authenticated data) to the organisation identifier and the certificate serial, so a key copied to another row does not decrypt; a ciphertext written before that (no marker, no additional data) is still read and is not rewritten on read |
| `wrprc_tokens` | signed WRPRC tokens | `status_list_idx`, `status_list_uri`, `jwt`, `sha256`, revocation columns; `UNIQUE (status_list_uri, status_list_idx)` |
| `status_lists` | Token Status List and index allocation | `bitset BYTEA`, `current_jwt`, `etag`; sequence `status_list_idx_seq` |
| `crls` | CRLs in PEM and DER | one row per CA (`ca_id` unique), `crl_number`, `etag` |
| `attachments` | mandates and supporting documents stored as `bytea` | at most 10 MB; MIME types `application/pdf`, `image/png`, `image/jpeg` |
| `outbox` | transactional e-mail queue: one row per message and per recipient (the mandatory notices of Article 9(5) included) | `status` (`PENDING`, `SENT`, `FAILED`, `NOT_SENT`, `REFUSED`), `attempts`, `next_attempt_at`, `recipients` (a row with an empty list is delivered to `to_email`) |
| `audit_log` | audit log with a SHA-256 hash chain | `prev_hash`, `curr_hash`; `UPDATE` and `DELETE` blocked by a trigger |

The six JSONB document tables (`wrp_entities`, `wrp_versions`, `registration_requests`, `users`,
`user_identities`, `audit_log`) also carry a `format_version` column (section 8).

---

## 4. Transactions and optimistic locking

### 4.1 Optimistic locking on WRP entities
Every change to a WRP entity increments its `version` field. A write that finds a different stored version
fails with a conflict error (`repository.ErrConflict`), which protects the state against concurrent access from
several replicas.

### 4.2 Accepting a request in a single ACID transaction
Applying an accepted request (a new registration or a new intended use) runs in one SQL transaction
(`PostgresRepository.WithTx`):
1. The request row is locked (`SELECT ... FROM registration_requests WHERE id = $1 FOR UPDATE`).
2. A status list index is reserved with `SELECT nextval('status_list_idx_seq')`, so no index can be allocated
   twice.
3. The cryptographic objects are created in memory (key pair, signature of the X.509 WRPAC, JWS signature of
   the WRPRC).
4. The signed objects are inserted: `certificates` (WRPAC), `encrypted_keys` (key encrypted with the KEK),
   `wrprc_tokens` (WRPRC JWT).
5. The previous WRP version is archived in `wrp_versions` and `wrp_entities` is updated.
6. `status_lists` is updated.
7. The request is updated and the confirmation e-mail is queued in `outbox`.
8. The audit entry is appended to `audit_log` with its hash chaining.
9. `COMMIT`.

**Safety rule**: signing happens *before* the commit. No WRPRC is published or returned unless its row is
committed in the database.

### 4.3 Paging through the register, and collation
The organisations are listed in **byte order** of their identifier (`ORDER BY id COLLATE "C"`), the order of the
Go code and of file storage, whatever the collation the database was created with (an ICU or `en_US.UTF-8`
database sorts "a" before "B", byte order does not). Paging is a keyset: the next page is
`WHERE id COLLATE "C" > $cursor ... LIMIT n`, served by the index `idx_wrp_entities_id_c`, so a page never repeats
or skips an organisation, and a cursor that cannot be read is refused (`repository.ErrInvalidCursor`) instead of
restarting the listing. `ListWRPs` with no limit returns **every** matching organisation; the callers that want a
page pass a limit.

The check that an identifier is not held by another organisation (`FindOtherWRPsSharingIdentifier`, at every
submission that changes identifiers and when a request is applied) reads `wrp_identifier_index` through its
index (type in upper case, value reduced to its letters and digits in upper case, by
`wrp_normalize_identifier_value()` for both sides: `000.000.018` and `000000018` are the same identifier, as in
`model.SharedIdentifier`), plus the organisation identifier in `wrp_entities.sub` through
`idx_wrp_entities_sub_normalized`, then confirms each candidate in Go. It never reads the register page by page.
**The comparison form is defined by an explicit set of characters, the same in SQL and in Go** (since migration 10;
earlier versions kept whatever the locale of the database called a letter, which Go does not agree with: over all
code points, some 265,000 were written differently). The form of a **value** is its ASCII letters and digits, the
letters in upper case; every other character (punctuation, spaces, anything outside ASCII) is dropped
(`model.NormalIdentifierValue`; in SQL `translate()` over a list of characters, no locale). The form of a **type**
is the type trimmed of the white space of `unicode.IsSpace` with its ASCII letters in upper case, any other
character kept (`model.NormalIdentifierType`). The comparison of an identifier with an organisation identifier up
to case is `wrp_fold_identifier()` (ASCII letters in lower case, `model.FoldIdentifier`). A test
(`TestIdentifierForms_SQLAndGoAgreeOnEveryCodePoint`) runs every code point of Unicode through both sides, and the
look-up is tested on both storages with values that differ by such characters. The validator refuses, in an
identifier of an organisation (its type and its value), a character outside ASCII that is neither white space nor
punctuation (check `identifier_ascii`, blocking), so that a letter, a digit, a number or a mark that looks like
another is not accepted as part of a different identifier. A new or changed **type** is also limited, by the format check `field_format_valid`, to ASCII letters and digits with single underscores between them (`SIREN`, `TAX_NUMBER`, at most 32 characters): a type with punctuation around or inside its words (`SIREN.`, `VAT-`, `SIREN__ID`) would be another type for the register, so the same number under it would be neither found as a duplicate nor checked as a SIREN or VAT number. The comparison of types in SQL and Go is unchanged (no migration is needed). **What this does to stored organisations.** Nothing is
rewritten and nothing becomes unreadable: an organisation whose identifier holds such a character stays readable and
can be edited (the check does not apply to an identifier that the registered record already holds, unchanged;
a changed or new one is refused). Two stored organisations that differ only by such characters are now the same
identifier: migration 10 stops with a message that names examples, and nothing is changed until one of them is
corrected. Find the stored identifiers that hold a character outside ASCII (and the pairs that collide) with

```sql
SELECT e.id, i->>'type' AS id_type, i->>'value' AS id_value
  FROM wrp_entities e, jsonb_array_elements(e.data->'identifiers') i
 WHERE jsonb_typeof(e.data->'identifiers') = 'array' AND jsonb_typeof(i) = 'object'
   AND (COALESCE(i->>'type', '') || COALESCE(i->>'value', '')) ~ '[^\x01-\x7F]';
```

(a match is not an error: only a letter or digit outside ASCII is; look at the values). The type is trimmed by
`wrp_normalize_identifier_type()` of the characters that Go's `strings.TrimSpace` trims (a test compares SQL and Go
over every printable ASCII character at both ends and every such space character). The database must be encoded in
UTF-8.

Since migration 8 the lookup is **unique** on (`id_type`, `id_value`): two organisations cannot hold the same
identifier, and two declarations saved at the same instant cannot both pass (the second save fails and is reported
as `ErrDuplicateOrganisation`). The table lists the identifiers of each organisation once, so an identifier that an
organisation repeats (or shares with its own services, which are not listed) is not a conflict. Migration 8 stops,
with a message, when the register already holds two organisations that conflict; find them before the upgrade with

```sql
SELECT id_type, id_value, array_agg(DISTINCT id) AS organisations
  FROM (
        SELECT e.id,
               upper(btrim(COALESCE(i->>'type', ''), <the white-space characters of migration 9, below>)) AS id_type,
               regexp_replace(upper(COALESCE(i->>'value', '')), '[^[:alnum:]]', '', 'g') AS id_value
          FROM wrp_entities e, jsonb_array_elements(e.data->'identifiers') i
         WHERE jsonb_typeof(e.data->'identifiers') = 'array' AND jsonb_typeof(i) = 'object'
       ) x
 WHERE id_value <> ''
 GROUP BY id_type, id_value
HAVING count(DISTINCT id) > 1;
```

and correct or merge them (the query is the one of migration 8: before migration 9 the trimming is the one of
the old rule, `btrim(..., E' \t\r\n\f\v')`; the query of migration 9 is given below). Migration 8 rebuilds the lookup (a no-op update of every organisation fires the trigger,
which locks the rows until the migration commits: seconds for a few thousand organisations); it waits at most 15
seconds for a lock. A replica of the previous version keeps working on the new schema (its look-ups still run, with
the old comparison, so they find fewer duplicates until it is replaced); the new version refuses to start on a
schema older than 8.

**Migration 9 (the letter `v`).** Migrations 7 and 8 trimmed the ends of identifiers with `E' \t\r\n\f\v'`; in a
PostgreSQL escape string `\v` is the letter `v`, so `vx12v` was stored as `x12` and the type `vat` as `at`, and two
organisations whose identifiers differed only by that letter were taken for the same (the second was refused with
`409`), while a real duplicate could be missed. Migration 9 replaces the functions and the trigger (migrations that
were shipped are not edited), rebuilds `wrp_identifier_index` and the index on the normalised organisation
identifier, and **stops with a message** when two stored organisations are now the same identifier (for example
`vx12v` and `VX12V` held by two organisations): correct or merge them, then run it again. Find them beforehand with
the query above, with the trimming of the type written out in full: the characters that Go's `strings.TrimSpace`
trims, which are the 25 that migration 9 lists with `chr()`:
`chr(9), chr(10), chr(11), chr(12), chr(13), chr(32), chr(133), chr(160), chr(5760), chr(8192)` to `chr(8202)`
(eleven characters), `chr(8232), chr(8233), chr(8239), chr(8287), chr(12288)`. That is

```sql
upper(btrim(COALESCE(i->>'type', ''),
    chr(9) || chr(10) || chr(11) || chr(12) || chr(13) || chr(32) || chr(133) || chr(160) || chr(5760) ||
    chr(8192) || chr(8193) || chr(8194) || chr(8195) || chr(8196) || chr(8197) || chr(8198) || chr(8199) ||
    chr(8200) || chr(8201) || chr(8202) || chr(8232) || chr(8233) || chr(8239) || chr(8287) || chr(12288)))
```

for the type and `regexp_replace(upper(COALESCE(i->>'value', '')), '[^[:alnum:]]', '', 'g')` for the value (the value
is not trimmed: the characters that are not letters or digits are removed anyway). The opposite case needs no repair:
two organisations that the old rule took for the same identifier could not both be stored, so the one that was
refused is simply not in the register, and its declarant files it again. The role of the application needs
`EXECUTE` on `wrp_normalize_identifier_type(text)` too: `db/sql/create_registrar_app.sql` grants it (run it again
after the migration if the role was created before).

**Index of migration 7.** `idx_req_submitted_by`, `idx_wrp_identifier_lookup`, `idx_wrp_entities_id_c` and
`idx_wrp_entities_sub_upper` are built by plain `CREATE INDEX`, which blocks writes to the table while it builds
(milliseconds for a small register, noticeably longer for a large one). On a large database, build them beforehand
without blocking, then run the migration (its `IF NOT EXISTS` finds them and does nothing):

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_req_submitted_by ON registration_requests (submitted_by);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_wrp_entities_id_c ON wrp_entities ((id COLLATE "C"));
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_wrp_entities_sub_upper ON wrp_entities (upper(sub));
```

(`CREATE INDEX CONCURRENTLY` cannot run inside a transaction: run these statements one by one with `psql`, as the
owner of the tables. The lookup table is small and is built by the migration itself. Migration 8 builds the
index `idx_wrp_entities_sub_normalized` and the unique index on the lookup the same way: the function it needs is
created by the migration, so to build that index without blocking, create the function first from the migration
file, then the index with `CONCURRENTLY`.)

### 4.4 Open requests of an account
`registration_requests.submitted_by` is the account that filed a request. The limit of 20 open identity requests per
account (creations and identity changes) and the rule "one open request per account and organisation" count by that
column. `repository.SaveRequestWithinLimits` makes the checks and the insert one step under a transaction-level
advisory lock of the account, so that two replicas cannot both pass; it is held for these statements only, not
while the catalogue is called. The portal files through the same function, so the same lock and the same limits
apply to both routes.

A submission that fails the automatic checks is stored as `AUTO_REJECTED`, with its audit row, because the trail
of a refusal is useful; it is bounded: under the same lock, an account that already has 20 refused submissions
(`repository.MaxRefusedSubmissionsPerAccount`, `AUTO_REJECTED` or abandoned since) created in the last hour
(`repository.RefusedSubmissionWindow`) gets `429` and nothing is stored. A change that is applied at once
(no review) goes through `repository.SaveAppliedChangeWithinLimits`, under the lock of the account and then of the
organisation: it checks the bound on refused submissions (the changes in flight count, as each may fail) and the
bounds on changes applied without review over 24 hours, per account and per organisation
(`REGISTRAR_MAX_APPLIED_CHANGES_PER_ACCOUNT` / `_PER_ORGANISATION`, default 100 and 50), and stores the request in the
same transaction; beyond a bound nothing is stored (`429`). The uploaded file of such a change is not stored. Files
are kept for requests that an operator reviews: at most 20 open identity requests per account, at most one held
change per organisation, and the refused or abandoned submissions of the last hour (20 per account) never keep one.
`ListWRPs` fails, logs and counts (`repository.UnreadableWRPRows`) a row that cannot be scanned or decoded, or that
has a format version this binary does not read, instead of leaving the organisation out of the register: the public
list and the portal pages that show the register answer with an error. The maintenance paths ask for the listing
with `WRPFilter.SkipUnreadable`: the start-up rebuild of the status registry, the renewals, the purge of keys and
the expiry warnings skip such a row, log it, and go on, so that **one unreadable organisation does not stop the
server from starting or the others from being renewed**. `GET /healthz` then adds
`"unreadable_organisation_rows": N` (the count of the last full pass). What is lost for the skipped organisation: its
entries in the status registry are not rebuilt at start-up (positions are never lost: they come from a database
sequence and are never reused, and the revoked state comes from the database and the last published list; the
entries are restored when the organisation is next read) and it is left out of renewals, purge and warnings until
the row is readable again. The operator must repair the row (for example after a rollback of the binary that wrote a
newer format). Request identifiers are random (`repository.NewRequestID`) on both routes.
`ListRequests` does the same for the request rows (PostgreSQL): a row that cannot be scanned or decoded, or that has a
format version this binary does not read, is logged and returns an error **together with the readable requests**.
The bounds that decide on the list (the refused submissions, the changes applied without review, the rule of one open
request per organisation and account, the creation route of the API) stop with that error: one unreadable open request
stops the new filings of its account and organisation until the row is repaired, instead of letting them through
uncounted. The count of open requests that shows the bound reads the total counted by the database and is not
affected. The pages that only list requests ask for `RequestFilter.SkipUnreadable` and show a line ("N request(s)
could not be read: this page is incomplete", in the three languages) with the number of rows left out, which is the
total counted by the database minus the requests returned; the row is logged at each reading. They are the operator
queue, the page of an organisation (its held changes), the review page of a request (the origin of the current
version) and the home page of a declarant. The pages and routes that decide fail with an error instead: the filing
forms and the change of domains (`500`), the form of a change of an existing organisation (`500`), and the identifier
check of the wizard (`500`, after which the wizard goes on and the filing itself checks again). The debug page lists
the readable requests and shows the error. The discard of the file of an abandoned request skips such a row: whether it
shares the file is not known, and one broken row must not keep the files of the organisation. A request that is
written is first encoded and decoded again (`ErrUnreadableRecord` when that fails), so that the application does not
make a row that its own listing cannot read; the JSON body of a declaration is also bounded to 32 levels of nesting.
A listing of the audit log stops on a row that cannot be scanned. Not covered: the file storage (development only) skips a request or an
organisation file that cannot be decoded when it loads its directory, and a row of the audit log or of the accounts
with a format version of a newer binary is left out of its listing.

**A NUL character.** PostgreSQL cannot store the character U+0000 in a text or JSON column. The repository answers a
look-up by an identifier that holds it (`GetWRP`, `GetWRPVersion`, `GetRequest`, `LockRequest`, `LockRequestForReview`,
`GetUser`, `GetUserByEmail`, `GetUserByIdentity`) with `repository.ErrNotFound`, and a write of an organisation, a
request or an account whose record holds it (`SaveWRP`, `SaveRequest`, `SaveUser`) with `repository.ErrNULCharacter`
(both stores). **No other method checks it**: the router refuses the character in the address and in the forms, and the
JSON routes check the declaration, before a storage is reached. The JSON route, the registration form and the test API
answer `400` when `SaveRequest` returns `ErrNULCharacter` or `ErrUnreadableRecord`; other writes that take a caller's
text (the pages of the operator) are not mapped and would answer `500`. Bytes that are not valid UTF-8 are refused
with `400` by the router in the address and in the forms of a signed-in user, and by the JSON creation routes in the
body of a declaration, before it is decoded.

**Files and their worst case.** A split submission (an applied part and a part held for review) stores the upload
once: the held request points to the file of the applied one (`fileRequestId`). When the declarant abandons a held
change, its file content is emptied (the row stays, `registrar_app` has no `DELETE`). The file of a request that an
operator refuses or abandons is kept, with no time limit. A declarant account has at most 20 held changes
(`repository.MaxOpenRequestsPerAccount`; beyond it the change is refused); the two bounds on held changes (20 per
account, one per organisation) are checked and the change and its file stored in one step
(`repository.SaveHeldRequestWithinLimits`: with PostgreSQL one transaction under the locks of the account and of the
organisation), so that changes filed at the same moment cannot exceed them; when the file cannot be stored the
declarant is told and the request is not kept. The worst case per account is therefore
20 open identity requests × 10 MB plus 20 held changes × 10 MB = 400 MB, plus the files kept for refused requests.

**Identifier namespaces.** The identifier of a registration (`wrp_entities.id`, used by `GET /wrp/{identifier}`) and
the identifier of an organisation (`wrp_entities.sub`) are two spaces that never cross: a save is refused
(`ErrDuplicateOrganisation`) when the new `id` equals the `sub` of another row, or the new `sub` equals the `id` of
another row, so that `GET /wrp/{identifier}` answers for one organisation only. No migration enforces it for rows
that exist; find the collisions before a rolling update with

```sql
SELECT a.id, b.id FROM wrp_entities a JOIN wrp_entities b ON a.sub = b.id AND a.id <> b.id;
```

Since migration 10 the comparison ignores ASCII case (`wrp_fold_identifier()`; the file storage does the same), and
the check is made under a transaction advisory lock on one fixed key (`identifiers/organisations`), taken only when an
organisation is created or its organisation identifier changes: two saves at the same moment, each with a name equal
to the other's, are not both stored. A record that is already stored and is saved again with the same organisation
identifier is not checked, so pairs that the earlier, exact comparison allowed (names that differ only by case) stay
editable. `GET /wrp/{identifier}` and the look-ups of the application answer to the identifier **only**, not to the
organisation identifier (`sub`): a wallet that takes the identifier from the `organizationIdentifier` of an access
certificate and asks `/wrp/{id}` or `check-intended-use` with it now gets `404` / not registered; the register
identifier is `wrp_entities.id`. **Before upgrading**, find the `usesIntermediaries` entries that are not an identifier:

```sql
SELECT e.id, u.value AS entry, (SELECT x.id FROM wrp_entities x WHERE x.sub = u.value) AS identifier_of_that_organisation
  FROM wrp_entities e, jsonb_array_elements_text(e.data->'usesIntermediaries') AS u(value)
 WHERE jsonb_typeof(e.data->'usesIntermediaries') = 'array'
   AND NOT EXISTS (SELECT 1 FROM wrp_entities x WHERE x.id = u.value);
```

Migration 10 rewrites the entries that name exactly one organisation by its organisation identifier to its identifier;
an entry that names nothing is left (the next issuance for that organisation fails with "intermediary ... cannot be
read" until it is corrected). A request filed before the migration keeps its own copy of the organisation: one that
names an intermediary by its organisation identifier is refused at review and filed again.
**Rolling update.** The advisory locks of requests and of periodic jobs changed name in the previous release, and the
one above is new: a replica of an older version does not take it. During the overlap the cross-identifier race can
still happen between an old and a new replica, the bounds of open and held requests per account or organisation and
of applied changes can be exceeded by one racing filing, and a periodic job (renewals, expiry warnings, purge of
keys) can run on an old and a new replica at the same time (duplicate `RENEWAL_HELD` or expiry audit rows, signing
done for nothing, one of two renewals losing on the version check and settled as an orphan). The jobs are safe to
repeat; keep the overlap short. The audit chain, the CRL and the administrator locks are fixed numbers that have not
changed, so they exclude each other across versions.

**Migration 10 on a large register.** It runs as one transaction and holds its locks until it commits. Measured
on the PostgreSQL 16 test container with 20,000 organisations of about 3 KB each (this machine, not a sizing
guide): 3.1 seconds, almost all of it the rewrite of every organisation row, which fires the trigger that rebuilds
the identifier lookup (about 150 microseconds an organisation: plan for minutes on a register of a million).

- **What waits.** `UPDATE wrp_entities SET data = data` locks every organisation row until the end, and the three
  `CREATE INDEX` statements take a lock that blocks writes to `wrp_entities` (`idx_wrp_entities_sub_normalized`,
  `idx_wrp_entities_id_folded`, `idx_wrp_entities_sub_folded`); `CREATE TRIGGER` on `wrp_versions` blocks writes to
  that table until the commit. A write to an organisation, or a request that is accepted, waits for the whole run;
  reads are not blocked (checked: a `SELECT` of one organisation and a `COUNT` answered at once during the run).
  `lock_timeout` bounds the wait of the migration for a lock, not the time the others wait for it.
- **A writer at the wrong moment can make the migration fail.** With one writer updating an organisation half a
  second after the start, PostgreSQL reported `deadlock detected` and ended the migration (twice in two runs); the
  run was repeated and succeeded, nothing was half applied. Stop the writers (scale the replicas to zero, or put
  the portal in maintenance) for the run, or be ready to run it again.
- **Building two of the indexes beforehand.** The migration builds `idx_wrp_entities_id_folded` and
  `idx_wrp_entities_sub_folded` with `CREATE INDEX IF NOT EXISTS`, so an index of that name and that definition that
  already exists is kept (checked: the index kept its identity through the migration). They need
  `wrp_fold_identifier(text)`, which migration 10 creates: create it first with the statement of the migration file
  (`CREATE OR REPLACE`), then build the indexes without blocking, as the owner, one statement at a time:

  ```sql
  CREATE OR REPLACE FUNCTION wrp_fold_identifier(x text) RETURNS text AS $$
      SELECT translate(COALESCE(x, ''), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
  $$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
  CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_wrp_entities_id_folded ON wrp_entities (wrp_fold_identifier(id));
  CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_wrp_entities_sub_folded ON wrp_entities (wrp_fold_identifier(sub));
  ```

  This only takes the builds of those two indexes out of the run (on the 20,000 organisations they took about 0.1
  second: the run still took 4 seconds with them built beforehand, which is within the noise of the machine).
  **It does not shorten the migration much**, and it cannot be done for the third index:
  `idx_wrp_entities_sub_normalized` is dropped and built again by the migration, and the rewrite of the
  organisation rows and the rebuild of the lookup are not optional. Do not edit the migration (its checksum is
  checked).
- **Content changed without a new version.** The migration rewrites a `usesIntermediaries` entry that is the
  organisation identifier of an organisation to that organisation's identifier. The row changes in place: `version`
  and `updated_at` stay as they were, no row is added to `wrp_versions` and none to `audit_log` (checked: both
  counts and the version unchanged after a run that rewrote an entry). The snapshot that is archived the next time
  the organisation changes will hold the rewritten content, and the history does not show the change: this note is
  the record of it.
- **An old replica that inserts during the run.** A replica of the previous version that inserts an organisation
  after the rewrite statement has started but before the index statements leaves its row in the identifier lookup in
  the form the previous version computed. For an identifier written with ASCII letters and digits the two forms are
  the same and nothing is left; the difference concerns an identifier with a character outside ASCII that the
  previous version accepted (on the test container the two forms agreed even for a Roman numeral, so the case could
  not be reproduced there; the two queries below were checked on a row made stale on purpose). Find the
  organisations whose lookup rows are not the ones the trigger would write, as the owner, and write them again (the
  no-op update fires the trigger, and changes neither the version nor the content):

  ```sql
  SELECT e.id
    FROM wrp_entities e
   WHERE COALESCE((SELECT array_agg(x ORDER BY x)
                     FROM (SELECT DISTINCT wrp_normalize_identifier_type(i->>'type') || E'\x1f' || wrp_normalize_identifier_value(i->>'value') AS x
                             FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.data->'identifiers') = 'array' THEN e.data->'identifiers' ELSE '[]'::jsonb END) AS i
                            WHERE jsonb_typeof(i) = 'object' AND wrp_normalize_identifier_value(i->>'value') <> '') s), '{}')
         IS DISTINCT FROM
         COALESCE((SELECT array_agg(k.id_type || E'\x1f' || k.id_value ORDER BY k.id_type || E'\x1f' || k.id_value)
                     FROM wrp_identifier_index k WHERE k.entity_id = e.id), '{}')
   ORDER BY e.id;

  UPDATE wrp_entities SET data = data WHERE id = '<an identifier from the list>';
  ```

  The same applies to an organisation that a replica of the previous version wrote while it was still running
  after the migration: its lookup rows are computed by the new functions (the trigger runs in the database), so only
  the window of the run matters.

### 4.6 Session timeouts and advisory locks
Each pooled session sets `statement_timeout` (default 5 minutes), `lock_timeout` (30 seconds) and
`idle_in_transaction_session_timeout` (15 minutes) at connection time, from `REGISTRAR_DB_STATEMENT_TIMEOUT`,
`REGISTRAR_DB_LOCK_TIMEOUT` and `REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT` (a Go duration such as `90s`; `0` means no
limit; `off` sends nothing, for a pooler that refuses startup parameters or when the role carries the setting). Both
are accepted in production, since a deployer may rely on them, but they remove the bound the registrar puts on a
statement, on a wait for a lock or on an idle transaction: the server logs a warning at every start-up in production
that names each limit set to `0` or `off` (`off` leaves the bound to the limit of the role or of the server, if there
is one). The
idle limit stays above the ten-minute limit of the periodic job, which holds a transaction (and its lock) while it
works. The verification of the audit chain runs in a read-only transaction with no statement limit.

Advisory locks come in two kinds. The fixed ones (`WRPACCRL`, `WRPADMIN`, `WRPAUDIT`, as 64-bit numbers) serialise the
CRL, the administrator bootstrap and the audit chain. The derived ones (limits per account, per organisation, and the
periodic jobs) use the first 8 bytes of the SHA-256 of a namespaced name (`requests/account`, `requests/organisation`,
`job`), so that names of different kinds cannot meet and a user cannot choose a name that lands on a fixed key. During
a rolling update from a binary that used the earlier (FNV) derivation, old and new replicas do not exclude each other
on these locks: for a short time a limit per account or organisation may be exceeded by a race, and a periodic job may run
twice (it is safe to repeat). The fixed locks are unchanged.

### 4.5 Shutdown and the grace period of the platform
On SIGTERM the server stops accepting connections and waits up to 30 seconds for the requests in progress, then up
to 15 seconds for the purge of stored keys, then up to 15 seconds for the delivery of e-mail in progress, one after
the other: **60 seconds in the worst case** (a few seconds normally). The default grace period of Kubernetes is 30
seconds, after which the process is killed. Set `terminationGracePeriodSeconds` to at least 75 on the Deployment; a
kill earlier than that loses no data (the outbox and the purge resume at the next start) but cuts what is in
progress.

---

## 5. Regulatory retention: Implementing Regulation (EU) 2025/848, Article 10

### 5.1 Requirement
Article 10 of Implementing Regulation (EU) 2025/848 requires registrars to retain for 10 years the
information provided by wallet-relying parties and recorded under Annex I for the purposes of registration and
of the issuance of access and registration certificates, together with any subsequent change to that
information. Refer to the Official Journal for the authentic text.

### 5.2 How the implementation applies it
1. **No SQL `DELETE` on the tables subject to retention**:
   - The application account has no `DELETE` privilege on `wrp_entities`, `wrp_versions`,
     `registration_requests`, `certificates`, `wrprc_tokens` and `audit_log`.
   - Cancellations and withdrawals are timestamped state transitions (`status = 'CANCELLED'`).
2. **The only exception**:
   - The generated private keys kept for delivery (`encrypted_keys`) are deleted when the declarant
     downloads them (the key is read and deleted in one statement, so it is delivered once), when the key
     retention period expires (`security.keyRetentionDays`, 7 days by default, counted from the issuance of
     the certificate) and when the certificate is revoked or expired. A background job applies the last two
     rules at start-up and every hour, and records each deletion in the audit log (`WRPAC_KEY_PURGED`). The
     associated public certificates are kept for 10 years.

---

## 6. Stateless operation (no persistent volume)

### 6.1 Where file storage data goes in PostgreSQL

| File storage item | PostgreSQL destination |
|---|---|
| Mandates and attachments | table `attachments (data BYTEA, mime_type, sha256)` |
| Outbox files (e-mails) | table `outbox (to_email, subject, body_text, status)` |
| Current WRPs | table `wrp_entities (id, sub, country, data JSONB)` |
| Historical WRP versions | table `wrp_versions (entity_id, version, snapshot JSONB)` |
| Registration requests | table `registration_requests (id, status, data JSONB)` |
| User accounts | tables `users` and `user_identities` |
| WRPAC certificates and chains | table `certificates (serial_number, cert_pem, chain_pem)` |
| Encrypted private keys | table `encrypted_keys (encrypted_key BYTEA)` |
| Signed WRPRC tokens | table `wrprc_tokens (id, entity_id, jwt TEXT)` |
| Audit log lines | table `audit_log (sequence_id, action, curr_hash)` |
| Token Status List JWT and bits | table `status_lists (uri, bitset BYTEA, current_jwt TEXT)` |
| CRL files (PEM and DER) | table `crls (ca_id, crl_pem TEXT, crl_der BYTEA)` |
| Revoked access certificates (`crl/revoked_certificates.json`) | columns `status`, `revoked_at`, `revocation_reason` of `certificates`. The command does not import the file: the imported certificates are valid, and the CRL file it imports keeps the serial numbers already published on the list |

### 6.2 Serving public artefacts with an ETag
The following public endpoints are served from the stored artefacts with an `ETag` (the SHA-256 of the
content). A request whose `If-None-Match` matches gets `304 Not Modified`:
- `GET /status/wrprc.jwt`;
- `GET /crl/ca-wrpac.crl`;
- `GET /certs/ca-wrpac.crt`.

### 6.3 Running a container without state
With PostgreSQL storage the registrar keeps no registry state on its local disk, so the container can run with
a read-only root filesystem and several replicas can run side by side (rolling updates with no disk-locking
conflict). The PKI material (`REGISTRAR_CA_DIR`) is read from files that are mounted into the container.

---

## 7. File-to-database migration command (`migrate-from-files`)

The CLI imports the data stored on disk by the file storage into the PostgreSQL database:
```bash
registrar migrate-from-files --data ./data
```
It reads the connection settings from `REGISTRAR_DB_*`, and it **refuses to run unless the database host is
`localhost` or `127.0.0.1`**: run it locally and check the result before using the data anywhere else.
1. **Idempotence**: it uses `ON CONFLICT (id) DO UPDATE` or `DO NOTHING`, depending on the table.
2. **Before / after verification report**:
   - Number of WRPs and of WRP versions.
   - Number of requests.
   - Number of users by role.
   - Number of certificates and strict comparison of the SHA-256 hashes of the certificate files and of the
     tokens against the stored records.

---

## 8. Expand / contract pattern and N-1 compatibility (`format_version`)

To allow rolling updates with no downtime, schema changes follow the **expand / contract** pattern.

### 8.1 Principles
1. **Compatibility with the N-1 code**: during a rolling update, instances running version N of the binary
   coexist with instances running version N-1. The database schema must work with both at the same time,
   without errors or corruption.
2. **Forward-only, non-destructive additions (expand phase)**:
   - Every new column has a default value (`DEFAULT`) or accepts `NULL`.
   - No existing column or table is dropped or renamed in the initial phase.
   - Example: migration `00002_format_version.sql` adds the column `format_version INT NOT NULL DEFAULT 1` to the
     six JSONB document tables (`wrp_entities`, `wrp_versions`, `registration_requests`, `users`,
     `user_identities`, `audit_log`) without altering the initial migration `00001_initial_schema.sql`.
3. **JSONB documents and multiple versions**:
   - The binary defines `CurrentFormatVersion = 1` (the version written on every `INSERT` or `UPDATE`) and a
     table of versions it can read, `SupportedFormatVersions = map[int]bool{1: true}`.
   - On reading, the code checks that the document version is known to the binary. If an unknown later version
     is found, an explicit error is raised, so no corruption goes unnoticed. The row is then **unreadable** for that
     replica (section 4.4). So raising `CurrentFormatVersion` needs an expand step first: one release that **reads**
     the new version and still writes the old one, and only then a release that writes it; otherwise the replicas
     still on N-1 cannot read the rows of N during a rolling update.
4. **Snapshots are immutable (`wrp_versions`)**:
   - In line with Implementing Regulation (EU) 2025/848 (Article 10) and the evidence-retention rules, the
     relying-party snapshots in `wrp_versions` are strictly immutable.
   - Archiving queries always use `ON CONFLICT (entity_id, version) DO NOTHING`. No historical snapshot can be
     overwritten or rewritten at runtime.
5. **Contract phase (deferred)**:
   - Dropping old columns or applying stricter constraints only happens in a later version (N+1 or N+2), once
     all N-1 instances have been retired and the new state is stable.

---

## 9. Backup before any migration of a shared environment

> [!CAUTION]
> Do not run `registrar migrate up` on a shared environment (staging, acceptance or production) without a
> complete, validated and tested backup beforehand.

### 9.1 Full logical backup (`pg_dump`)
Before applying a migration from the command line:

```bash
# 1. Logical backup with the owner account (schema and data)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="/var/backups/registrar/registrar_pre_migrate_${TIMESTAMP}.dump"

pg_dump -h "${REGISTRAR_DB_HOST}" \
        -p "${REGISTRAR_DB_PORT}" \
        -U "${REGISTRAR_DB_OWNER_USER}" \
        -d "${REGISTRAR_DB_NAME}" \
        -F c -b -v \
        -f "${BACKUP_FILE}"

# 2. Check the integrity of the archive
pg_restore --list "${BACKUP_FILE}" > /dev/null
echo "Backup verified: ${BACKUP_FILE} ($(du -h "${BACKUP_FILE}" | cut -f1))"
```

### 9.2 Restoring after an incident (rollback)
If a migration fails (for example a network interruption or a concurrent lock):

```bash
# 1. Stop the new version and go back to the previous binary or image

# 2. Restore the database from the backup dump
pg_restore -h "${REGISTRAR_DB_HOST}" \
           -p "${REGISTRAR_DB_PORT}" \
           -U "${REGISTRAR_DB_OWNER_USER}" \
           -d "${REGISTRAR_DB_NAME}" \
           --clean --if-exists \
           -v "${BACKUP_FILE}"

# 3. Check consistency and the restored goose version
registrar db check
```

> [!IMPORTANT]
> Physical backup (snapshots of managed volumes, WAL archiving with WAL-G or pgBackRest) and the retention
> policy are the operator's responsibility. They must satisfy the 10-year retention requirement of section 5.

---

## 10. Network security (TLS) and least privilege

### 10.1 TLS policy
- **Accepted modes**: `require`, `verify-ca`, `verify-full`.
- **Refused modes**: `disable`, `allow`, `prefer`. Starting with one of them is refused with an explicit
  message.
- **Only exception**: `disable` is tolerated on `localhost` or `127.0.0.1` when `REGISTRAR_DB_ALLOW_DISABLE_SSL`
  is set, for automated local tests.

### 10.2 No silent fallback
- Production is the default. The environment is read from `REGISTRAR_ENV` and the generic `ENV` (REGISTRAR_ENV wins; when they
  disagree and either one says production, the registrar is production and logs a warning), then from `APP_ENV` or `env` in
  `config.yaml` when neither is set. A `config.yaml` that exists but cannot be read or parsed stops the server; a missing one does not. Only an explicit `local`, `dev`, `development` or `test` is a development environment;
  an unset or unknown value is production. In production the PostgreSQL configuration is mandatory: `REGISTRAR_DB_HOST`, `REGISTRAR_DB_NAME` and `REGISTRAR_DB_USER`
  must be set. If one is missing, the service refuses to start.
- File storage is **reserved for local development**; the service logs an explicit development warning at
  startup when it runs in that mode.

### 10.3 Separating accounts and application privileges
The script `db/sql/create_registrar_app.sql` applies least privilege between the migration (owner) account and
the runtime application role `registrar_app`.

**Order of operations**, for a new database and after each release that adds a table:

1. `registrar migrate up`, with the **owner** account: it creates the tables the script grants on. The script
   stops with an explicit error ("the schema of database ... is not migrated") when run before.
2. `db/sql/create_registrar_app.sql`, with psql as a PostgreSQL **superuser**.
3. Start the registrar with `REGISTRAR_DB_USER=registrar_app` (and its password).

The script **takes everything that depends on the deployment from psql variables**, holds no password and no
name, and stops with an error naming the variable when one is not set: `db_name` (the application database),
`owner_name` (the role that owns the schema and runs the migrations) and `app_password`.

```bash
REGISTRAR_APP_PASSWORD="$(cat /run/secrets/registrar-db-app)" \
psql -h <host> -U <superuser> \
     -v db_name=<database> -v owner_name=<owner role> \
     -f db/sql/create_registrar_app.sql
```

**The password and the list of processes.** `-v app_password=<password>` on the psql command line is readable by
every user of the machine in the list of processes (`ps`) for as long as psql runs. The script reads the password
from the environment variable `REGISTRAR_APP_PASSWORD` of psql when `app_password` is not set (`\getenv`, psql 15 or
later): an environment variable is not shown by `ps` to the other users. The command-line variable still works, and
wins when both are given. (Checked against the test container both ways: the role signs in with the password in
either case, the output of the script does not contain it, and with neither the script stops and names both.)

The password has at least 12 characters. Running the script again resets the password and the grants. It also
grants `SELECT` on `goose_db_version`, which the server reads at startup to check the schema version. For its
own session the script switches off statement logging and the repetition of the statement in error messages
(`log_statement`, `log_min_error_statement`), so that the password does not reach the server log; a server
extension that audits statements (for example `pgaudit`) has its own settings, which the operator must check.

**Start-up refusal of an over-privileged role.** Unless `REGISTRAR_DB_ALLOW_OWNER=true` (used by the migration
command and by tests), the server refuses to start when the database role it connects with is a superuser,
owns the database, the `public` schema or a table, sequence, view or function of that schema, or is a member of a
role that does (the owner of the database is a member of `pg_database_owner`, which owns the `public` schema from
PostgreSQL 15 and can drop every table, the audit log included). The check looks at the privileges, not at
a role name, so it works whatever the owner is called. Membership counts even when it is not inherited
(`NOINHERIT`, or `INHERIT FALSE` on PostgreSQL 16): such a member does not use the owner's rights by itself but can
take them with `SET ROLE`. The check cannot tell the registrar's tables from other tables of the schema: a role that
owns **any** table of `public`, even an unrelated one, is refused. The check also refuses a role that has
`CREATEROLE` or `BYPASSRLS`, or is a member of `pg_write_all_data`, `pg_write_server_files` or
`pg_execute_server_program`: such a role goes beyond the grants of the application. When
`REGISTRAR_DB_ALLOW_OWNER=true` turns the check off in a production environment, the server logs a warning at
start-up. Keep the registrar in a database of its own, and
let `registrar_app` own nothing.

**Rights beyond the grants.** A second check looks at what the role may do beyond the contract below: the
`REPLICATION` attribute, `CREATE` on the `public` schema, and `UPDATE`, `DELETE`, `TRUNCATE`, `TRIGGER` or
`REFERENCES` on `audit_log` or `wrp_versions`, whether on the table or on a single column, and whether the role holds
it itself or through a role it is a member of (a member that does not inherit can still `SET ROLE`). It also looks
for the triggers that protect the two tables: `trg_prevent_audit_tampering` and `trg_prevent_audit_truncate` on
`audit_log`, `trg_prevent_wrp_versions_update` on `wrp_versions` (migration 10); one that is missing or disabled
stops a production start-up, and the message says to run `db/sql/create_registrar_app.sql` again as the owner (it
installs the two triggers of `audit_log`; a registrar that was migrated but whose script was not run again after the
previous release lacks the truncate trigger). A trigger counts as present only when it is enabled for ordinary
sessions (`ALTER TABLE ... ENABLE REPLICA TRIGGER` leaves it enabled for replica sessions only, where it never fires
in a normal session: refused; `ENABLE ALWAYS` is accepted), when its function is the one of the schema `public` (a
function of the same name in another schema, or another function, is refused) and when it has the type of the
script (`BEFORE`, for the same statements: an `AFTER` trigger is refused). A trigger with a `WHEN` condition or an
`UPDATE OF <columns>` list is refused too: it does not fire for every change. Any rewrite rule (`CREATE RULE`) on the
two tables is refused: a rule replaces the statement before a trigger sees it. The role is also refused when it holds
`CREATE` on the database, itself or through a role it is a member of (it could make a schema named like itself, which
comes first in the default search path, with an `audit_log` of its own), and when the search path that its sessions
get (from `ALTER ROLE ... SET`, from `ALTER DATABASE ... SET` or from the connection) lists, before `public`, a schema
that exists and that the role may use, other than `pg_catalog` and `pg_temp`, or lists no `public` at all (then every
schema of the path counts as being in front of it). `pg_catalog` and `pg_temp` are searched first whatever the path says,
so naming them (`pg_catalog, public`, the usual hardening) changes nothing and is accepted; `information_schema` is not
one of them and is refused in front of `public`. The default path `"$user", public` is accepted as long as no schema is
named like the role; a schema that does not exist or that the role cannot use is not in the effective path and is
accepted. A platform that sets a `search_path` with another schema in front of `public` is therefore refused in
production (the conservative option: the check cannot tell a harmless schema from one that holds a copy of
`audit_log`); put `public` first. The check also refuses, on `audit_log` and on `wrp_versions`: **row-level security**
enabled (a policy could hide rows from the role or refuse its inserts); a **trigger that fires before the protection
triggers** (an enabled `BEFORE ... FOR EACH ROW` trigger that is not one of the three protection triggers and whose name
sorts before theirs, in byte order, which is the order in which PostgreSQL fires them: one that returns nothing stops
the protection trigger from running; a trigger that sorts after them, a disabled one and a statement trigger are
accepted); and a **table that inherits** one of them (a read of the parent includes the rows of the child, which the
protection triggers do not guard). An **event trigger** that is enabled is listed in a warning of the log at every
start-up and does not stop it: event triggers run for the data definition statements of the owner, not for the
role's, and some platforms and extensions install their own. The check also refuses a session that runs in replica
mode (`session_replication_role` other than `origin`, which the triggers do not survive), whether the setting comes
from `ALTER ROLE ... SET`, from the database, or from the connection, and, on PostgreSQL 15 and later, a role that
holds, itself or through a role it is a member of, the right to set that parameter (`GRANT SET ON PARAMETER
session_replication_role`). **Not checked:** the body of the protection functions (`prevent_audit_tampering()`, `prevent_wrp_versions_rewrite()`: they are
read by name and by schema only, so a function of the right name that does nothing is not seen), row-level security and
triggers on any other table, the contents of the tables, and a `SECURITY DEFINER` function, owned by the owner and executable by the
application role, that rewrites the protected tables: the body of a function cannot be read reliably, and a check
that refused every such function would lock out deployments that have their own. The registrar ships exactly one
(`wrp_identifier_index_sync()`, a trigger function: it cannot be called, and it writes the identifier lookup only).
List the ones the application role may call and read each of them:
`SELECT p.oid::regprocedure FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname NOT IN
('pg_catalog', 'information_schema') AND p.prosecdef AND has_function_privilege('registrar_app', p.oid, 'EXECUTE');`
(on a database made by the migrations alone, it returns the one function above). **The check runs at start-up
only**: a right granted to the role, a trigger disabled or a function replaced after the server started is not seen
until the next start, so repeat the same reading from your own monitoring if the database has other administrators.
In production the server refuses to start; elsewhere it logs a warning. The script revokes the rights and installs a statement-level trigger `trg_prevent_audit_truncate`, because
the row trigger of migration 1 does not fire on `TRUNCATE`. The trigger of `wrp_versions` refuses `UPDATE` only:
`DELETE` stays possible for the owner (the development tools and the clean-up of tests delete from it; the
application role has no `DELETE` privilege). The script runs as one transaction with a lock timeout of 10 seconds: when
a session of the application holds a lock on `audit_log` it stops, changes nothing and can be run again; run it in a
quiet period.

The least-privilege tests (`pkg/db/app_role_test.go`) run the real script and check, as `registrar_app`, that
every statement of normal operation works (each `INSERT`, `UPDATE` and `DELETE`, `SELECT ... FOR UPDATE`,
advisory lock and sequence use of the repository) and that the table-by-table privileges are exactly the
contract below: a missing grant and an unexpected one both fail the test, and so does a new table that the
contract does not mention.

1. **Audit and immutable history (WORM: write once, read many)**:
   - Tables `wrp_versions`, `audit_log`: `SELECT` and `INSERT` only. `UPDATE`, `DELETE` and `TRUNCATE` are not granted
     (a trigger refuses `TRUNCATE` of `audit_log`, even for the owner, and `UPDATE` of `wrp_versions`).
2. **Entities and register**:
   - Tables `certificates`, `wrprc_tokens`, `registration_requests`, `wrp_entities`, `status_lists`, `crls`,
     `attachments`, `users`, `api_keys`: `SELECT`, `INSERT`, `UPDATE` (no `DELETE`).
   - Table `wrp_identifier_index`: `SELECT` only; the trigger of `wrp_entities` that maintains it runs with the rights of the owner.
   - The development-only debug tools (`DeleteWRP`, `DeleteCertificate`, `PurgeEntityCascade`, `DeleteRequest`)
     delete from these tables and from `wrp_versions`: under `registrar_app` they fail with "permission
     denied", which is intended. They work with the owner account only.
3. **Tables where purging is allowed**:
   - `sessions`: purge of expired sessions.
   - `user_identities`: "invite again" removes the identity linked to an account, so that the next sign-in links
     a new one (`SELECT`, `INSERT`, `UPDATE`, `DELETE`).
   - `outbox`: the e-mail queue (the mandatory notices and their delivery status). The delivery worker deletes the rows that were sent more than `REGISTRAR_OUTBOX_RETENTION_DAYS` days ago (30 by default, 0 keeps them); the rows that were refused, failed or could not be sent (`REFUSED`, `FAILED`, `NOT_SENT`) are deleted `REGISTRAR_OUTBOX_UNDELIVERED_RETENTION_DAYS` days (90 by default, 0 keeps them) after their last attempt, except a legal notice that no operator has handled yet; pending rows are never deleted. The history entry of the WRP keeps the dates of notification.
   - `encrypted_keys`: deletion of the encrypted private key when the declarant downloads it, at the end of
     the retention period, or when its certificate is revoked or expired, so that the registrar keeps no
     client private key permanently.
4. **No generic default privileges**:
   - There is no `ALTER DEFAULT PRIVILEGES`. Each table created by a migration receives its permissions
     explicitly.
5. **Trigger on `audit_log`**: a trigger rejects any `UPDATE` or `DELETE`, even if a privilege were granted by
   mistake. Detecting tampering reliably relies on the SHA-256 hash chain, verified with
   `registrar audit verify`.
