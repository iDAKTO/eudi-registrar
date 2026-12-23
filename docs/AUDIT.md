<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# Tamper-Evident Audit Trail

> **Component**: `eudi-registrar`  
> **Normative framework**: Implementing Regulation (EU) 2025/848 (Art. 10), ETSI TS 119 475, eIDAS 2.0 (traceability).

---

## 1. Guiding Principles and Tamper Evidence

### 1.1 Objectives of the Audit Trail
The registrar's audit trail is a record of the administrative, cryptographic and life-cycle operations on Relying Parties. What it gives:
1. **A record of sensitive actions**: each one is recorded with its authentication context and a unique request identifier. The record is as complete as the code that writes it: an action that no code path records is not in it.
2. **Tamper evidence**: each record is sealed with a SHA-256 hash chained to the previous record. A change, an insertion or a deletion in the middle of the table that does not recompute the whole chain after it is detected when the verification (section 4) is run. Nothing detects it before that: the chain is checked when someone runs the command, not at each write.
3. **No secrets**: no password, client secret, access token or private key is written to the logs or to the audit details.

What it does not give. The chain has no key and no anchor outside the table: whoever can write to the table can compute the chain again after a change, and the verification then passes. A deletion of the last records leaves no trace, because nothing records how long the chain should be. So it is not a proof against the operator of the database, and it does not by itself give non-repudiation of an action to the person who took it. A deployer who needs that adds what the software does not: a regular export of the table to storage that the database administrator cannot write, and an external anchor of the last hash (a signed time stamp, or a copy held by a third party), kept so that the verification can be compared with it.

### 1.2 SQL Privilege Segregation (Append-Only)
The `audit_log` table is protected against any modification or deletion at SQL level:
```sql
-- Creation of the restricted application role
CREATE ROLE registrar_app WITH LOGIN PASSWORD '<from the secret store>';

-- Minimal rights on audit_log: INSERT and SELECT only
REVOKE ALL ON audit_log FROM registrar_app;
GRANT SELECT, INSERT ON audit_log TO registrar_app;
GRANT USAGE, SELECT ON SEQUENCE audit_log_sequence_id_seq TO registrar_app;

-- Explicit prohibition of any destructive operation
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM registrar_app;
```
(The complete role script is `db/sql/create_registrar_app.sql`; it takes the password from the environment variable `REGISTRAR_APP_PASSWORD` of psql, or from the psql variable `app_password`, see `DB.md` section 10.3.)

*Note on database roles*:
Where the database user does not have the `CREATEROLE` privilege, the access policy and the protection against modification are obtained either:
1. by creating the restricted role through the PostgreSQL cluster DBA;
2. by an SQL trigger that forbids any `UPDATE` or `DELETE` on `audit_log`, even for the table owner (installed by migration `00001_initial_schema.sql`):
```sql
CREATE OR REPLACE FUNCTION prevent_audit_tampering()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Forbidden: audit_log is strictly append-only (no UPDATE, no DELETE).';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_prevent_audit_tampering
BEFORE UPDATE OR DELETE ON audit_log
FOR EACH ROW EXECUTE FUNCTION prevent_audit_tampering();
```

The script of the role also installs a second trigger, `trg_prevent_audit_truncate` (`BEFORE TRUNCATE ON audit_log`,
statement level), because a row trigger does not fire on `TRUNCATE`; the role has no `TRUNCATE` grant either. The
trigger on `TRUNCATE` is part of `db/sql/create_registrar_app.sql`, not of a migration. At start-up, the server in
production refuses a role that has `UPDATE`, `DELETE` or `TRUNCATE` on `audit_log` or `wrp_versions` (`DB.md`
section 10.3).

The trigger protects against accidental queries. Reliable detection of tampering rests on the cryptographic chain (section 2) and on the verification tool (section 4).

---

## 2. Data Model and Cryptographic Chaining

### 2.1 DDL of the `audit_log` Table

```sql
CREATE TABLE audit_log (
    sequence_id BIGSERIAL PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    
    -- Actor of the action
    actor_provider TEXT,           -- "entraid", "keycloak", "google", "mock", "system"
    actor_iss TEXT,                -- OIDC issuer
    actor_sub TEXT,                -- OIDC subject ID
    actor_account_id TEXT,         -- ID of the internal users account
    actor_role TEXT NOT NULL,      -- admin, operator, declarant, anonymous, system
    
    -- Technical context and network traceability
    ip TEXT NOT NULL,              -- Client IP address (IPv4 or IPv6)
    user_agent TEXT NOT NULL,      -- User-Agent of the browser or API client
    request_id TEXT NOT NULL,      -- Correlation ID (X-Request-ID)
    
    -- Action and target
    action TEXT NOT NULL,          -- Normalised identifier of the action
    target_type TEXT NOT NULL,     -- WRP, REQUEST, USER, CERTIFICATE, AUTHENTICATION, ...
    target_id TEXT NOT NULL,       -- Identifier of the object concerned
    result TEXT NOT NULL,          -- SUCCESS, FAILURE, REJECTED, DENIED
    
    -- Functional metadata (never any secret)
    details JSONB,
    
    -- Cryptographic chaining
    prev_hash VARCHAR(64) NOT NULL,    -- SHA-256 of the previous block (64 '0' for the first block)
    curr_hash VARCHAR(64) NOT NULL     -- SHA-256 of the current block
);

CREATE INDEX idx_audit_time ON audit_log (timestamp DESC);
CREATE INDEX idx_audit_action ON audit_log (action);
CREATE INDEX idx_audit_target ON audit_log (target_type, target_id);
CREATE INDEX idx_audit_actor ON audit_log (actor_account_id);
```

Migration `00002_format_version.sql` adds a `format_version` column (integer, default 1) that identifies the storage format of each row. Migration `00006_widen_text_columns.sql` turned the narrow `VARCHAR` columns of the actor, the action and the target into `TEXT`: the bound of every free-text value is the one the application applies before writing (256 characters, `sanitizeAuditEntry`), so that no audit write can fail because a value is longer than its column. The hash chain is computed from the values, not from the column types: chains written before the migration still verify.

The `ip` column holds the address of the connection. The `X-Forwarded-For` header is written by whoever sends the request, so it is read only when the connection comes from a loopback or private address (a reverse proxy in front of the registrar), and then only the value that the trusted proxy appended (every line of the header is joined first; the value counted from the right is chosen by `REGISTRAR_TRUSTED_PROXY_HOPS`). With several proxies in a row, the recorded address is the one the outermost trusted proxy saw.

### 2.2 Hash Chaining Algorithm (Merkle Block Chain)

1. **Genesis block**:
   for the very first record, `prev_hash = "0000000000000000000000000000000000000000000000000000000000000000"`.
2. **Computation of `curr_hash`**:
   the current hash is computed canonically by concatenating the following fields, separated by the `|` delimiter (`sequence_id` is not part of the hash):
   ```go
   payload := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
       ts.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z"),
       actorProvider,
       actorAccountID,
       actorRole,
       ip,
       requestID,
       action,
       targetType,
       targetID,
       result,
       canonicalJSON(details), // compact JSON, "{}" when empty
       prevHash,
   )
   h := sha256.Sum256([]byte(payload))
   currHash := hex.EncodeToString(h[:])
   ```
3. **Sequence locking**:
   when inserting inside an SQL transaction, the writer first takes a transaction-level advisory lock, then reads the head of the chain with a plain `SELECT`:
   ```sql
   SELECT pg_advisory_xact_lock(<audit chain key>);   -- released at COMMIT or ROLLBACK
   SELECT curr_hash FROM audit_log ORDER BY sequence_id DESC LIMIT 1;
   ```
   Writers are serialised, so two replicas never chain to the same previous block. The lock key (`auditChainAdvisoryLockKey`, ASCII `WRPAUDIT`) differs from the CRL lock key. An advisory lock needs no privilege beyond the `SELECT` and `INSERT` granted to `registrar_app`; `SELECT ... FOR UPDATE` would need `UPDATE`, which the role must not have (append-only). The integration test `TestIntegration_RegistrarApp_LeastPrivileges` writes through `LogAudit` as `registrar_app`, including from concurrent goroutines, and verifies the chain.

The chain exists only with PostgreSQL storage. The file-based storage used for development and tests does not chain its entries (see section 4).

---

## 3. Recorded Events

**What is not recorded.** The audit log is append-only and cannot be pruned, so an anonymous caller must not be able
to fill it. Failures that happen before an identity is established (a callback with an error, a wrong or replayed
state, a rejected token) are written to the application log only, at a bounded rate: a valid sign-in state is no
sign of a real user, because anyone can start a sign-in and obtain a genuine flow cookie. A sign-in refused because
the identity has no account (unknown or missing address) is also logged only, and counted in the hourly summary
row `OIDC_SIGNIN_REFUSED_SUMMARY`, so that a burst is visible to the administrators in the audit log without one
row per attempt. Events tied to an account keep their row, within the bound described in the table.

Each action produces a systematic audit record. The `action` values below are the ones the code writes today; the list is not exhaustive for test and debug tooling (`TEST_API_*`, `DEBUG_*`).

| Category | Action (`action`) | Notes |
|---|---|---|
| **Authentication** (`target_type` `AUTHENTICATION`) | `USER_LOGIN_SUCCESS`, `USER_LOGOUT`, `USER_IDENTITY_LINKED` | Successful sign-in, sign-out, OIDC identity enrolment (`provider`, details) |
| | `OIDC_SIGNIN_REFUSED_SUMMARY` | One row per hour (result `DENIED`) when sign-ins were refused: the number of refusals by reason in the window (`window_start`, `window_end`, one detail per reason). Every class of refusal of the callback is counted: `OIDC_CALLBACK_WITHOUT_FLOW`, `OIDC_FLOW_REJECTED`, `OIDC_FLOW_REPLAYED`, `OIDC_AUTH_ERROR_RETURNED`, `OIDC_MIXUP_ATTACK_DETECTED`, `OIDC_CODE_MISSING`, `OIDC_TOKEN_EXCHANGE_FAILED`, `OIDC_ID_TOKEN_REJECTED`, `OIDC_UNKNOWN_PROVIDER`, `OIDC_ENROLMENT_MISSING_EMAIL`, `UNKNOWN_ACCOUNT_LOGIN_REJECTED` and the five reasons tied to an account. For these five it also keeps a bounded sample (at most 5 per reason) of the distinct attempts, as `sample_<reason>_<n>` details of the form `account=… sub=… email=… ip=…`. The counts of a window are lost if the process stops before the row is written; a failed write is logged with the counts |
| | `LOGIN_DISABLED_ACCOUNT_REJECTED`, `LOGIN_UNAUTHORIZED_PROVIDER_REJECTED`, `LOGIN_ACCOUNT_NOT_ACTIVE_REJECTED`, `DUPLICATE_PROVIDER_LINK_REJECTED`, `IDENTITY_LINK_NOT_INVITED_REJECTED` | Sign-in refused for an account that exists (result `DENIED`). At most one row per account and reason every 10 minutes; the refusals left out are counted in `suppressed_since_last_row` of the next row, with a bounded sample of their distinct attempts (`suppressed_sample_<n>`), and in the summary row |
| **Account management** | `ADMIN_BOOTSTRAP_CREATE`, `ADMIN_BOOTSTRAP_UPDATE` | First administrator |
| | `ACCOUNT_INVITE`, `ACCOUNT_UPDATE`, `ACCOUNT_DEACTIVATE`, `ACCOUNT_REACTIVATE` | Invitation, role change, deactivation, reactivation. A deactivation of a disabled account and a reactivation of an account that is not disabled are refused and write no row |
| | `USER_ASSIGN_WRP` | WRP identifiers attached to a declarant |
| | `ACCOUNT_REINVITE` | A new invitation for an account that never signed in or was disabled (`email`, `prev_role`, `new_role`, `prev_status`); written with the invitation message, in one transaction |
| | `API_KEY_CREATED`, `API_KEY_REVOKED` | API keys |
| **Requests** | `CREATE_WRP_REQUEST_SUBMITTED`, `REQUEST_ABANDON`, `REQUEST_AUTO_REJECTED` | Submission, abandonment (by the declarant or by an operator, with a reason), automatic rejection. For `POST /wrp`, `otherOpenRequests` counts the open requests of other accounts for the same identifier |
| | `REQUEST_MANDATE_DOWNLOADED` | A power of attorney file was downloaded, through `GET /api/requests/{id}/mandate` or through the operator page of the portal (`/operator/requests/{id}/mandate`; the review page does not load an image by itself, the operator opens it); without the row the document is not sent. The generated statement shown when there is no file is not personal data and leaves no row |
| | `REQUEST_ACCEPTED`, `REQUEST_REFUSED` | Decision of an operator on a request through the API (`POST /api/requests/{id}/decision`): the action name is `REQUEST_` followed by the outcome, so `REQUEST_ACCEPTED` or `REQUEST_REFUSED` (details `outcome`, `reason`, `wrp`). `REQUEST_ACCEPTED` is written after the accepted request was applied; if its row cannot be written the caller is told (HTTP 500) and the failure is logged. The portal writes `REQUEST_REFUSED` (below) and `APPLY_REQUEST` for its decisions. The other `REQUEST_*` actions are listed in the rows below |
| | `REQUEST_REFUSED`, `REQUEST_INFO_REQUESTED` | Refusal, and request for a supplement, by an operator in the portal (the refusal carries the same action and details as through the API); written in the transaction of the decision |
| | `REQUEST_INFO_PROVIDED` | The declarant's answer to a request for a supplement |
| | `REQUEST_ASSIGNED`, `REQUEST_TAKEN_IN_REVIEW` | Assignment of a request to an operator; a request stored as `SUBMITTED` moved to review |
| | `REQUEST_HELD_FOR_REVIEW` | Written by the system (`actor` `system`) when a change that would otherwise apply without review is kept for an operator: `reason` is the cause (for example a certificate that would change while an operator measure is in force, or the limit on reissued certificates), with `wrp_id` and `submittedBy` |
| | `REQUEST_REBASED` | A held request was brought up to date with the stored organisation before the decision (`wrp`, `fromVersion`, `toVersion`) |
| | `APPLY_REQUEST` | Accepted request applied to the register. When an operator confirmed certificates that change while an operator measure is in force, `details` carry `measureConfirmedBy` and `measureConfirmedUses` |
| **WRP life cycle** | `WRP_SUSPENDED`, `WRP_RESUMED`, `WRP_CANCELLED` | Suspension, lifting of a suspension, cancellation, whatever the route (the organisation itself, an operator, the administration tool). `details` carry `from_status`, `to_status`, `origin`, `reason` and, for a decision of a supervisory body, `control_ref`, and for a decision that an operator records as asked by the organisation, `organisation_request_ref`. The row of a success is written in the transaction that saves the status, the history entry and the notices. A step that fails writes a row with result `FAILURE` and the details `step` (`certificates` or `status`), `error` and `state` (what was left) |
| | `CERTIFICATE_HOLD_LIFTED` | An operator or an administrator lifted the measure on a certificate (`role` is the real role of the account). Details: `wrpId`, `type`, `reason`, `contentDigest` (the digest of the content the operator was shown and approved, registration certificates), `issuedCertificateIds` (the registration certificates the lift issued) and `issuedAccessCertificate` (the serial, when the lift of a measure on an access certificate issued a new one). It is written in the same transaction as the certificate, so there is no such row for a lift that issued nothing and was refused. The row `ISSUE_AFTER_HOLD_LIFTED` of the same transaction carries the same role and digest |
| | `RESUME_WRP_NEW_CERTIFICATES` | Resumption after a suspension, new certificates issued |
| | `DNS_NAMES_CHANGED`, `DOMAINS_DNS_VERIFIED`, `DOMAIN_VALIDATION_OVERRIDE` | Domain names of a WRP |
| **Legal notices** (Article 9(5)) | `LEGAL_NOTICE_SENT`, `LEGAL_NOTICE_REFUSED`, `LEGAL_NOTICE_NOT_SENT` | Written by the system (`actor` `system`; `target_type` `WRP`, `target_id` the organisation) when a legal notice is accepted by the mail server, refused for good, or has no valid recipient, in the same transaction as the state change in the queue with PostgreSQL storage. Details: `organisation`, `category` (`legal_art9_5_wrp`, `legal_art9_5_wrpac_provider`, `legal_art9_5_wrprc_provider`), `recipient` (the address), `message_id` (the `Message-ID` header), `notice_id` (the queue entry), `status`, `at` (UTC), `attempts`, `error` (the answer of the mail server, when there is one). Never the text of the message. They remain after the queue purges the sent notices |
| | `ACCOUNT_INVITATION_NOT_SENT` | Written by the system (`actor` `system`; `target_type` `account`, `target_id` the account) when an account invitation was refused for good, failed or had no valid recipient: the person was not told. Details: `notice_id`, `recipient`, `status`, `error`, `attempts`, `at`. An administrator can invite the account again (the log line `[OUTBOX-INVITATION-LOST]` carries the same data) |
| | `LEGAL_NOTICE_RESENT`, `LEGAL_NOTICE_ACKNOWLEDGED` | Operator actions on an undelivered legal notice (`target_type` `NOTICE`, `target_id` the queue entry): "send again" (details `new_notice_ids`, `new_recipients` and, when a contact address was not valid and was left out, `skipped_recipients`) and "acknowledge" (detail `reason`, mandatory). Both carry `organisation`, `category`, `recipient`, `status` and `last_error` of the notice. The alert of the operator's queue reads these rows to know which notices were handled |
| **Certificates and PKI** | `REVOKE_ALL_CERTIFICATES`, `REVOKE_SINGLE_CERTIFICATE` | Revocation of certificates |
| | `WRPAC_KEY_EXPORT_STARTED` | Written before the private key is taken: when this row cannot be written the download is refused and the key stays stored. The rows of one download (started, failed, delivered, consumed without confirmation) share the detail `correlation_id`, which also has a column in the CSV export of the audit log |
| | `WRPAC_KEY_DELIVERED_AND_PURGED` | Private key written to the client's connection once, then purged from the server |
| | `WRPAC_KEY_CONSUMED_NOT_CONFIRMED`, `WRPAC_KEY_EXPORT_FAILED` | Result `FAILURE`. The first: the key was taken and purged but the write to the client failed (connection dropped): the key cannot be shown again, no date of delivery is stored and the holder has to ask for a new certificate (detail `error`). The second: the key could not be taken (already downloaded or purged, or a storage error; detail `reason`) |
| | `WRPAC_KEY_PURGED` | Private key deleted by the background job without having been downloaded; `reason` is `retention_period_elapsed` or `certificate_no_longer_valid` |
| | `ACCESS_CERTIFICATE_EXPIRING`, `ACCESS_CERTIFICATE_EXPIRED` | Written by the periodic job (`actor` `system`; `target_type` `WRP`), once for each access certificate and state, when the access certificate of a registered organisation is inside the renewal window or past its end (`serial`, `expiresAt`). No message is sent to the holder: the row and a `WARN` log line are the alert |
| | `RENEWAL_BLOCKED` | Written by the periodic job (`actor` `system`; `target_type` `WRP`), once for each access certificate and reason, when the registration certificates of a registered organisation are due and no access certificate can sign the new ones: `reason` is `no_valid_access_certificate` or `does_not_name_organisation` (the subject does not carry the identifier of the record), `serial` the access certificate (empty when there is none). Nothing is issued in the background; a `WARN` line is written at each run and the operator page of the organisation says so |
| | `REQUEST_NOT_APPLIED` | Result `FAILURE`. Written by the system when a change that would apply without review cannot be signed under the access certificate of the organisation, which does not carry the identifier of its record: the change is not stored as a refused submission (`error`, `requestId`, `account`) |
| | `ORPHAN_CERTIFICATE` | Result `FAILURE`. A certificate was signed and could not be recorded (`type`, `id`, `detail`, `outcome`): `outcome` says whether it was revoked at once (in the status list, or on the CRL) or was not, in which case it has to be revoked by hand (at the signer for an access certificate signed remotely) |
| **Audit log** | `AUDIT_LOG_EXPORTED` | An administrator exported the audit log (`format`, `filters`, `rows`), written before the file is sent |
| **Administration tool** (`/admin/debug`, never in production) | `DEBUG_STATUS_CHANGE`, `DEBUG_PURGE_ENTITY`, `DEBUG_PURGE_CERTIFICATE`, `DEBUG_PURGE_REQUEST` | Status forced, organisation, certificate or request deleted by an administrator through the debug page |

### 3.1 Personal data in the audit log: a point for the deployer

The audit rows of the legal notices (`LEGAL_NOTICE_SENT`, `LEGAL_NOTICE_REFUSED`, `LEGAL_NOTICE_NOT_SENT`), of the operator actions on them and of the account invitations (`ACCOUNT_INVITATION_NOT_SENT`) hold **recipient addresses** (the contact addresses of an organisation and of its legal representative, the addresses of the certificate providers, the address of an invited person). The audit log is append-only and kept **with no time limit**: the registrar does not delete or shorten these rows, which is what makes the proof of notification last, and it is a choice that the retention period of the queue (see `NOTIFICATIONS.md`) does not change: the queue loses the text and the addresses of a message when it is purged, the audit rows keep the address. The deployer, as controller of the personal data, decides whether that retention is compatible with its own data-protection policy and its legal basis (the obligation of Article 9(5) notification and of keeping the evidence), says so in its record of processing activities and in the information given to the persons concerned, and settles the question of requests for erasure of such an address (the chain of hashes forbids editing a row: the answer is a decision of the deployer, not a function of the registrar).

The personal-data page (`/personal-data`) says the same: the audit log and the registration files are never deleted by the software and have no time limit, and the periods of the private-key purge (`security.keyRetentionDays`) and of the notice queue (`REGISTRAR_OUTBOX_RETENTION_DAYS`, `REGISTRAR_OUTBOX_UNDELIVERED_RETENTION_DAYS`) are read from their settings, so that the page cannot say another period than the one in force (`0` is shown as no time limit). It also lists the accounts (never deleted by the software), the sessions (their durations are those of `session.ttlMinutes` and `session.idleTimeoutMinutes`) and the uploaded powers of attorney and supporting documents (kept without time limit; the content is deleted only when a declarant abandons a request that nobody reviewed), and gives the contact for the rights of the persons concerned from `REGISTRAR_RIGHTS_CONTACT`. The page is a template for the deployer's own information to the persons concerned: replace its legal wording with yours.

---

## 4. Integrity Verification Tool (`registrar audit verify`)

### 4.1 How the Command Works
The command-line tool walks the audit chain from the genesis block to the last record. It connects to PostgreSQL with the usual `REGISTRAR_DB_*` environment variables:
```bash
registrar audit verify
```
1. **Checks performed on each block `i`** (in `sequence_id` order):
   - For the first block: `prev_hash` must be the zero block (`0000...`).
   - For the following blocks: `prev_hash(i) == curr_hash(i-1)`.
   - The SHA-256 hash of the content of row `i` is recomputed: `recomputed_hash == curr_hash(i)`.
2. **Verification report**:
   - If the chain is intact, the tool prints an `[OK]` line with the number of records verified and exits with code 0.
   - If the chain is corrupted or altered, the tool prints a security alert with the `sequence_id` where the chain breaks, the expected hash and the recorded hash, and exits with code 2.
   - With file-based storage, no verification is possible (entries are not chained): the tool says so and exits with code 3. PostgreSQL storage is required.

---

## 5. "Audit Log" Administration Page

The page is served at `GET /admin/audit` and the export at `POST /admin/audit/export` (a form with the CSRF token and the active filters; a link or a `GET` downloads nothing and writes no row).

### 5.1 Access Rights
- `admin`: full consultation, filtering and export of the data.
- `operator`: read-only consultation, with no export of system data.
- `declarant`: access refused.

### 5.2 Page Elements
1. **Search filters** (exact match):
   - action identifier (`action`);
   - target type (`target_type`);
   - target identifier (`target_id`);
   - result (`result`: `SUCCESS`, `FAILURE`, `DENIED`).
2. **Integrity indicator**:
   - verifying the chain reads every record, so the page does not do it on each view. The page header shows the result of the last verification with its time: intact (with the number of records verified), broken (with the error), not verified yet (since the server started), or unavailable (file-based storage). The **Verify the chain now** button (`POST /admin/audit/verify`, administrators and operators, CSRF token) runs a verification; verifications are serialised, and a request within 30 seconds of the last one gets its result.
3. **Event table**:
   - the most recent 100 events matching the filters, with date, actor, action, target, result and client IP.
4. **Data exports**:
   - `format=csv` (default) and `format=json` export up to the 5,000 most recent events matching the active filters, for reports to supervisory authorities. When more events match, the export is cut and says so: the response header `X-Audit-Export-Truncated: true` (and `X-Audit-Export-Rows`), a file name that carries `partial`, a last CSV line `#truncated` whose `details` cell is `{"truncated":true,...}` (in the JSON export, a last element `{"truncated":true,"rows":...,"note":...}` of the list), and the detail `truncated` of the `AUDIT_LOG_EXPORTED` row; narrow the filters to reach older rows. An export with no matching row is an empty list (`[]`) in JSON. The CSV column headers are technical and are not translated. The CSV columns are `sequence_id`, `timestamp`, `actor_provider`, `actor_account_id`, `actor_role`, `ip`, `request_id`, `action`, `target_type`, `target_id`, `result`, `prev_hash`, `curr_hash`, `correlation_id`, then `actor` (the name the page shows: the account name, or `system`, `cli`, `cli-claim:<name>`) and `details` (all the details of the row as one JSON object); new columns are added at the end. `actor_role` is filled for every row, whichever storage wrote it. Text cells that start with `=`, `+`, `-`, `@`, a tab or a carriage return are prefixed with an apostrophe. The CSV leaves out the client program (`userAgent`), the identity-provider issuer and subject of the actor and the `role` alias, which the JSON export carries.
   - Each export is itself recorded: the row `AUDIT_LOG_EXPORTED` (`target_type` `audit_log`) carries the administrator as actor, and the details `format`, `filters` (the active filters as a JSON object) and `rows` (the number of rows in the file). It is written **before** the file is sent, and when it cannot be written nothing is sent (HTTP 500). The row is not in the file it describes.
