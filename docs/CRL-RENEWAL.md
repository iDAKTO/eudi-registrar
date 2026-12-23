<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# Publication and Periodic Renewal of the ca-wrpac CRL

## 1. Regulatory Framework and Publication Policy

In line with Implementing Regulation (EU) 2025/848 and RFC 5280, the national registrar publishes the certificate revocation list (X.509 v2 CRL) for the certificates issued to Wallet Relying Parties (`ca-wrpac`).

- **CRL validity period**: 24 hours (`nextUpdate = thisUpdate + 24 h`).
- **Proactive renewal period**: every 12 hours (`REGISTRAR_CRL_REFRESH_AFTER = 12h`).
- **Background check interval**: 15 minutes (`REGISTRAR_CRL_CHECK_INTERVAL = 15m`). The first check runs when the process starts, not one interval later, then every interval: the delay stated to an operator (below) counts from the last check, whatever the number of restarts.
- **Renewal on a missing revocation**: the check also renews the CRL, whatever its age, when the store holds a revoked access certificate that the stored CRL does not list. This is the case after a withdrawal whose publication failed: the revocation is committed, the lists are not. The job signs only when something is missing, never at every tick.
- **Cache after the save**: a replica serves from memory only a CRL that has been saved; a failed save leaves the previous list in place and the next check retries.
- **Publication pending**: a withdrawal of one certificate, a suspension and a cancellation are committed, with their audit row, before the lists are published. When the publication fails, the answer is "publication pending", not a failure: the portal shows a success banner, the test API answers `200` with `publicationPending`, and the periodic job publishes the lists at its next check, within the check interval (`REGISTRAR_CRL_CHECK_INTERVAL`), which the banner states. The delay holds when the registrar signs the revocation list itself (the `ca-wrpac` key is loaded). With a remote signer the registrar does not sign that list (section 4): the stated delay does not apply to it, and an access certificate appears on it only when the signer's side issues a new list.
- **Reason on the list**: the reason that the operator gave (`keyCompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`, `privilegeWithdrawn`) is stored with the revocation, in the `revocation_reason` column of `certificates` (PostgreSQL) and in `crl/revoked_certificates.json` (file storage), and read back from there: the job lists the same reason whichever replica publishes the entry and after a restart. A stored row without a known reason is listed as `superseded`.
- **Cost of a check**: the revoked rows are read once, with their end of validity, and indexed by serial number together with the registry of the process; the previous list is compared with them in one pass. A list that lacks nothing is neither built nor signed again: a check costs one read and one pass over the entries, whatever their number. An entry whose certificate is known to neither the revoked rows nor the registry (an organisation that was deleted) costs one query to the store.
- **Strict monotonicity**: the CRL sequence number (`crlNumber`) strictly increases in the database. Any attempt to write a number lower than or equal to the stored one is rejected.
- **Expired certificates**: an entry is removed from the CRL once its certificate has expired, and the CRL carries no `expiredCertsOnCRL` extension (OID 2.5.29.60, RFC 5280 §5.2.6), which would say that expired certificates are kept. The revocation status after expiry (FEATURES 6b.5b) is therefore not published by the CRL; keeping the entries would need that extension, encoded as `GeneralizedTime`, and no pruning. This is open for the maintainers.

---

## 2. Multi-Replica Concurrency and PostgreSQL Advisory Locking

In a multi-replica deployment, CRL generation is coordinated between the pods to avoid collisions, duplicates and sequence-number regressions.

### 2.1 Transactional Advisory Lock (`pg_advisory_xact_lock`)
- **Constant key**: `0x575250414343524C` (64-bit integer value `6292179870621585996`, derived from the ASCII string `"WRPACCRL"`).
- **Scope**: the lock is acquired inside a PostgreSQL transaction (`WithTx`). It is released automatically when the transaction commits or rolls back.
- **Re-read under lock**: before generating a new CRL, the active pod re-reads the CRL from the database while holding the advisory lock. If another pod has already renewed it recently (recent `thisUpdate`, or `nextUpdate - now >= 12h`), the pod produces nothing, reloads the CRL into its in-memory cache and completes the operation without a redundant regeneration.

### 2.1 bis The renewal job of the registration certificates

The same periodic goroutine runs, every 6 hours, the renewal of the registration certificates that expire within 30 days (and the warning for access certificates that expire or have expired, see `docs/WORKFLOW.md` §8). It is claimed by one replica at a time with another transaction-level advisory lock, `pg_try_advisory_xact_lock`, on a key derived from the job name (`repository.RunExclusive`): a replica that does not get the lock does not wait and returns; the lock is held by a transaction that stays open while the job runs, so the job has its own time limit (10 minutes). It does not use the key of the CRL renewal, so a long renewal never delays a CRL renewal.

### 2.2 UPSERT with a Strict-Increase Condition
Inserting or updating the CRL in the `crls` table applies a strict condition:
```sql
INSERT INTO crls (id, ca_id, crl_number, crl_pem, crl_der, this_update, next_update, etag, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (id) DO UPDATE SET
    ca_id = EXCLUDED.ca_id,
    crl_number = EXCLUDED.crl_number,
    crl_pem = EXCLUDED.crl_pem,
    crl_der = EXCLUDED.crl_der,
    this_update = EXCLUDED.this_update,
    next_update = EXCLUDED.next_update,
    etag = EXCLUDED.etag,
    updated_at = EXCLUDED.updated_at
WHERE EXCLUDED.crl_number > crls.crl_number;
```
If `crl_number` is not strictly greater, no row is affected and a conflict error is raised.

---

## 3. Environment Variables

| Variable | Default | Description |
|---|---|---|
| `REGISTRAR_CRL_CHECK_INTERVAL` | `15m` | Interval of the `time.Ticker` for the periodic background check. |
| `REGISTRAR_CRL_REFRESH_AFTER` | `12h` | Maximum age (`thisUpdate + 12h`) or remaining validity margin (`nextUpdate - now < 12h`) that triggers a renewal. |

Each of the two must be at least 1 minute: a shorter period would sign the lists again without pause (the registrar refuses to start, with a message that names the variable). The registrar also refuses to start when `REGISTRAR_CRL_CHECK_INTERVAL` is not shorter than `REGISTRAR_CRL_REFRESH_AFTER` (the list could expire between two checks) or when `REGISTRAR_CRL_REFRESH_AFTER` is not shorter than the validity of the list, 24 hours (the list and the status list would be signed again at every check).

---

## 4. Remote Mode and the `/healthz` Diagnostic

In remote mode (the `ca-wrpac` private key is not loaded on the registrar and CRLs are served statically from `CADir`):
- The service makes no signing call for the revocation list. It serves the file `CADir/crl/ca-wrpac.crl`, which is read again at each publication, and adds no revoked serial number to it: a withdrawn access certificate is listed only when the signer's side issues a new list. The delay stated for a pending publication therefore holds for the revocation list only when the registrar signs it itself. (The status list is signed through the remote signer, so its delay holds while the signer answers.)
- At every check interval, the service evaluates the time validity of the CRL it serves.
- If `now >= nextUpdate`, an explicit `[ERROR]` log line is written and the atomic flag `crl_stale=true` is set.
- The Kubernetes liveness endpoint `/healthz` exposes this flag without failing the probe:
  ```json
  {"status":"ok","crl_stale":true}
  ```
  The HTTP status stays `200 OK`, so the condition can be diagnosed without restarting the container in a loop.

### 4.1 File storage

With file storage (development), the revoked access certificates are kept in `crl/revoked_certificates.json` under the data directory, written at each revocation and read when the store opens: a process that starts again over the same directory lists them, so the job publishes a withdrawal whose publication failed. The file is read at start-up only: a second process over the same directory sees the changes of the first after its own restart. Storage in PostgreSQL has no such limit.

---

## 5. Post-Deployment Check

To be run by the operator after a deployment, to inspect the published CRL:

```bash
curl -s https://registrar.example.org/crl/ca-wrpac.crl | openssl crl -inform DER -noout -crlnumber -lastupdate -nextupdate
```
