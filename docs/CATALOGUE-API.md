<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# Attestation catalogue: the contract the registrar expects

The registrar does not know the attestations (PID, mDL, other EAA) that a relying party may ask for, nor their claims.
It asks an **attestation catalogue service**, an HTTP service whose base address is `CATALOG_BASE_URL` (see the README).

**No implementation of this service is shipped in this repository, and none is published by the project today.**
This page describes what the registrar sends and what it accepts, so that someone can write a compatible service. It is
derived from the client (`pkg/catalogclient/client.go`, `answer_check.go`), from its tests and from the code that calls
it (`pkg/validator/validator.go`, `pkg/ui/handler.go`, `pkg/ui/static/js/new-request.js`). It describes no more than that
code shows: where the code does not read a field or does not check a value, this page says so, and what a catalogue
should do there is not specified. The file `spec/ts11/catalogue-openapi.yml` is a copy of another specification and does
not describe these routes.

Without a reachable catalogue the registrar starts, but **no registration request that asks for an attestation can pass
the automatic checks** (see "What the registrar does when the catalogue fails").

## Common rules of the client

- Base address: `CATALOG_BASE_URL`, trailing `/` removed. In production it must be an `https://` address, unless
  `REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM=true` (README).
- The registrar sends **no credential** to the catalogue (no `Authorization` header, no certificate other than what the
  platform adds). Protect the service by the network or by the platform, not by a secret that the registrar would present.
- Every call has a timeout of **5 seconds** (a fixed default: no setting changes it). A timeout is a failure.
- **Redirects are refused** (any `3xx` answer that the client would follow is an error). Answer at the address asked.
- Bodies are JSON. The client reads at most **4 MiB** of an answer; a longer answer is an error. Of an error answer it
  keeps the first 512 bytes, quoted, in its log.
- `GET` calls send `Accept: application/json`. `POST` sends `Content-Type: application/json` and
  `Accept: application/json`.
- `GET` calls use an **ETag cache** in memory (256 entries, per URL, the oldest dropped): when a previous answer had an
  `ETag` header, the next call to the same URL sends `If-None-Match`. A `304` is accepted only if the client holds the
  cached body; a `304` without it is a failure. An answer with no `ETag` is not cached. No other cache header is read.
- A status other than `200` (and `304` with a cached body) is a failure, whatever the status: `404`, `429`, `5xx`…
- Every identifier in a path is percent-encoded by the client.

## `POST /api/v1/catalog/validate`

Checks the attestations that an intended use asks for: is the attestation known, is the format the right one, is each
claim a known claim of it. Called when a request is submitted or changed (only for intended uses that changed) and by the
browser pre-check of the request form, through the portal.

Request body (the DCQL form: the `credentials` of a DCQL query, without the other members):

```json
{
  "credentials": [
    {
      "id": "cred_0",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:1"] },
      "claims": [
        { "id": "claim_0_0", "path": ["family_name"] },
        { "id": "claim_0_1", "path": ["address", "locality"] }
      ]
    },
    {
      "id": "cred_1",
      "format": "mso_mdoc",
      "meta": { "doctype_value": "eu.europa.ec.eudi.pid.1" },
      "claims": [{ "id": "claim_1_0", "path": ["eu.europa.ec.eudi.pid.1", "family_name"] }]
    }
  ]
}
```

- `format`: the format named by the declarant (`mso_mdoc`, `dc+sd-jwt` and `sd-jwt-vc` are the ones the code names; any
  other string is passed on).
- `meta`: for `mso_mdoc`, `doctype_value`; for `dc+sd-jwt` and `sd-jwt-vc`, `vct_values` with one value; for another
  format, `vct_values` if the type starts with `urn:`, else `doctype_value`.
- `claims[].path`: a list of strings, non-negative integers and `null`, as in DCQL. The registrar sends the ids
  `cred_<n>` and `claim_<n>_<m>` (position in the request) when it validates a request itself; the browser pre-check
  sends what the page built, possibly without ids.

Answer `200`:

```json
{
  "catalog_version": "2026.10.15",
  "valid": true,
  "credentials": [
    {
      "id": "cred_0",
      "doctype": "urn:eudi:pid:1",
      "known_doctype": true,
      "format_matches": true,
      "claims": [
        { "path": ["family_name"], "status": "ok" },
        { "path": ["address", "locality"], "status": "ok" }
      ]
    }
  ]
}
```

What the registrar requires of the answer (otherwise the answer is refused as invalid, and nothing of it is kept):

- `catalog_version`: empty, or at most 128 characters among letters, digits and `. _ : + -`.
- `credentials`: **as many entries as asked, in the same order** (the registrar reads credential *n* of the answer as the
  answer to credential *n* of the question). `id`, if present, equals the id sent. `doctype`: at most 128 bytes.
- In each credential, `claims` has **as many entries as the claims asked**, and **every claim asked is answered by an
  entry with the same `path`** (compared as JSON). The order of the entries does not matter: the registrar matches by
  path, each answered entry being used once.
- `status`: at most 32 bytes. The registrar treats **`ok` as the only good value**; any other value makes the claim
  unrecognised. The browser pre-check also reads `invalid_path` and `unknown_claim` to word its message; the registrar
  does not distinguish them.
- `path` of an answered claim: at most 16 elements; strings of at most 256 bytes with no control, bidirectional or zero-width character, no line or paragraph separator, no space and no `<`, `>`, `&`, quotation mark, apostrophe or backtick (the rule of a declared path element), integers from
  0 to 2^31-1, or `null`. When all claims are `ok`, the registrar **stores the path of the answer instead of the declared
  one** (it is the canonical form), after checking that it is valid for the declared format. So a catalogue can
  normalise a path (for instance by adding the namespace for `mso_mdoc`).
- `known_doctype`, `format_matches`: booleans. `valid`: **not read by the registrar's own checks**; the browser pre-check
  of the form uses it to show success or failure, so it should be `true` exactly when every credential is known, matches
  its format and has only `ok` claims.

How the registrar reads each credential of the answer (`pkg/validator/validator.go`):

| Answer | Result recorded for the attestation |
|---|---|
| `known_doctype: false` | warning, not blocking: "not covered by the catalogue, claims not checked" |
| `known_doctype: true`, `format_matches: false` | failure, blocking |
| known, format matches, a claim whose `status` is not `ok` | failure, blocking, listing the claims |
| known, format matches, every claim `ok`, paths acceptable | pass; the `catalog_version` is stored with the intended use |

## `GET /api/v1/catalog/version`

Answer `200`:

```json
{
  "catalog_version": "2026.10.15",
  "generated_at": "2026-10-15T08:00:00Z",
  "doctypes_count": 2,
  "doctypes": ["eu.europa.ec.eudi.pid.1", "eu.europa.ec.eudi.pseudonym.age_over_18.1"]
}
```

The client has a method for it (with the ETag cache) and a test, but **no code path of the server calls it today**.
The client checks the answer like the others: `catalog_version` as above, at most **5000** `doctypes`, each at most 128
bytes; a failure is `ErrInvalidAnswer`. A catalogue should still implement it: it is part of the client.

## `GET /api/v1/catalog/attestations`

The list the request form offers. Answer `200`:

```json
{
  "catalog_version": "2026.10.15",
  "attestations": [
    {
      "doctype": "eu.europa.ec.eudi.pid.1",
      "format": "mso_mdoc",
      "type": "",
      "label": { "fr": "Données d'identification de la personne", "en": "Person identification data" },
      "validity_days": 365,
      "mandatory_claims_count": 5,
      "optional_claims_count": 10,
      "total_claims_count": 15
    }
  ]
}
```

- Checked by the registrar: `catalog_version` as above; at most **5000** entries; `doctype` and `type` at most 128
  bytes, `format` at most 32 bytes.
- Used by the form: `doctype`, `format`, `type` (when not empty, it is the identifier offered for an attestation that the
  relying party *provides*, instead of `doctype`) and `label` (`fr` or `en`; the form falls back to the doctype when
  there is none). `validity_days` and the three counts are decoded but not shown by the code read for this page.

## `GET /api/v1/catalog/attestations/{doctype}/claims`

The claims of one attestation, for the claim picker of the request form. `{doctype}` is the identifier that the form
passes; the client **refuses before any call** a value that is empty, longer than 128 characters, `.` or `..`, or that has a
character other than letters, digits and `. _ - : +`, then percent-encodes it. Answer `200`:

```json
{
  "catalog_version": "2026.10.15",
  "doctype": "eu.europa.ec.eudi.pid.1",
  "claims": [
    { "namespace": "eu.europa.ec.eudi.pid.1", "element": "family_name", "path": ["eu.europa.ec.eudi.pid.1", "family_name"], "type": "string", "mandatory": true, "children": [] },
    {
      "namespace": "eu.europa.ec.eudi.pid.1", "element": "place_of_birth", "path": ["place_of_birth"], "type": "object", "mandatory": false,
      "children": [
        { "name": "country", "type": "string", "mandatory": false },
        { "name": "region", "type": "string", "mandatory": false }
      ]
    }
  ]
}
```

- Checked by the registrar: `catalog_version` as above. Nothing else is checked beyond JSON syntax and the 4 MiB bound;
  the browser escapes every value before showing it.
- Used by the form: `element`, `namespace`, `path` (a list, or a string where `~` separates the parts), `mandatory` and
  `children[].name` / `children[].mandatory`. A claim with children is shown as a group for `dc+sd-jwt` and as one
  element for `mso_mdoc`. `type` is decoded and not shown by the code read for this page.

## The portal's own routes

A signed-in portal user reaches the catalogue only through the portal, never directly: `GET /api/catalog/attestations`,
`GET /api/catalog/attestations/{doctype}/claims` and `POST /api/catalog/validate` call the routes above and return their
answer. They need a portal session (a bearer credential is refused), and the `POST` needs `application/json` and the CSRF
token.

## What the registrar does when the catalogue fails

"Fails" means: no answer or timeout, a redirect, any status other than `200`/`304`, an answer that cannot be decoded, or
an answer that breaks a rule above.

| Where | What happens |
|---|---|
| A request is submitted or changed, and an intended use asks for attestations (the use is checked again only if it changed) | **Each attestation of the use gets a blocking failure** "catalogue unreachable, no degraded validation". The request is rejected automatically at submission (status `AUTO_REJECTED`); there is no degraded mode. |
| Same, and the answer lacks the entry for a credential, or does not answer every claim | blocking failure for that attestation |
| New request page | a warning says that the catalogue is unreachable and the attestation pickers offer only the "other attestation" option. The page itself is served. |
| `GET /api/catalog/attestations` | `503` with a JSON `error` |
| `GET /api/catalog/attestations/{doctype}/claims` | `503` with a JSON `error` (also for an invalid doctype and for a catalogue `404`) |
| `POST /api/catalog/validate` | `400` if the body is not JSON, `502` with `{"valid": false, "error": …}` when the call fails |
| Registrar start | the address must be set (`CATALOG_BASE_URL`), else it does not start; `cmd/server` only builds the client at start and makes no call |

An intended use that asks for no attestation, or that did not change in an update, causes no call.

## Writing a compatible service

The four routes above, the field names and the bounds are the whole contract the code proves. In particular a
compatible service must keep the credentials and the claims of `/validate` in the order and number asked, answer `ok`
for a good claim, and return a version that is a short token. The registrar's own tests use fixtures that are good starting
points: `pkg/catalogclient/client_test.go`, `answer_check_test.go`, `e2e_test.go`. `make test-catalog-e2e` runs the
client against a running service (`CATALOG_E2E_URL`) or against its sources (`CATALOG_E2E_DIR`): those sources are not part of this repository.
