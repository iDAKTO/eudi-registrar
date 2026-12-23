<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# EUDI Registrar – Validation workflow

Principle: **a request ≠ a WRP**. The registered WRP is only modified when a request is applied. A request in progress affects neither the public register nor the existing certificates.

Storage: the proposed content, status, history and comments of a request are stored with the request (`data/requests/{requestId}.json` with file storage, table `registration_requests` with PostgreSQL; see `DB.md`). With file storage the registered WRP is `data/wrp/{identifier}.json`.

Legal basis: CIR (EU) 2025/848 as consolidated with 2026/1730.

---

## 0. What is verified and what is not (Art. 6(3) and 6(3a))

Annex I splits into two blocks that follow different regimes.

| Block | Annex I points | Regime |
|---|---|---|
| **Identity and entitlements** | 1 official name · 2 trade name · 3 identifiers · 4 address · 5 URL · 6 country prefix · 11 public body · 12-13 entitlements and sub-entitlements · 14-16 intermediaries | **Verified** (automatically where possible, otherwise by an operator) against the documents provided or authentic sources. If verification is impossible: **refusal** (Art. 6(6)). |
| **Transparency** | 7 contacts · 8 service description · 9 data requested per use · 10 description of the use | **Collected automatically, without prior authorisation** (Art. 6(3a)). Form checks only. No proportionality review before publication. |

Consequence: **adding or changing an intended use is applied immediately** and the WRPRC is issued without delay. The proportionality of the requested data is checked **after the fact** (§7), and abuse leads to suspension under Art. 9(2)(c).

Three rules bound what is applied immediately:

- An intended use belongs to a service that holds the `Service_Provider` entitlement. On any other service it is a blocking error, and no verifier WRPRC is ever issued for a service without that entitlement.
- **Contacts and the support URI are carried by the certificates** (WRPAC subject alternative names, WRPRC). A change to them on a registered WRP or service is therefore handled like an identity change and waits for the operator. This is stricter than Art. 6(3a) requires for Annex I point 7.
- The changes applied without review may issue at most `REGISTRAR_WRPRC_REISSUE_BUDGET` registration certificates per WRP in 24 hours (default 50). Only certificates issued **without** an operator's review count: what an operator accepted, and what was issued before, does not. A change that would go beyond the limit is **not refused and not lost**: it is held as a request waiting for an operator (`UNDER_REVIEW`, with `heldReason` and a `held_for_review` warning among the checks) and reviewed like any other. An organisation has **at most one held request**; a further change that cannot be applied is refused (HTTP 429) until that one is decided. In the portal, a held request is listed in the operator's queue ("to do" and "all" tabs, with a mark and its reason), on the operator's page of the organisation and on its own review page, where it is accepted or refused like any other request (for a change of transparency only, the grid asks for the entitlements and the intermediary). The declarant sees that it waits for an operator and why, and can withdraw it, which frees the organisation. The reason is shown in the language of the page from the stored `heldReason`; the stored text is never shown as it is. A change applied without review is also bounded over 24 hours, per account and per organisation (`REGISTRAR_MAX_APPLIED_CHANGES_PER_ACCOUNT` and `REGISTRAR_MAX_APPLIED_CHANGES_PER_ORGANISATION`, default 100 and 50), counted in the storage like the refused submissions; beyond a bound the portal answers `429` and nothing is stored. The file uploaded with such a change is not kept, since nobody reviews it; a held change keeps it. Each certificate uses one entry of the status list. A status position that an application took and did not use goes back to a pool in memory; the pool is lost on restart, and a database sequence cannot give a position back, so a failed application can still use one in those cases.
- **While an organisation has a measure, any certificate that changes needs an operator's confirmation, whatever the route.** When an operator revoked a registration certificate on its own (§6.4) and has not lifted the measure, **no application** (a change applied without review, an accepted request from the portal, the API or the administration tool, a rebased request, a resumption, the lifting of another measure) issues or re-issues a registration certificate unless it is a **pure renewal** or the caller passes an explicit confirmation of it (`ConfirmUsesUnderMeasure`, checked in `applyAttempt` and in the resumption; without it `ErrNewUseUnderOperatorMeasure`, nothing issued or stored). The rule rests on the **content** of the certificate, not on identifiers (a rule on identifiers was bypassed four times: a use under another identifier, another service, another intermediary, and an existing use that takes the content of the withdrawn one). The content is everything a wallet reads from the token except the dates, the identifier of the token and the status position: the claims that `crypto.WRPRCContentDigest` hashes (names, identifiers, country, public-body flag, supervisory authority, policy and support URLs, service description, entitlements, purpose, privacy policy, attributes, intermediary). The digest is recorded on the certificate (`contentDigest` in the certificate history) when it is issued, with the version of the algorithm (`contentDigestVersion`, `crypto.WRPRCContentDigestVersion`): a release that changes the claims of a token raises the version, and a digest recorded under another version is not compared with one computed from the record but with the one computed again from the token that was issued (`crypto.WRPRCTokenContentDigest`); when that token cannot be read the certificate is not a pure renewal. A **pure renewal** is a certificate replaced only because it expires, whose new content has the same digest as the one recorded for the certificate it replaces; a change that is also due for renewal is not a renewal, and the periodic job never re-issues with changed content: that certificate is left as it is (it stays valid until it expires), the audit row `RENEWAL_HELD` is written once for it and the operator page of the organisation lists it, while the **other certificates of the organisation are renewed** (each use and intermediary is judged on its own). An operator decides it by confirming a change of the use (there is no separate action "issue again": the confirmation list of the review page is the only place where an operator consents to content). A certificate issued before digests were recorded has none: the registered record is then compared, which is all there is. Everything else is held when the organisation has any certificate under a measure, on whatever service: a new use, a use whose content changes (the change of any field of the organisation that appears in a certificate re-issues all of them), a use that takes the content of a withdrawn one, a new or removed-and-added service, the provider certificate of a service. A resumption re-issues only certificates whose recorded content is the content they had; otherwise it is refused (`ErrNewUseUnderOperatorMeasure`) until the measure is lifted. A change that issues nothing is held too when it alters the content that a withdrawn certificate would have if it were issued: the digest of the withheld key is compared before and after the change, as it is for an active one. This covers the use itself (purpose, privacy policy, attributes), the fields of its service, the fields of the organisation that every certificate carries, the intermediary (a certificate through an intermediary that the registered record did not use is new), and a use that is active again after being inactive. A use that is **removed** issues nothing and is applied; the same use declared again later has no registered content and is held, whatever it says. The record is what is compared, so a withdrawn certificate without a recorded digest is treated like the others. The held request goes through the confirmation of the review page ("Changed use") and through `confirmMeasures` on the API route, and once accepted leaves the withdrawn certificate withdrawn. **Lifting the measure** on a registration certificate issues that certificate even while another measure remains (the lift is the operator's own act) and signs what the record says at that moment, so the lift is bound to a content: the page of the organisation shows everything the token says that the organisation declared (every claim of the token except the identifier, the dates, the status position and the registrar's own addresses and policy identifier: names, identifier of the organisation, country, public-body flag, intended use, entitlements, the attestations a provider certificate certifies, purpose, privacy policy, attributes with their identifiers, service description, support and information addresses, intermediary, supervisory authority; the list is built from the claims of the token, so a claim added later is on the page without anybody adding it), says whether they are the content of the withdrawn certificate or marks what differs, and carries the digest of what would be signed (`content_digest`); the server refuses the lift with `409` when the content to sign is not the one of that digest, with `400` when there is none, and nothing is issued and the measure stays. For a certificate without recorded digest, the content is shown from its stored token (or without comparison when there is none) and the lift is bound to the digest computed when the page was built. The lift of a measure on an access certificate carries no digest: no change of the organisation can be applied while it stands. An organisation with no measure, or whose measures were all lifted, is not affected. The hold itself covers every intermediary: adding, removing or changing the intermediary of a withdrawn use never brings it back, and the withdrawn certificate stays withheld even when its neighbours are confirmed. What is deliberately not covered: an organisation that registers again as **another organisation** (another identifier of the register), and identifiers that differ only by case or spacing (they are different identifiers). A change applied without review is never confirmed: it is held for an operator in the same way as a change above the daily limit (the portal and the API hold on `ErrNewUseUnderOperatorMeasure` as on `ErrReissueBudgetExceeded`). The **review page** shows, for each certificate that the acceptance would issue or replace under a measure, a box that says whether it is a new use or a **changed use**, with the certificate that was withdrawn (its service and intended use, or "provider certificate"), when, by whom and the reason recorded, and the content that confirming it would sign (the same fields as the lift page); the acceptance is refused with `409` and a clear message when one is missing (the set is worked out again on the server with the same plan as the application, so a measure taken since the page was shown is refused until it is read); the value of each box binds what was shown: the use, whether it is new or changed, the withdrawn certificate, the reason code and text recorded for it and the digest of the content to issue, so that a page shown for one state is not accepted for another, and the API takes the digests of the content in `confirmMeasures`: the `409` that refuses an acceptance answers with JSON listing each certificate to confirm with the content to be signed (`content`, the same fields as the lift page) and its `contentDigest`, and the confirmation is that digest, given once the content is read (the identifier of the portal's box is not accepted). A client can still copy the digest without reading: the API cannot prove that a person or a program read the content, it makes the confirmation specific to that content and refuses it when the content has changed. The confirmation is written to the history of the request ("Operator accepted a change to uses under a measure": the line says nothing of what was issued, which the page of the declarant and the banner of the operator read from the record of the application) and to the audit row `APPLY_REQUEST` (`measureConfirmedBy`, `measureConfirmedUses`). The certificate that was withdrawn stays withdrawn until the measure is lifted.
- **What the review page says.** A use under a measure whose own certificate is withheld is worded as an acceptance of its new content: the acceptance issues nothing for it, and the certificate is signed when an operator lifts the measure. Only a use that the acceptance does issue (a new use, or a use whose certificate is valid) says that a certificate is issued. The lift page and its banner say how many certificates the lift issues when it clears several measures of one use (one for each intermediary).
- **An access certificate under a measure holds the changes.** A change of an organisation whose access certificate an operator revoked cannot issue anything until the measure is lifted (`ErrCertificateOnHold`): a change applied without review is held for an operator like the others (a second one while one is held is refused with `409`), and an operator cannot accept it before lifting the measure (`409`).
- **Mixed requests.** The intended uses of a service whose registered entitlements do not include `Service_Provider` wait for the operator together with the change of its entitlements: the use is not published before the entitlement it depends on is accepted.

The identity part of a mixed request is filed on the **registered** record (`baseVersion`, `baseContent`), and also accepts as its base the record as it is once the transparency part is applied (`alternateBaseContents`): the two parts can be decided in either order, and a transparency part that is held (daily limit, operator measure) does not leave the identity part with a base that the register never reaches. When the transparency part is **held**, the identity part is rewritten to carry the identity attributes of the proposal on the **transparency block of the registered record** (`workflow.FileIdentityOnRegisteredBlock`), with the registered record as its only base: the held part is not in its proposal, so accepting it issues nothing that the held part asks for; once the held part is accepted, the identity part is out of date and is rebased like any other. The history entry "Immediate automatic application to the register" is written when the change is applied, not when it is filed, so a held change never claims to have been applied.

The immediate application never carries anything from the identity block. When a request mixes both blocks, the transparency part is applied on top of the **registered** identity data: an existing service keeps its registered entitlements, sub-entitlements, domain names, served services and provided attestations, the supervisory authority stays the registered one, and a **new service that declares any of these attributes is not created until the operator has accepted the request**. A domain name reaches a certificate only if it already belongs to the registered WRP or was validated on the request itself; issuance refuses the request otherwise, whatever the caller (portal, API, automatic application).

The checks of Art. 6(3)(b) and (d) come on top: the **representative's mandate** and the **absence of registration in another national register**.

## 1. Request types

| Type | Example | Review |
|---|---|---|
| `CREATE` | New WRP with its services and uses | Identity block verified (automatic + operator); transparency block checked for form only |
| `UPDATE_IDENTITY` | Change of official name, identifier, address, URL, entitlement, intermediary, public-body status, new representative, contacts or support URI | Identity block re-verified (automatic + operator) |
| `UPDATE_TRANSPARENCY` | Adding, changing or removing a service or an intended use; descriptions; translations | **Automatic**: form checks, then immediate application. The removal of a service revokes its registration certificates at once and does **not** replace the access certificate (§5.2) |
| `RENEW_WRPAC` | New access certificate and new key pair (renewal, rotation, lost key) | Automatic if the WRP is registered |
| `SUSPEND_SELF` | The WRP asks for the suspension of its own registration (Art. 9(3)) | **Immediate**, mandatory |
| `DEREGISTER` | The WRP asks for the cancellation of its registration (Art. 6(7), 9(3)) | **Immediate**, mandatory |

## 2. Request lifecycle

```mermaid
stateDiagram-v2
    [*] --> DRAFT
    DRAFT --> SUBMITTED: declarant submits
    DRAFT --> ABANDONED: declarant abandons
    SUBMITTED --> AUTO_CHECKS
    AUTO_CHECKS --> AUTO_REJECTED: blocking check failed
    AUTO_CHECKS --> ACCEPTED: automatic request and all checks pass
    AUTO_CHECKS --> UNDER_REVIEW: identity verification to complete
    UNDER_REVIEW --> INFO_REQUIRED: operator asks for documents
    INFO_REQUIRED --> UNDER_REVIEW: declarant answers
    INFO_REQUIRED --> ABANDONED: declarant withdraws, or deadline exceeded
    UNDER_REVIEW --> ACCEPTED: identity and entitlements verified
    UNDER_REVIEW --> REFUSED: verification impossible or negative (grounds + means of redress)
    AUTO_REJECTED --> DRAFT: declarant corrects
    ACCEPTED --> APPLIED: register updated + certificates issued
    APPLIED --> [*]
    REFUSED --> [*]
    ABANDONED --> [*]
```

| Status | Who acts | Effect |
|---|---|---|
| `DRAFT` | Declarant | Editable, invisible to the operator |
| `SUBMITTED` | System | Frozen, timestamped; **starts the response time** set by the registration policy (Art. 6(2)) |
| `AUTO_CHECKS` | System | Results stored in the request (`checks[]`) |
| `AUTO_REJECTED` | — | Returned to the declarant with the list of errors |
| `UNDER_REVIEW` | Operator | Assigned, visible in the queue, deadline displayed |
| `INFO_REQUIRED` | Declarant | Information requested; the response time is suspended. The declarant answers with a message (the request goes back to `UNDER_REVIEW`, audit `REQUEST_INFO_PROVIDED`) or withdraws the request |
| `ACCEPTED` | System | Decision recorded (operator, date, comment) |
| `APPLIED` | System | Register and certificates up to date |
| `REFUSED` | — | Grounds are mandatory **together with the means of redress** (Art. 4(3)(f)), notified to the declarant |
| `ABANDONED` | — | Closed with no effect |

A change of the domain names of a service is an `UPDATE_IDENTITY` request like any other: it is filed through the same submission path (automatic checks, then `UNDER_REVIEW`), by a declarant only (operators and administrators review requests and are refused on the declarant's page), and an operator accepts it, refuses it or asks for a supplement. An operator can start the same request for an organisation from its page in the operator area; another operator decides it. A request that an earlier version stored as `SUBMITTED` is taken into review when an operator opens or decides it (audit `REQUEST_TAKEN_IN_REVIEW`).

Every operator action on a request (assignment, comment, domain verification, override or edit, abandonment, refusal, request for a supplement) runs in one transaction that locks the request and reads it again: it applies only if the request is still in a state where the action makes sense (open for all of them, under review for a decision), and otherwise answers 409 and changes nothing. A save that races with a decision can therefore never put an applied, refused or abandoned request back to an open state. The assignee of a request is an existing, active operator or administrator account, other than the person who filed it.

Only one identity request may be open per WRP. Transparency requests are not blocked by an identity request in progress, but they are applied to the registered version. The server enforces both rules at submission: a second identity request answers 409.

**Abandonment.** A request is never deleted: it moves to `ABANDONED`, with a history entry and an audit entry `REQUEST_ABANDON` (§9).
- The declarant who submitted a request abandons a `DRAFT` request, or a `AUTO_REJECTED` request (abandoning a rejected request goes through `AUTO_REJECTED → DRAFT → ABANDONED`). A request that is submitted, under review, applied or refused cannot be abandoned from the declarant area (409).
- The declarant also withdraws a request that waits for their answer (`INFO_REQUIRED`), and can then file a new one.
- The operator can close an undecided request as `ABANDONED` (duplicate, test request, conflicting request) from the review page. This transition is not shown in the diagram above; it replaces physical deletion.

## 3. Automatic checks

### 3.1 Identity and entitlements block (substantive verification)

| Check | Ref. | Blocking |
|---|---|---|
| Match with the TS5 schema | Annex II | Yes |
| Format and check digit of the identifiers (SIREN/SIRET, VAT, LEI, EORI, EUID, excise, tax number) | Annex I §3 | Yes |
| **ISO 3166-1 alpha-2 country prefix** on EORI, VAT, tax number and national identifiers; `EL` for Greece | Annex I §6 | Yes |
| Existence and consistency of the organisation (INSEE Sirene, VIES, GLEIF) | Art. 6(3)(a), 6(4) | Yes (P1; currently a manual check by the operator) |
| **WRP URL** over HTTPS and belonging to the WRP (proof of control of the domain: `.well-known` file or DNS TXT record) | Annex I §5, Art. 6(3)(a) | Yes (P1; currently a warning) |
| **Entitlements** against the Annex III sources: national trusted lists (QEAA, QCert, rQSigCD, rQSealCD), the Commission's list of PID providers, the Commission's PuB-EAA list; national procedure for non-qualified providers that are absent from the trusted lists | Annex III | Yes (otherwise goes to an operator) |
| `Service_Provider` alone (no source to consult) | Annex III | No: accepted on the documents |
| **Representative's mandate** (document submitted or authentic source) | Art. 6(3)(b) | Goes to an operator |
| **Absence of registration in another national register** (querying the TS5 APIs of the other registers for the same identifiers) | Art. 6(3)(d) | Yes (P1; currently a declaration on honour + a check on the known registers) |
| Declared intermediary: exists and is registered as an intermediary | Annex I §14-16 | Yes |
| Uniqueness in this register: no two WRPs with the same identifier, and **no identifier (type and value, or organisation identifier) that another organisation of the register already has**. Checked when the declaration is filed and again when the request is applied, which answers 409 (`ErrDuplicateOrganisation`); the database enforces it on the organisation identifier | — | Yes |
| Names, e-mail addresses, telephone numbers and URIs that go into a certificate: length and characters (no markup, control, bidirectional or zero-width character), valid format | Annex IV, Annex V | Yes |
| Domain names: valid, normalised (lower case, no trailing dot) | Annex I §5 | Yes |
| Service identifiers unique within the WRP | — | Yes |

A value that was registered before a format rule existed stays valid: only a new or changed value must satisfy the rule.

Free descriptive text (names, descriptions, purposes…) may contain line breaks when it is typed in a text area: they are replaced by single spaces on filing. Control characters other than line breaks are refused. Comments, answers to a request for documents, requests for documents and reasons for a refusal (at most 4,000 characters) also refuse bidirectional and invisible formatting characters (Unicode category Cf, for instance U+202E, U+200B, U+FEFF, the soft hyphen and the zero-width joiner, so that the emoji it joins are refused and the plain ones are accepted), with a message in the language of the page; the reference of the power of attorney and the sources of the entitlements are refused the same way when a request is filed (portal and `POST /wrp`). Every page, the error page and the statement of the power of attorney included, is written through one function: a text stored before that rule is shown with each such character written as its code point (`‹U+202E›`). A form field is never filled with that marker: it carries the stored text as it is, and a note next to the field says that the text holds such a character; the text is kept as stored unless the person types it again. The format rules cover the legal representative (name, e-mail address, telephone number, role), the postal address (parts and country), sub-entitlements and served services; an identifier of a service or of an intended use has at most 64 characters. A change of the **status** of a service is an identity change.

### 3.2 Transparency block (form only, never an authorisation)

| Check | Ref. | Blocking |
|---|---|---|
| At least one contact (support site, telephone or e-mail) | Annex I §7 | Yes |
| Service description present | Annex I §8 | Yes |
| For each use: list of the data in machine format (attestation, attribute, technical name and readable name) and description of the use | Annex I §9-10 | Yes |
| Privacy policy URL per use, over HTTPS (it is signed into the WRPRC) | Art. 8(2)(g) | Yes |
| Intended uses only on a service that holds `Service_Provider` | Annex III | Yes |
| Intended-use identifiers unique within the WRP | — | Yes |
| Claim paths, attestation types and formats: length, depth and characters (no markup, control, bidirectional or zero-width character) | Annex I §9 | Yes |
| The same attribute path twice in one credential of a use | Annex I §9 | Yes (a record stored before this check stays readable and is renewed as it is; a change that touches it must remove the duplicate) |
| Attestations and attributes known to the catalogue (TS11) | — | No (warning) |
| Sensitive attributes requested | — | **Not blocking, no prior review**: reported in the monitoring table (§7) |
| Size of the declaration: at most 100 services and 500 intended uses (`declaration_size`); nothing else is checked when it is exceeded | — | Yes |

**The catalogue.** The catalogue version of an intended use is the registrar's stamp, never the declarant's: a use that is not checked against the catalogue (no credential, no catalogue configured, an answer that does not cover it) has none. A use that the declarant did not touch keeps the version it was registered with and is **not checked again**, so a catalogue that cannot be reached does not refuse a declaration that leaves the intended uses (and the provided attestations) as registered; a new or changed use is refused while it is down. What the catalogue answers is checked before anything is stored: the version is a token of at most 128 characters, the answer has no more credentials and claims than were asked, carries the identifiers that were sent, and its claim paths are short lists of strings, integers and nulls valid for the format; an answer out of bounds is refused like an unreachable catalogue. The error text of the catalogue is quoted in the log. The whole validation, the calls to the catalogue included, stops with the request's context (`workflow.WithContext`) or after 60 seconds. The answer must cover what was asked: as many credentials, and as many attributes in each, as were sent, each matched to the declared attribute by its path (never by position); an answer that leaves an attribute out, adds one or answers a path that was not asked is refused, and the declaration fails the check as if the catalogue were unreachable.

## 4. Operator review (identity block only)

- Work queue that can be filtered (type, age, **response deadline**, warnings).
- **Diff** view between the registered state and the proposed state, limited to the fields of the identity block.
- Verification grid:
  - identity of the organisation verified (document or authentic source cited);
  - identifiers and country prefix correct;
  - representative's mandate verified;
  - entitlements confirmed by the Annex III source (reference of the trusted-list or Commission-list entry);
  - URL belongs to the WRP;
  - no registration in another Member State.
- The uses and requested data are **shown for information** and are not part of the decision.
- Actions: accept, request documents, or refuse (grounds + means of redress mandatory). If a verification is impossible, refusal is mandatory (Art. 6(6)).
- (P1) Double validation for high-risk entitlements (PID_Provider, QEAA_Provider, intermediary).
- Alert when the response deadline approaches.

## 5. Applying an accepted request

A request is applied only on the registered content it was prepared on: when that content changed since, the application is refused (HTTP 409) and the request must be reviewed again, so that an older request never silently undoes a newer change.

**What counts as a change.** The request stores a digest of the registered content it was prepared on (`baseContent`; `WalletRelyingParty.ContentDigest`): the declared content (identity, contacts, services, intended uses…), not the certificates, the status history, the delivery dates, the version or the registry URI. A key handed out, a notice delivered or a certificate issued raises the stored version **but not the digest**, and leaves the request acceptable. A request filed before the digest existed (`baseContent` empty) keeps the strict version comparison. The version of the record is still checked by the storage when it is written (optimistic lock): a write based on an older version is refused, and the application reads the record again and retries (up to three times) for a request that carries a base.

**Rebase.** The button of the review page of a stale request does not copy the version number. It **rebases** the request: the identity changes it holds are carried over onto the current record (per field, per service, new services), classified and checked again, and the request is based on the current content. A request that changes the transparency block only (typically a held change that went stale) is rebased too: the intended uses and descriptions it adds, changes or removes are carried over to the current record, and it stays held. The rebase is a three-way merge with the version the request was prepared on: it is refused (conflict, shown to the operator) when the register changed the same field, service or intended use since that version and the request gives it another value, when the version the request was prepared on is no longer available, or when nothing is left to carry. The request is locked, must still be under review, and the rebase is audited (`REQUEST_REBASED`).

**The outcome is written on the stored request.** The application re-reads the request under its lock and writes the stored copy and the outcome (status, decision, history) in the same transaction; it refuses (409) when the request stored is no longer the one the caller holds.

Executed in this order, idempotently:

1. Write the new version of the WRP (assign the missing `intendedUseIdentifier`s). **The previous version is archived, never overwritten** (Art. 10).
2. **WRPAC**: generate the key pairs and issue the certificates of the new services. For any change of an attribute carried by the WRPAC (Annex I points 1, 2, 3, 5, 6, 7, 16, reference to the register), re-issue, then revoke the old one (Annex IV §3(e)).
3. **WRPRC**:
   - new use → **issue**;
   - changed use → **issue** the new one, then **revoke** the old one;
   - removed use → **revoke**;
   - change of a common attribute (name, identifiers, public-body status, URL, service description, entitlements, intermediary…) → re-issue **all** the WRP's WRPRCs (Annex V §3(d)).

   There is one WRPRC per service, intended use and intermediary. Every active WRPRC that no longer matches the registered state is revoked. Issuance stops with an error when the status list is full (`REGISTRAR_STATUS_LIST_SIZE`).
4. Update the status list and the CRL, and republish them: revocation must be published **within 24 h at the latest** of the request (Annex IV §3(h), Annex V §3(g)). Publication is immediate here.
5. Encrypt the generated private keys awaiting download, log, then notify the declarant that **certificates and keys are available** in "My certificates".
6. Move the request to `APPLIED`.

If a step fails, the request stays `ACCEPTED` and can be replayed.

**Several replicas.** The certificates to revoke and to issue are worked out from the **stored** certificate history of the organisation, read in the same step as the record that the change saves, and the save is refused when another change was saved meanwhile (version check of the record): a replica never decides from a list that another replica made stale. This covers a change, a single revocation, a revocation of all the certificates, the lifting of a measure, the renewal and the resumption. A suspension or a cancellation closes the same gap across replicas: the revocation and the saving of the status run in one critical section of the issuance service, which is a lock of the process, so the function that saves the status reads the stored organisation again and, when another replica issued a certificate meanwhile (or the save of the status lost against such a change), the certificates are revoked again and the status is saved again (up to five times); an application of a change refuses a record whose stored status is no longer `REGISTERED` (the version check of the save, then `ErrWRPNotActive`). What remains in memory per replica is a cache (the published list and CRL, positions given back); a replica never writes its cache over the stored list or CRL: the next status list is built from the stored one merged with the revoked positions that the stored tokens and certificate histories give (the file storage reads them from the certificate history of each organisation, since its tokens are only known to the process that saved them), so a position that was published as revoked is never published as valid again, even by a replica that started before the revocation; the status list is written last-writer-wins, so when two replicas revoke at the same moment one list can lack the other's revocation: the periodic job signs the list again at its next tick (15 minutes by default) when it lacks a revocation that is stored. The uniqueness of identifiers is checked before the lock is taken and enforced by the database (unique organisation identifier); two values that differ only by punctuation are refused by the check but not by the database when two applications run at the same moment.

**A certificate signed and not recorded.** The signer may be remote and cannot take a certificate back. When the transaction fails and the application is started again, the certificates already signed are used again when they are still right, instead of signing new ones. A certificate that never reaches the register (the application ended in an error, or a retry no longer needed it) is revoked: a registration certificate in the status list (the position is never used again), an access certificate on the CRL when the registrar signs it; with a remote signer, which signs the CRL itself, the serial is written to the log and to the audit log (`ORPHAN_CERTIFICATE`) so that an operator has it revoked at the signer. When a commit fails and may have succeeded, nothing is revoked and the log says so. A resumption is treated the same way: the registration certificates it signed are orphans when it does not reach the register, and their positions are not given back.

**Status list positions and a signing call that fails.** A position taken for a registration certificate is given back for reuse only when it is certain that nothing was signed: the request was never sent (it could not be built, or the connection was refused) or the signer answered with a definite refusal (a client error). In every ambiguous case (a timeout, a connection that broke, a server error, an answer that cannot be read or is refused after the call) the signer may have signed: the position stays consumed, is revoked in the status list with the other certificates the application leaves unrecorded, and the audit row `ORPHAN_CERTIFICATE` is written. An issuer that is certain of a refusal marks its error with `issuance.NotSigned`; any other error is treated as ambiguous.

The renewal job (§8) runs in its own goroutine, apart from the refresh of the CRL and of the status list: a slow renewal never delays the refresh, and stopping the refresher cancels it and waits for it. With PostgreSQL it keeps one transaction and one connection for its run (`docs/DB.md`).

The issuance lock is held across the calls to a remote signer: the status positions, the status list and the CRL number are guarded by it, so releasing it during a call would not be safe. The cost is that issuance is serial; the timeout of the signer bounds it.

### 5.1 What is checked on a remote signer's answers

A remote signer is not trusted blindly. The registrar refuses, and records nothing, when:

- **the certificate** (WRPAC) does not chain to the configured WRPAC CA, does not certify the requested key, or differs from the subject and the alternative names requested; has a validity period other than the one asked for (start at most an hour before, end within a day of the period asked for, never after its issuer); has a key usage other than digital signature alone, an extended key usage, a policy other than the WRPAC policy, issuer and CRL locations other than the registrar's, or an extension outside the profile; or does not carry a P-256 key (including the key a signer generates);
- **the chain** it returns holds a certificate that is neither the one issued nor the configured CA. The chain that is stored and published is built by the registrar from the certificate and the configured CA;
- **a WRPRC or a status list** is not an ES256 token of the expected type signed with the configured WRPRC signer (or status list signer) certificate, or its payload is not exactly the one that was sent;
- **an answer** is longer than the limit (1 MiB, 16 MiB for a status list) or is a redirect. The body of an error answer is logged and never returned to the caller.

The validity period stored for a certificate (and shown in the record) is the certificate's own end, not a year from the day it was issued.

### 5.2 What the access certificate certifies, and what it does not

The access certificate (WRPAC) is built from the register. **Only the DNS names are proven**: each one is validated by a challenge before it is written into the subject alternative names. The other alternative names are copied from the record as the declarant wrote them and are **not proven**: the address of the organisation, the contact URI, the contact e-mail addresses and the support URIs of the organisation and of its services (the registry reference is the registrar's own). A change to any of them is classified as an identity change (`ClassifyDiff`), so an operator reviews it before it reaches a certificate, but the review does not prove that the declarant controls the mailbox or the site. A value that cannot be written as an ASCII (IDNA) form is left out of the certificate. The names are bounded at 128 characters by the register (`MaxNameLength`) while X.520 bounds the common name and the organisation name at 64: a longer name is written as it is, and a verifier that enforces the X.520 bound may refuse the certificate. The country of the subject is the two-letter code of the register; `EL` (Greece), `UK` and `XK` (Kosovo) are written as they are used in the register, which is not ISO 3166-1 for the three of them. None of this is changed by the registrar without a decision on the certificate profile: it would alter the certificates already issued.

**Only a change that an operator accepted replaces an access certificate.** The access certificate is issued again when an accepted change alters its content (`crypto.WRPACContentDigest`), when it carries something the record no longer holds, and when its subject does not name the organisation by the identifier that follows from the record. A change applied without review never does: the removal of a service, which is applied at once and revokes the registration certificates of the service, leaves the access certificate as it is. That certificate then still carries the support address, the contact and the domain names of the removed service; the operator page of the organisation says so ("Access certificate wider than the record"), and the next change that an operator accepts issues a new one, which carries what the record holds (`AccessCertificateBeyondRecord` compares the domain names, e-mail addresses and URIs of the subject alternative names; telephone numbers are not compared). A certificate that carries more than the record is not revoked in the meantime. **The organisation identifier of the subject** is computed from the identifiers and the country of the record. A record that an import or the seed left with an identifier of its own keeps it while the identifiers and the country are the same and the access certificate carries it; an accepted change of the identifiers or of the country names the organisation by what follows from the accepted identity, and the stored value is dropped. A change of the name alone does not touch it. When the access certificate names the organisation by neither the stored nor the computed identifier, a change applied without review that needs a registration certificate is not applied (`ErrAccessCertificateNamesAnotherOrganisation`): the declarant is told that the access certificate does not carry the identifier of the record, nothing is stored as a refused submission, and the audit row `REQUEST_NOT_APPLIED` records it; a change that an operator accepts issues an access certificate that names the organisation.

## 6. Lifecycle of a registered WRP

```mermaid
stateDiagram-v2
    [*] --> REGISTERED: CREATE request applied
    REGISTERED --> SUSPENDED: supervisory body (mandatory) · the WRP itself (mandatory) · operator (Art. 9(2), after assessment)
    SUSPENDED --> REGISTERED: suspension lifted
    REGISTERED --> CANCELLED: supervisory body · WRP (DEREGISTER) · operator (Art. 9(2))
    SUSPENDED --> CANCELLED: same
    CANCELLED --> [*]
```

### 6.1 Grounds for suspension or cancellation (Art. 9)

| Origin | Ref. | Nature |
|---|---|---|
| Request of a supervisory body | Art. 9(1) | **Mandatory** |
| Request of the WRP itself | Art. 9(3) | **Mandatory** |
| Inaccurate, outdated or misleading information | Art. 9(2)(a) | Optional, after assessment |
| Non-compliance with the registration policy | Art. 9(2)(b) | Optional, after assessment |
| **WRP that requests more attributes than it registered** | Art. 9(2)(c) | Optional, after assessment |
| Other infringement of the law linked to the WRP role | Art. 9(2)(d) | Optional, after assessment |

### 6.2 Proportionality assessment (Art. 9(4))

For the optional cases, the operator fills in a form **before** deciding. They assess:
- the impact on the fundamental rights, security and privacy of users;
- the seriousness of the disruption caused;
- the costs for the WRP and for users;
- whether or not the WRP is informed beforehand.

The assessment is kept with the decision.

### 6.3 Effects

| Transition | Certificates | Public API | Notification (Art. 9(5)) |
|---|---|---|---|
| → `SUSPENDED` | All revoked (CRL + status list) (Art. 9(6)) | Still visible, status displayed; `check-intended-use` answers `false` | **Within 24 h**: WRP, WRPAC provider, WRPRC provider, with **grounds and means of redress** |
| `SUSPENDED` → `REGISTERED` | New certificates and new key pairs (revoked ones are not reactivated) | Active status | WRP |
| → `CANCELLED` | All revoked | Kept and visible with the cancelled status | **Within 24 h**, as for suspension |

**Stored status.** The status of an organisation is read in its normalised form everywhere (`ACTIVE`, an empty value and spaces or case around `REGISTERED` read as `REGISTERED`; `REVOKED` reads as `CANCELLED`): the pages, the counters of certificates, the signed record and the public check. A value that is none of the three statuses is shown as "Unknown status", never as registered; the public check answers `isRegistered: false` for it, and the signed public record is left out (`GET /wrp/{id}` answers `404`, the list omits it), because the format has no status that says "unknown".

**Server-side guard.** Applying a request never lifts a suspension and never takes a WRP out of the `CANCELLED` state: the application is refused (`ErrWRPNotActive`, 409 for the operator), and submitting a use or a domain change on a WRP that is not `REGISTERED` answers 409. Only the operator lifting the suspension moves a WRP from `SUSPENDED` to `REGISTERED`. The WRP itself suspends from `REGISTERED` and cancels from `REGISTERED` or `SUSPENDED`; any other request answers 409.

Since the registrar is itself the WRPAC and WRPRC provider, the notification to these providers is an internal event, but it is **recorded** to prove that the deadline was met. Notifying the WRP is mandatory, by e-mail or failing that in its area, with a timestamp (see `NOTIFICATIONS.md`).

**Order of the steps and failures.** `applyLifecycleAction` checks the transition against the stored status on the server, whatever the page offers: a suspension from `REGISTERED` only, a lifting of the suspension from `SUSPENDED` only, a cancellation from `REGISTERED` or `SUSPENDED`. Anything else answers `409` with a translated message and changes nothing (no history entry, no notice, no audit row); an unknown action answers `400`. A cancelled registration is final: the operator's page offers no action for it, and the administration tool does not offer to register it again. The transition is checked on the record as stored at the start, and again when the status is saved: the previous status of the history entry is the stored one, never a copy read earlier. A resumption is refused by the issuance service itself (`ErrWRPNotSuspended`, a conflict, `409` in the portal) unless the record read under its lock is `SUSPENDED`, whoever calls it, so a cancelled or a registered organisation is never resumed; a suspension or a cancellation that finds valid certificates after its revocation (a resumption completed in between) revokes them again before saving the status. The certificates are handled first (revoked for a suspension or a cancellation, issued for a resumption); the status, the history entry (which keeps the account that applied the change and the reference of the supervisory body, or, when an operator records that the organisation itself asked for the change, the reference of that request, which is mandatory on that route: that origin needs neither a supervisory body nor a proportionality assessment, so it must be written down), the audit row (`WRP_SUSPENDED`, `WRP_RESUMED`, `WRP_CANCELLED`) and the notices are then saved in one transaction. A failure of the revocation leaves the status unchanged; a failure of the last step after a suspension or a cancellation leaves the certificates revoked and the status unchanged, so that the same request completes. A resumption whose last step fails revokes the certificates it just issued and puts the organisation back to `SUSPENDED`. Every failure writes an audit row with result `FAILURE`. A revocation that is committed but whose lists could not be published (`ErrPublicationPending`) is not a failure: the status is recorded, the audit row says `SUCCESS`, and the operator, the organisation (on its certificates page) and the callers of the test API and of the debug tools are told that the publication is pending; the periodic job publishes the lists (`docs/CRL-RENEWAL.md`). The same holds when the undoing of a failed resumption cannot publish its revocations: the certificates stay revoked and the organisation goes back to `SUSPENDED`.

**Where the notices are queued.** One function, `applyLifecycleAction` (`pkg/ui/handler.go`), applies every suspension, cancellation and resumption, whatever the route: the operator, the organisation itself (origin `WRP_SELF`, Article 9(3)) and the administration tool. It queues the notices of Article 9(5) in the same transaction that saves the history entry of the change, so that a change is never recorded without its notices (and the other way round); an error while queuing is returned to the caller, never dropped. Delivery is the job of the outbox worker (`NOTIFICATIONS.md`), which is never waited for by the request.

- **Suspension and cancellation, whatever the origin**: one notice to each address among the declared contact of the organisation, the e-mail of its legal representative and the contact of each of its services (each address once), one to the provider of access certificates (WRPAC) and one to the provider of registration certificates (WRPRC). The organisation is notified also when it asked for the measure itself: this is the safe default. Whether the regulation requires the notice in that case is for the maintainers to decide; the constant `notifyWhenOrganisationAsked` in `pkg/ui/handler.go` is the only thing to change.
- **Lifting of a suspension (resumption)**: a notice to the organisation only (to each of those addresses). The providers receive nothing: there is no certificate for them to revoke, and the new certificates are issued by the registrar.
- The date of the notification is recorded in the history entry (`notifiedWrpAt`, `notifiedProvidersAt`) only once the mail server accepted the notice. `notifiedWrpAt` is set when the first contact of the organisation accepted its notice; `notifiedProvidersAt` is set when **both** providers accepted theirs. A notice that is refused permanently, or that has no valid address, is shown as undelivered on the operator page.

### 6.4 Revocation of one certificate by an operator

When an operator revokes a single certificate (the WRPRC of one intended use, or the WRPAC), the measure **stands**: a later change of the organisation, whatever it is, and the periodic renewal do **not** issue it again, and any other certificate whose content would change needs an operator's confirmation (§2). The operator gives a **reason code** and a **reason text** (both required, the server refuses a revocation without them and has no default): `keyCompromise`, `cessationOfOperation` (the use or the service is withdrawn), `privilegeWithdrawn` (a measure of the operator), `affiliationChanged` or `superseded`; they are the RFC 5280 reasons and the code is the one written on the CRL for an access certificate (the status list of registration certificates carries only the revocation bit). The code and the text are kept with the measure and shown to the operator who later confirms a change of that use. The withdrawal is audited (`REVOKE_SINGLE_CERTIFICATE`, with the real role of the account) in the same transaction as the measure: if the revocation list or the status list cannot be published afterwards, the measure and its row exist, the operator is told that the certificate is withdrawn and the publication pending, and the periodic job publishes the lists again, with the reason that the operator gave (it is stored with the measure). The certificate carries the mark (`operatorHold`) until an operator lifts it from the record page, after reading what will be signed (§2), with a reason (`CERTIFICATE_HOLD_LIFTED` in the audit log, with the digest that was approved, the identifiers of what was issued and the real role of the account). **A lift is all or nothing**: the measure is cleared in the same transaction that records the certificate issued in its place, so when that certificate cannot be issued nothing is written and the measure stays. When the same use is withdrawn through several certificates (one for each intermediary, or an earlier withdrawal that was never lifted), one lift acts on **all** of them: the page says so and lists them, one certificate is issued for each intermediary, and each measure cleared has its own `CERTIFICATE_HOLD_LIFTED` row; the digest covers every intermediary of the use. The lift is **refused**, with a message that says why and with the measure unchanged, when the organisation has no valid access certificate (no registration certificate can be signed without one, and a new access certificate is delivered to the declarant: the page offers no lift form and says so), when the organisation is suspended or cancelled (a certificate signed at the end of a suspension would not be what the operator saw: the measure is lifted after the resumption, which still holds the certificate back, on the content shown then; the measure on an access certificate can be lifted during a suspension, since the resumption is refused while it stands), and when the issuing fails (the lift can be done again). The success message says what happened: a certificate was issued, or nothing had to be issued (the use is no longer in the record, or a valid certificate covers it). The periodic renewal does not pick up a lifted certificate that was never issued, since it renews only valid certificates that are about to expire: that is why a lift never leaves the measure cleared without the certificate. With several intermediaries, the measure on the certificate through one of them does not revoke the valid certificate of the same use through another: its renewal is left to an operator (`RENEWAL_HELD`), and it stays valid until it expires. The resumption of a suspended WRP issues the certificates again except those held; a held WRPAC refuses the resumption (`ErrCertificateOnHold`) until it is lifted. A certificate revoked before this rule existed is not marked and can be issued again by a later change.

The public check `GET /wrp/check-intended-use` follows the measure: for an intended use whose registration certificate an operator withdrew (through any intermediary) and has not given back, the signed answer is `isRegistered: false, valid: false` with the details "The registration certificate of intended use ... was withdrawn by an operator", as for a suspended or cancelled organisation; once the measure is lifted the use is valid again. A use is matched by its service and its identifier. The public record (`GET /wrp/{identifier}`) still lists the use with its declared status: the withdrawal is shown by the certificate history and by the status list, not by the record; a verifier that wants the answer of the registrar for one use asks the check.

## 7. After-the-fact monitoring (replaces the prior proportionality review)

| Event | Action |
|---|---|
| New use or new sensitive attribute published | Added to the operator's **monitoring table**, without blocking |
| Report (user, wallet, DPA) of a WRP requesting data it did not register | A case is opened; suspension possible under Art. 9(2)(c) after assessment |
| Request of a supervisory body | Immediate suspension or cancellation (Art. 9(1)) |
| Request to revoke a certificate by a stakeholder (WRP, supervisory body, DPA) | Revocation and publication within 24 h (Annex IV §3(g), Annex V §3(f)) |

## 8. Maintenance events (without a request)

| Event | Action |
|---|---|
| WRPAC expires within 30 days, or has expired | The periodic job writes a warning to the log and one audit row (`ACCESS_CERTIFICATE_EXPIRING`, then `ACCESS_CERTIFICATE_EXPIRED`) for each access certificate and state. **No message is sent to the holder**, and the access certificate is not renewed by the registrar: until a new one is issued (a change of the organisation, or the operator), the registration certificates of that organisation cannot be renewed |
| WRPRC close to its `exp` (30 days) | Automatic re-issuance by the periodic job if the WRP is registered, has a valid WRPAC and the certificate is not held by an operator. Each certificate is renewed on its own: under an operator measure, one that is not a pure renewal (§2) is left as it is and reported (`RENEWAL_HELD`), the others are renewed. An organisation whose access certificate cannot sign them (none is valid, or its subject does not name the organisation by the identifier of its record) is not renewed and nothing is issued in the background: a `WARN` line is written at each run, the audit row `RENEWAL_BLOCKED` once for each access certificate and reason, and the operator page of the organisation says so, until an operator accepts a change that issues a new access certificate. The job runs every 6 hours (first run at the first tick after start-up), with a time limit of 10 minutes, on **one replica at a time** (database advisory lock `RunExclusive`; a replica that finds it running does nothing). It reads the certificate histories of the register, not the memory of the replica |
| Intended use whose `revokedAt` is reached | Revocation of the corresponding WRPRC |
| Private key not downloaded after 7 days (`security.keyRetentionDays`) | The key is purged; the certificate will have to be renewed |
| Certificate revoked or expired while its private key was never downloaded | The key is purged |
| Response deadline of a request exceeded | Alert to the operator |

The end of validity of a registration certificate (one year after issue) is **not** bounded by the end of the access certificate or of the registration certificate signer. The access certificate is checked when the registration certificate is issued (valid, same organisation identifier), not afterwards; and a bound would make the periodic job replace the certificate at every run during the last 30 days of the access certificate (which the registrar does not renew in the background) or of the signer. Bounding it needs a renewal that skips a certificate whose replacement could not last longer; until then, rotate the signer well before its end, and renew the access certificate before it expires.

## 9. Retention (Art. 10)

All the versions of every WRP, all the requests, all the issued certificates (including revoked and expired ones) and the audit log are kept for **10 years**. There is no physical deletion during that period. The only exception is the WRPs' private keys, purged after download, which are not information provided by the WRP.

## 10. Structure of a request (file)

```json
{
  "requestId": "req-2026-000123",
  "type": "UPDATE_IDENTITY",
  "wrpIdentifier": "FR-SIREN-000000018",
  "status": "UNDER_REVIEW",
  "submittedBy": "alice@acme.example",
  "submittedAt": "2026-10-14T10:12:00Z",
  "responseDueAt": "2026-10-28T10:12:00Z",
  "assignedTo": "operator-01",
  "baseVersion": 7,
  "baseContent": "3f1c…",
  "heldReason": "",
  "proposed": { "...": "complete proposed WalletRelyingParty" },
  "evidence": [
    { "kind": "power_of_attorney", "file": "evidence/req-2026-000123/mandate.pdf" },
    { "kind": "entitlement_source", "ref": "FR TL – QEAA service #42" }
  ],
  "checks": [
    { "id": "identifier_checksum", "block": "identity", "result": "OK" },
    { "id": "other_register_absence", "block": "identity", "result": "OK", "detail": "BE, DE, NL queried" },
    { "id": "privacy_policy_reachable", "block": "transparency", "result": "WARN", "detail": "HTTP 403" }
  ],
  "history": [
    { "at": "2026-10-14T10:12:00Z", "by": "alice@acme.example", "from": "DRAFT", "to": "SUBMITTED" }
  ],
  "comments": [],
  "decision": null
}
```

`baseContent` (digest of the registered content the request was prepared on) makes it possible to detect that a WRP changed between submission and decision: the operator must then have the request rebased. `baseVersion` is the version it was prepared on (and what decides for a request filed before `baseContent` existed). `alternateBaseContents` lists other registered contents the request may be applied on (the identity part of a mixed request, §0). `heldReason` is set when the change was held for an operator instead of being applied (§0).

## 11. Write endpoints of the JSON API

Two endpoints do through JSON what the portal does through its forms, with the same checks.

| Endpoint | Caller | What it needs |
|---|---|---|
| `POST /wrp?mandateRef=<reference>` | declarant only (operator and administrator accounts are refused with `403`, as in the portal) | The declaration (TS5 data model) of a WRP that is **not registered yet**. `mandateRef` is the reference of the representative's mandate and is recorded as evidence. |
| `POST /api/requests/{id}/decision` | operator or administrator, never the author of the request | `{"decision": "ACCEPTED" or "REFUSED", "reason": "...", "checks": {...}, "confirmMeasures": ["..."]}`. An acceptance that would issue or replace a certificate that is not a pure renewal (a new or changed intended use, a new service, a provider certificate, or a change of a field the certificates carry) for an organisation that has a certificate under an operator measure (§2) answers `409` with a JSON body (`{"error": "measure_confirmation_required", "message": "...", "measures": [{"serviceId", "intendedUseId", "intermediaryId", "changed", "withdrawn": {...}, "contentDigest", "content": [{"field", "value"}]}]}`) that lists every certificate to confirm with the content to be signed; `confirmMeasures` takes the `contentDigest` of each (the digest of the lift page), and a digest of other content is refused. An acceptance needs every criterion of the review grid confirmed in `checks` (`check_legal_name`, `check_identifiers`, `check_url`, `check_mandate`, `check_entitlements`, `check_intermediary`, `check_no_other_registration`, and `check_annex3_status` when an Annex III entitlement is requested). A refusal needs a `reason`. The decision has the effects of one taken in the portal: the declarant gets the notice of the new status (and, for an acceptance, the notice that the certificates are ready), and the means of appeal of the deployment are stored with the decision (`decision.appeals`) and, for a refusal, added to the reason. |

`POST /wrp` applies the rule "one open request per organisation" to each submitting account: an open request filed by another account for the same identifier does not block the real declarant (anyone who is signed in can file a request for an identifier that is not theirs). The operators see every open request, and the audit row of the submission records `otherOpenRequests`, the number of open requests of other accounts for the same identifier. The checks and the insert are one step per account, also across replicas (with PostgreSQL, under an advisory lock of the account held for these statements only, not while the catalogue is called). An account may have at most 20 open identity requests (creations and identity changes), counted by the account that filed them, not by the contact address of the declaration; the portal applies the same limit. There is no API route that changes an existing organisation: a change that goes beyond the daily limit of changes applied without review is held for operator review in the portal.

The portal's creation form applies the same rule: only an open request that the account can read (its own, or one of an organisation it is linked to) stops it, and only then is the request named; another account's request is neither mentioned nor in the way. A declarant keeps access to the registration request they filed while its organisation is not registered; an account unlinked from an organisation loses the other requests it filed for it.

Both require `Content-Type: application/json`. A caller authenticated by a session cookie also sends the CSRF token of the session in the `X-CSRF-Token` header; a caller that uses an API key or a bearer token does not.

| Answer | Meaning |
|---|---|
| `202` | `POST /wrp`: the request is recorded and sent for review. |
| `400` | Malformed body, unknown field, missing mandate reference, missing criterion or reason. |
| `403` | Missing or wrong CSRF token, role not allowed, or decision on one's own request. |
| `409` | The WRP is already registered, or the same account already has an open request for it (an open request of another account does not block); the request was already processed; the WRP changed since the request was prepared; a declared domain name is not validated; another organisation of the register has one of the identifiers; the certificate is held by an operator measure. |
| `415` | The content type is not `application/json`. |
| `422` | `POST /wrp`: a blocking automatic check failed. The request is recorded as `AUTO_REJECTED` (up to 20 per account and hour, then `429`), nothing is sent for review, and `failedChecks` lists what to correct. |
| `429` | `POST /wrp` and the portal form: the account already has 20 open registration requests, or has had 20 submissions refused by the automatic checks in the last hour (a refusal over the bound is not stored), or sends more than 10 filings a minute. |
| `503` | Decision: the issuance service is not available; the request is unchanged. |
