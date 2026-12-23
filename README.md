<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# EUDI Registrar

A national registrar of Wallet-Relying Parties (WRP) for the European Digital Identity Wallet (EUDI Wallet),
following Implementing Regulation (EU) 2025/848, the ARF TS5 specification, ETSI TS 119 475 and
ETSI TS 119 411-8.

The registrar:

- keeps the register of WRPs and reviews their registration requests (declarant portal, operator area,
  administrator area);
- exposes the public TS5 API, whose responses are signed as JWS;
- issues X.509 access certificates (WRPAC) and registration certificates (WRPRC), and publishes their
  revocation (CRL and Token Status List).

> **Project status.** Pre-release software, published under the European Union Fair License 1.0 with the EUPL 1.2 as
> future licence ([Licence](#licence)). Until the second anniversary of the date on which a version was made
> available, that version is source-available under terms that restrict competing use and is not under an open-source
> licence as the Open Source Initiative defines the term. It is built to follow the
> specifications named above. It is **not a certified product**: no certification, conformity assessment or
> accessibility audit has been carried out. An instance becomes an official register only when a Member State designates
> it; until then, the portal presents itself as a technical demonstrator.
>
> The legal pages of the portal (legal notice, personal data, cookies, accessibility, registration policy) are written for
> a French deployment (French law and bodies are named) and for the default country `FR`. A deployer outside France, or any
> deployer, must review and replace them with its own texts (`pkg/i18n/locales/*/legal.json`) before going live, and
> publish its own accessibility statement.

## Getting started locally

Requirements: Go 1.26 or later.

```bash
make test   # local unit and integration tests
make run    # generates a throwaway PKI in dev/pki, then starts the registrar on http://localhost:8080
```

`make run` sets `REGISTRAR_ENV=local`, listens on `127.0.0.1` only (a local, dev or test environment never listens on
another address unless `REGISTRAR_HOST` says so, and then logs a security warning), and uses file storage (`data/`),
demonstration data (fictitious
organisations) and the mock sign-in (`REGISTRAR_AUTH_MODE=mock`, refused outside a local environment): you sign in to the portal with the
demonstration accounts. No identity provider is enabled by default. To use one (Microsoft Entra ID, Keycloak
or Google), configure it explicitly (see `docs/AUTH.md`) and run `REGISTRAR_AUTH_MODE=oidc make run`. The
PKI in `dev/pki` is created by `go run ./cmd/devpki`: its keys are not protected and must never be used in a
real deployment.

The four demonstration accounts of `make run` are in `data/seed/users.json`: `alice` and `bob` (declarants),
`claire` (operator) and `admin` (administrator). They exist only with the mock sign-in of a local run: a production
environment refuses the mock sign-in and creates no demonstration data.

Without an attestation catalogue, a visitor can still browse the public pages, the public register and the TS5 API,
sign in with each account, read the demonstration organisations, work through the operator queue and the
administrator pages, and file a request that asks for no attestation. A request that asks for an attestation fails its
automatic checks, and the attestation pickers of the request form stay empty, until `CATALOG_BASE_URL` points to a
service that follows `docs/CATALOGUE-API.md`. The address itself may not be empty: the registrar refuses to start
without one. `config.yaml`, which `make run` reads, gives `http://localhost:8090`; nothing listens there unless you
run a catalogue on that port, and the registrar starts all the same.

| Address | Content |
|---|---|
| `http://localhost:8080/` | portal |
| `http://localhost:8080/api` | OpenAPI documentation of the TS5 API (English only) |
| `http://localhost:8080/wrp` | signed list of WRPs (TS5 API) |
| `http://localhost:8080/.well-known/jwks.json` | verification keys |
| `http://localhost:8080/crl/ca-wrpac.crl` | CRL of the access certificates |
| `http://localhost:8080/status/wrprc.jwt` | status list of the registration certificates (`Content-Type: application/statuslist+jwt`, the media type of the JWT form of a Token Status List) |

## Runtime dependencies

| Dependency | Role | Required |
|---|---|---|
| PostgreSQL | storage | yes in production (`REGISTRAR_DB_*`); file storage in development |
| Attestation catalogue | validation of the requested attestations and attributes (`CATALOG_BASE_URL`); the contract of the service is in [`docs/CATALOGUE-API.md`](docs/CATALOGUE-API.md). **No implementation is shipped in this repository** | the address may not be empty (the registrar refuses to start without one; a production environment also needs `https://`). `config.yaml` gives `http://localhost:8090` to `make run`, where nothing listens unless you run a catalogue there. There is no degraded mode: without a reachable catalogue the registrar starts, but a registration request that asks for an attestation fails its automatic checks, and the attestation pickers of the request form are empty |
| PKI | certificates and signing keys (`REGISTRAR_CA_DIR`) | yes |
| OIDC provider | portal sign-in (`REGISTRAR_OIDC_*`) | not in development (`REGISTRAR_AUTH_MODE=mock`) |
| SMTP | notifications (`REGISTRAR_SMTP_*`); the mandatory notices (Article 9(5)) are queued in the database and sent when it is enabled | enable it in production: a production environment refuses to start with the gateway disabled unless `REGISTRAR_SMTP_ALLOW_DISABLED=true` acknowledges it (the mandatory notices then stay pending and the operator page reports them as undelivered) |

The key that encrypts the private keys kept by the registrar is supplied through `REGISTRAR_KEK`: 32 random bytes
written in base64 (`openssl rand -base64 32`) or in hex (`openssl rand -hex 32`). It is mandatory: the registrar has
no default key and refuses to start without it. In production a passphrase, a value of another size and a value
with a visible pattern (a repeated block, a counter, very few distinct bytes) are refused. Only a local
environment is given a random key, valid for the duration of the run, and accepts a shorter passphrase.
A value of **exactly 32 characters** is used as the key as it is, without the key stretching that every other passphrase
receives (base64 of 32 bytes is decoded; anything else is stretched with scrypt). The registrar warns at start-up when it
finds one (and says so when it has few distinct characters), and a production environment refuses it. Changing how a
stored key is derived would make the stored keys unreadable, so it is not changed. The keys kept are only those awaiting
download (they are purged once downloaded, or after `security.keyRetentionDays`): to move off such a value, change
`REGISTRAR_KEK` once they have been collected; a key encrypted under the old value cannot be read afterwards.

## Environments

The environment is read from `REGISTRAR_ENV` and from the generic `ENV` that a platform may set for its own purposes; `APP_ENV` or `env` in `config.yaml` count only when neither is set. `REGISTRAR_ENV` wins over `ENV`, and when they disagree and either one says production the registrar runs as production and logs a warning: a generic `ENV=dev` never turns a production registrar into a development one. A `config.yaml` that exists but cannot be read or parsed stops the server.
**Only an explicit `local`, `dev`, `development` or `test` is a development environment.** Anything else,
including an empty or unknown value (`prd`, `staging`) and the default, is **production**. The default is
production, so the container image, which sets nothing, runs as production.

| | development (`local`, `dev`, `development`, `test`) | production (everything else) |
|---|---|---|
| Storage | PostgreSQL or file storage | PostgreSQL only (`REGISTRAR_DB_*`) |
| Debug tools, test API (`REGISTRAR_DEBUG_TOOLS=true`) | allowed | refused at startup |
| Mock sign-in (`REGISTRAR_AUTH_MODE=mock`) | allowed, public URL on localhost only | refused |
| Demonstration data and seeded certificates | created at startup | never |
| Key-encryption key | random one if `REGISTRAR_KEK` is unset; any value accepted | `REGISTRAR_KEK` required: 32 random bytes in base64 or hex |
| Listen address | `127.0.0.1` unless `REGISTRAR_HOST` is set (a prominent warning is logged when it is not a loopback address) | `0.0.0.0` unless `REGISTRAR_HOST` is set |
| Development PKI (certificates with `DEMO` in the organisation or common name), default `REGISTRAR_WRPRC_PROVIDER_ORG` | allowed | refused at startup |
| Public URL (`REGISTRAR_PUBLIC_URL`) and OIDC redirect URIs | HTTPS, or HTTP on `localhost` / a loopback IP | the HTTPS address of the registrar: `localhost`, a loopback IP and plain HTTP are refused at startup |
| Signer (`REGISTRAR_PKI_SIGNER_URL`), OIDC issuers, catalogue (`CATALOG_BASE_URL`) | HTTP or HTTPS | HTTPS, unless `REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM=true` |
| Provider addresses of the mandatory notices (`REGISTRAR_WRPAC_PROVIDER_EMAIL`, `REGISTRAR_WRPRC_PROVIDER_EMAIL`), and `REGISTRAR_SMTP_FROM` when SMTP is enabled | placeholder `example.org` defaults | real addresses (one bare address each); `example.*`, `.test`, `.invalid`, `localhost` and every reserved or internal name (`.local`, `.internal`, `.corp`, `.lan`, `.home`, `.intranet`, `.private`, `.alt`, `.i2p`, `.onion`, `.localdomain`, `.arpa`) are refused at startup, by the same list of reserved names as a declared address (`.example`, `.test`, `.invalid`, `example.com`, `example.net` and `example.org` are refused in production only; the others everywhere) |
| Wording and name of the notices (`REGISTRAR_NOTIFICATION_PRODUCTION_WORDING`, `REGISTRAR_ORG_NAME`) | demonstrator wording (`[DEMO]`, "unofficial service") and the name `EUDI Registrar – Demonstrator` | `REGISTRAR_NOTIFICATION_PRODUCTION_WORDING=true` and an organisation name of your own; both are required at startup |

A deployer sets `REGISTRAR_ENV=production` (or leaves it unset), the PostgreSQL variables, `REGISTRAR_KEK`, an
HTTPS `REGISTRAR_PUBLIC_URL`, its own PKI, `REGISTRAR_WRPRC_PROVIDER_ORG` and the two provider addresses. The container
image sets no public URL: the registrar refuses to start in production until `REGISTRAR_PUBLIC_URL` is given. A
workstation sets `REGISTRAR_ENV=local` (`make run` does it).

### Network and transport settings

| Setting | Default | Effect |
|---|---|---|
| `REGISTRAR_HOST` (`server.host`) | development: `127.0.0.1`; production: `0.0.0.0` | address the HTTP server listens on |
| `REGISTRAR_PORT` or `PORT` (`server.port`) | `8080` | listen port (1 to 65535). When the public address is still the local one that the file gives (`http://localhost:8080`) and `REGISTRAR_PUBLIC_URL` is not set, the public address follows the port |
| `REGISTRAR_PUBLIC_URL` (`server.publicUrl`) | none in the image; `http://localhost:8080` in the development defaults | public address used in links, e-mails and certificates |
| `REGISTRAR_PUBLIC_RATE_LIMIT` (`server.publicRateLimit`) | `120` | number of requests per minute that one client address may send to the public routes (`/wrp`, `/`, `/services` and `/services/...`, `/trust`, `/login`, the policy and legal pages, `/policies/`, `/.well-known/`, `/crl/`, `/status/`, `/certs/`, `/api`, `/api/openapi.json`). The sign-in routes `/oidc/{provider}/login` and `/callback` have a counter of their own, at most 30 a minute (or this limit when it is lower), so that a callback over the limit never reaches the identity provider. Beyond it the registrar answers `429` with a `Retry-After` header. Every request is counted, whatever header or cookie it carries; only a request whose session or API key was **validated** is taken out of the count (a request from an address that is already over the limit is answered `429` without its API key or its session being looked up in the storage; a static file never looks the session up). Requests whose credential the registrar looked up and refused (a junk API key, bearer token or session cookie, an ended session) on the other routes are counted too: past 30 refused credentials a minute (or this limit when it is lower) an address is answered `429` before any credential is looked up. A session cookie that was never looked up (a static file) is not a refused credential. An `Authorization` header counts as a refused credential only when it is `Bearer <token>` (the only scheme the registrar reads: API keys `rk_...`, and the tokens of the mock sign-in) and no middleware accepted it; a header of another scheme, such as the `Basic` credential that the password gate of a pre-production proxy may forward on every request, is not read, is not counted and does not make the registrar forget an accepted session, so users behind such a gate can browse, sign in and work (the gate itself still does its own checking; if the gate sends a `Bearer` header of its own, the registrar sees a bearer token that it does not accept and counts it: have the gate strip it). A credential that was accepted from that address in the last 5 minutes is still served past the bound (the colleagues of a caller who sends junk, behind the same address, are not locked out): the table remembers only the credential that was accepted (the session cookie of the sign-in mode in use, or the key), never the other cookies or headers of the request, holds 10,000 entries, and drops the oldest first. A credential that was not accepted from the address in the last 5 minutes (a fresh sign-in, an API key on its first use) and every junk credential are answered `429` for as long as the address keeps sending refused credentials: each minute in which it sends about 30 of them starts the next lock, so one caller behind the same address (an office, a NAT) can stop the colleagues who have just signed in until it stops for a full minute. The registrar does not look a credential up past the bound to tell a valid one from junk, because that look-up is what the bound protects the storage from; the limit of the gateway in front of the registrar is the control against such a sender. Every `429` is the themed page for a browser, with `Retry-After`. An IPv6 address is counted by `/64`. The table holds 10,000 addresses; when it is full the one with the oldest window is dropped to make room. `0` disables the limit: the registrar logs a warning at start-up, and a production environment refuses to start with it (set a high number if a gateway in front does the limiting). **The limit is per replica and in memory** (with *n* replicas a client may send up to *n* times the limit, and a restart resets it): it protects a single instance from a careless client, it is **not** the control against abuse. The rate limit of the gateway or ingress in front of the registrar is the real control; set it there. The list `GET /wrp`, the home page `/` and the service list `/services` (all of them under this limit) also read the register through one cache of 5 seconds per replica (a suspension shows up to 5 seconds late); the two pages answer `503` when the register cannot be read. The cursor of `GET /wrp` pages on the identifier, so it stays valid when its organisation leaves the list; a cursor that was not issued by the list is refused with `400` (`invalid_cursor`). |
| `REGISTRAR_RESPONSE_LIFETIME` (`server.responseLifetimeSeconds`) | `3600` | how long a signed response of the public API (list, records) is valid after it is issued (claim `exp`), in seconds (1 to 86400). The TS5 specification does not fix a lifetime. |
| `REGISTRAR_CHECK_RESPONSE_LIFETIME` (`server.checkResponseLifetimeSeconds`) | `300` | the same for the signed answer of `GET /wrp/check-intended-use`, shorter by default: a positive answer must not outlive a suspension of the organisation by long. A verifier must not keep an answer beyond its `exp`; every signed answer carries `Cache-Control: public, max-age=N` with `N` at most 60 seconds and never beyond the `exp` of the answer (`no-store` when less than a second is left, and for an answer that is not `200`); a suspension still shows in the check up to 5 seconds late (cache of the register), and in an answer already issued until its `exp`. |
| `REGISTRAR_TRUSTED_PROXY_RANGES` (`server.trustedProxyRanges`) | empty | comma-separated CIDR ranges or addresses from which a reverse proxy connects (for example `100.64.0.0/10,169.254.0.0/16`). `X-Forwarded-For` (and `X-Forwarded-Proto`) is believed only from a peer inside these ranges. Empty means the loopback and the private addresses (RFC 1918, IPv6 unique local); a non-empty list **replaces** that default, so list the private ranges too when they apply. A prefix written in the IPv4-mapped form (`::ffff:10.0.0.0/104`) is read as the IPv4 range it stands for; a zone (`fe80::1%eth0`), a range that covers every address (`0.0.0.0/0`, `::/0`) and a list whose ranges together cover every address of a family (`0.0.0.0/1` with `128.0.0.0/1`) are refused at start-up. The start-up log states the ranges in force, and a warning (at most one a minute) tells when `X-Forwarded-For` arrives from a peer outside them: it is the sign of a proxy that is missing from this list, where every user would be counted as the proxy. A value of `X-Forwarded-For` that is not an address (`unknown`, an empty element) is never skipped to reach a value further left, which the caller could have written: the address of the connection is used. |
| `REGISTRAR_TRUSTED_PROXY_HOPS` (`server.trustedProxyHops`) | `1` | number of reverse proxies in front of the registrar that each append the address they saw to `X-Forwarded-For` (`0` to 10). The client address, used by the rate limit, the audit log and the sessions, is the value that many places from the right of the header; it is read only when the connection comes from a loopback or private address, otherwise (and when the header has fewer values) the address of the connection is used. Every `X-Forwarded-For` line is joined, in order, before the header is split, and a value may be `address`, `address:port` or `[IPv6]:port`; the registrar believes the header only when the connection comes from a loopback or private address, whatever the setting. The default `1` is one load balancer or ingress; behind a load balancer and then an ingress, set `2`. **When the registrar is reached without a proxy** (a published Docker port, a client inside the same cluster or private network, a local test), set `REGISTRAR_TRUSTED_PROXY_HOPS=0`: otherwise a client that connects from a private or loopback address chooses its own recorded address by sending the header. `0` trusts no header. A wrong value either gives one counter to every client (too small) or lets a caller choose its own address (too large). |
| `REGISTRAR_TRANSPORT_SECURED_BY_PLATFORM` (`transportSecuredByPlatform`) | `false` | declares that the platform protects the connections towards the signer, the OIDC issuers and the catalogue (a service mesh with mutual TLS, for example), so that a production registrar accepts `http://` URLs for them. A warning is logged at startup while it is on. Nothing in the registrar verifies the claim: set it only where it is true. |
| `REGISTRAR_STATUS_LIST_SIZE` (`wrprc.status_list_size`) | `131072` | number of entries of the WRPRC status list, between 16384 and 16777216. One entry is used per registration certificate issued and is never reused. A list already published is never made smaller. Issuance stops with an error when the list is full, and a warning is logged from 80 % of use. |
| `REGISTRAR_MAX_APPLIED_CHANGES_PER_ACCOUNT`, `REGISTRAR_MAX_APPLIED_CHANGES_PER_ORGANISATION` (`policy.maxAppliedChangesPerAccount`, `policy.maxAppliedChangesPerOrganisation`) | `100`, `50` | number of changes applied at once, without review (a change of transparency made in the portal), that one account may make, and that one organisation may receive whoever makes them, over a rolling 24 hours. They are counted in the storage under the lock of the account and of the organisation, with the bound on refused submissions; beyond a bound the portal answers `429` and nothing is stored. The file that comes with such a change is not kept (nobody reviews it); it is kept when the change is held for an operator. A value below 1 is refused at start-up. |
| `REGISTRAR_WRPRC_REISSUE_BUDGET` (`wrprc.reissue_budget`) | `50` | number of registration certificates that changes applied without review may issue for one organisation in 24 hours. Beyond it such a change, made in the portal, is held for review by an operator instead of being applied (an organisation has at most one held change; a further one is refused until that one is decided); changes accepted by an operator are not limited. No API route changes an existing organisation: `POST /wrp` only files the creation of an organisation that is not registered. |

A numeric or duration setting that is set and cannot be read (`REGISTRAR_PORT=80a`, `REGISTRAR_DB_PORT`, the pool sizes, the CRL periods, the signer time limit, the lifetimes, the limits) stops the start-up with a message that names the variable; it is never replaced by its default. Unset the variable to keep the default. The session limits of the database (`REGISTRAR_DB_STATEMENT_TIMEOUT` 5 minutes, `REGISTRAR_DB_LOCK_TIMEOUT` 30 seconds, `REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT` 15 minutes) take a Go duration, `0` for no limit, or `off` to send nothing (poolers; `docs/DB.md` section 4.6). Both are accepted in production, because a deployer may rely on them, and the server logs a warning at start-up for each limit that is removed this way. A boolean setting (`REGISTRAR_DEBUG_TOOLS`, `REGISTRAR_SMTP_ENABLED`, `REGISTRAR_NOTIFICATION_PRODUCTION_WORDING`, the `..._ENABLED` switches of the identity providers, `REGISTRAR_DB_ALLOW_OWNER`...) that is set must be `true`, `false`, `1` or `0` (any case, white space around it ignored): `ture` or `yes` stops the start-up with a message that names the variable, instead of being read as false. Values that are readable and make no sense are refused too: a port outside 1 to 65535, a response delay (`REGISTRAR_RESPONSE_DAYS`) of more than 365 days, CRL periods where `REGISTRAR_CRL_CHECK_INTERVAL` is not shorter than `REGISTRAR_CRL_REFRESH_AFTER` or where `REGISTRAR_CRL_REFRESH_AFTER` is not shorter than the 24 hours of validity of the list, or either of them is below 1 minute (the lists would be signed again without pause; `docs/CRL-RENEWAL.md`), a public rate limit between 1 and 9 requests a minute (`0` still turns it off outside production), a retention of delivered notices above 3650 days (`0` keeps them), and an idle-in-transaction limit of the database (`REGISTRAR_DB_IDLE_IN_TRANSACTION_TIMEOUT`) between 1 ms and 11 minutes (the claim of a periodic job holds a transaction open for up to 10 minutes; `0` and `off` are accepted).

### Storage, PKI and appearance settings

| Setting | Default | Effect |
|---|---|---|
| `REGISTRAR_DATA_DIR` (`paths.dataDir`) | `./data`; `/app/data` in the image | directory of the file storage (development) and of the demonstration seed (`seed/`). With PostgreSQL the registers, the CRL and the status list are kept in the database, not in this directory |
| `REGISTRAR_CA_DIR` (`paths.caDir`) | none in production; `/etc/registrar/pki` in the image | directory of the PKI material: one sub-directory per name below, read at startup. The registrar refuses to start when a file is missing or a chain does not verify |
| `REGISTRAR_REGISTER_SIGNER` (`pki.registerSignerName`) | `registrar-signer-v1` | name of the key and certificate that sign the answers of the TS5 API (always a local key) |
| `REGISTRAR_WRPAC_CA` (`pki.wrpacCaName`) | `ca-wrpac-v1` | name of the authority that issues the access certificates and signs their CRL |
| `REGISTRAR_WRPRC_SIGNER` (`pki.wrprcSignerName`) | `wrprc-signer-v2` | name of the key and certificate that sign the registration certificates |
| `REGISTRAR_STATUSLIST_SIGNER` (`pki.statusListSignerName`) | `wrprc-statuslist-signer-v1` | name of the key and certificate that sign the status list |
| `REGISTRAR_WRPRC_POLICY_ID` (`pki.wrprcPolicyId`) | `0.4.0.19475.3.1` | policy identifier written in the registration certificates |
| `REGISTRAR_WRPRC_STATUS_FORMAT` or `REGISTRAR_STATUS_FORMAT` (`wrprc.status_format`) | `flat` | shape of the `status` claim of a registration certificate: `flat` (`idx` and `uri`), `tsl` (`status_list` with `idx` and `uri`, as in the Token Status List draft) or `both` |
| `REGISTRAR_PKI_SIGNER_MODE` or `PKI_SIGNER_MODE` (`pkiSigner.mode`) | `local` | `local`: the registrar signs with the keys of `REGISTRAR_CA_DIR`; `remote`: the access certificates, the registration certificates and the status list are signed by a remote signer, and only the certificates of those three names are needed locally. **The signing service is not part of this repository**: the mode needs one that you provide, and the end-to-end test of it (`PKI_SIGNER_E2E_DIR`) needs the sources of one |
| `REGISTRAR_PKI_SIGNER_URL` or `PKI_SIGNER_URL` (`pkiSigner.url`) | none | address of the remote signer; required when the mode is `remote` |
| `REGISTRAR_PKI_SIGNER_TIMEOUT` or `PKI_SIGNER_TIMEOUT` (`pkiSigner.timeout`) | `5s` | time limit of one call to the remote signer (a Go duration such as `10s`); a call is never retried |
| `REGISTRAR_BRAND_MODE` (`brandMode`) | `idakto` | theme of the portal; `idakto` is the only theme shipped and the only accepted value. An empty value means `idakto`; any other value stops the start-up with a message that names the variable and the accepted values. The theme mechanism allows other themes to be added under `pkg/ui/templates/themes/` |
| `REGISTRAR_SUPERVISORY_AUTHORITY_NAME`, `REGISTRAR_SUPERVISORY_AUTHORITY_URI` (`deployment.supervisoryAuthorityName`, `deployment.supervisoryAuthorityUri`) | `Data protection supervisory authority`, `https://supervisory-authority.example` | data protection supervisory authority proposed in the request form and recorded when a declarant leaves the fields empty. The defaults are neutral placeholders, shown as a link on the public page of a registration: **a production environment refuses to start while the name or the address is empty or still the placeholder** (the name is compared whatever its spacing, case or final dot; the address must be an `https://` address whose host is neither the placeholder host, with or without `www.`, nor under a reserved name: `.example`, `.test`, `.invalid`, `.localhost`). Set the authority of your country (the form also fills in a few known authorities when the country is changed) |
| `REGISTRAR_RIGHTS_CONTACT` (`deployment.rightsContact`) | none | e-mail address to which the persons concerned address their requests about their personal data, shown on the personal-data page. **A production environment refuses to start without it** (or with an address of a reserved or example domain). Outside production an empty value is accepted, and the page then says that the operator of the deployment has published no contact |
| `REGISTRAR_REPORT_CONTACT` (`deployment.reportContact`) | none | e-mail address to which a breach of the conditions of registration (for instance a request for data beyond the declared purposes) is reported, shown on the general access policy page, which every registration certificate points to. Optional: when it is empty the page says that the operator of the deployment has published no contact for reports. An address that is set must be a single valid address, and not on a reserved or example domain in production |

`REGISTRAR_KEK_SECRET` is read when `REGISTRAR_KEK` is not set. The client secrets of the identity providers are
also read from `REGISTRAR_OIDC_PROVIDERS_<PROVIDER>_CLIENT_SECRET` and `OIDC_<PROVIDER>_CLIENT_SECRET`, and the
Google client identifier and switch from `REGISTRAR_OIDC_PROVIDERS_GOOGLE_CLIENT_ID` and
`REGISTRAR_OIDC_PROVIDERS_GOOGLE_ENABLED`. These names exist for older deployments: prefer the ones of the tables (`docs/AUTH.md` for sign-in, `docs/NOTIFICATIONS.md`
for mail, `docs/DB.md` for PostgreSQL).

On SIGTERM or SIGINT the server stops accepting connections, lets the requests in progress finish (up to 30 s),
stops the background jobs (CRL renewal, key purge, notification worker) and closes the database. The worst case is 60 s (30 s for the requests, 15 s for the key purge, 15 s for the mail delivery in progress): set `terminationGracePeriodSeconds` to at least 75 on Kubernetes (docs/DB.md, section 4.5).

The server closes slow connections (header timeout 10 s, read and write 2 min), limits request bodies to 1 MB, except the
registration form of a signed-in declarant, which may carry the mandate file (12 MB). A request without a valid session to a
route of the signed-in areas is answered without its body being read, and large uploads in progress are
bounded (8 in all, 1 per account, 3 per client address; beyond that `503` or `429` with `Retry-After` and the themed page; a request without a valid CSRF token, in the header or in a field before the file, takes no slot; a sender that stops sending for 20 seconds loses its connection), adds `Strict-Transport-Security` on requests received
over HTTPS and `Cache-Control: no-store` on every signed-in page, API answer to a signed-in caller and key download, and on every HTML page for an anonymous caller as well (the language of a page follows the query, a cookie and `Accept-Language`, so a shared cache must not keep one for everybody); the signed answers, the lists and the files keep the `Cache-Control` of their own handler. The access log
records the method and path only, never the query string.
A NUL character is refused with `400` before any handler runs, so that both storages hold the same data (PostgreSQL cannot store one): in the path and the query string of any request, in the field names, the values and the file names of a form sent by a signed-in user (URL-encoded or `multipart/form-data`; the registration form, which may carry a large file, checks its fields and the name of its file itself), and in every text of the declaration sent to `POST /wrp`, where any other control character except a line break and a tab is refused as well. The single-line texts typed by an operator or an administrator (references, short reasons, the fields of an invitation) refuse every control character, line breaks and invisible or bidirectional formatting characters included; the texts written on several lines keep their line breaks and tabs. Bytes that are not valid UTF-8 are refused with `400` in the same places: in the path and the query string of any request, in the field names, the values and the file names of a form sent by a signed-in user, and in the body of a declaration sent to `POST /wrp` or to the creation route of the test API, before it is decoded (a JSON decoder would replace them silently). The JSON body of a declaration (`POST /wrp`, and the creation route of the test API) may nest objects and arrays at most 32 levels deep (the deepest declaration of the seed data has 11): a deeper one is refused with `400` before it is decoded, and a claim path typed into the registration form that nests deeper than that is not read as JSON. A request is stored only if it can be decoded again: `SaveRequest` encodes the record, decodes it, and refuses with `ErrUnreadableRecord` one that fails. The repository refuses a NUL character itself (`ErrNULCharacter`) only in `SaveWRP`, `SaveRequest` and `SaveUser`, and treats one as "not found" in the PostgreSQL look-ups `GetWRP`, `GetWRPVersion`, `GetRequest`, `LockRequest`, `LockRequestForReview`, `GetUser` and the look-up of a user by e-mail address, and `GetUserByIdentity`; the other methods that take a text do not check it, and rely on the router and the handlers. The JSON route, the registration form and the test API answer `400`, not `500`, when a storage refuses a request for one of these two reasons.
The content security policy of the portal allows script from the registrar's own origin only (`script-src 'self'`): the pages carry no inline script and no inline event handler, their code is in `pkg/ui/static/` and elements name their handlers in `data-action`, `data-on-change`, `data-confirm` and `data-modal-open` attributes. A test refuses a template that brings one back.

## Container image

```bash
docker build -t eudi-registrar .
```

The image holds the binary and the demonstration seed, no key and no secret, and runs as an unprivileged user.
It sets no environment, so it runs as production: give it the PostgreSQL settings, `REGISTRAR_KEK`, an HTTPS
`REGISTRAR_PUBLIC_URL`, `CATALOG_BASE_URL`, the settings of the table of [Environments](#environments), and mount
the PKI read-only on `/etc/registrar/pki`. Run the migrations once per release before the replicas start:

```bash
docker run --rm --env-file registrar-owner.env eudi-registrar migrate up
docker run -d -p 8080:8080 --env-file registrar.env -v /srv/registrar/pki:/etc/registrar/pki:ro eudi-registrar
```

`registrar-owner.env` holds the owner role of the database, `registrar.env` the application role (docs/DB.md);
neither file belongs in a repository. The base images of the `Dockerfile` are named by tag (they could not be pinned from a local read: no digest of the multi-platform index is available without pulling); for a release build, pin each one by digest as the `Dockerfile` says.

## Commands

```bash
registrar                      # starts the server
registrar migrate up|status    # PostgreSQL migrations, owner role, run once per release before the replicas start (never applied at startup; concurrent runs are serialised)
registrar db check             # checks the connection and the schema
registrar admin bootstrap --email <address>   # creates (or resets) the first administrator as `invited`; refuses an existing declarant or operator account unless --promote-existing confirms the promotion: the first OIDC sign-in links the identity and activates it (no default address; a reset account loses its identities, sessions and API keys)
registrar admin apikey ...     # API keys
registrar audit verify         # verifies the audit log chain
```

`admin` and `audit` follow the rule of the server: in a production environment they need the PostgreSQL settings
and never fall back to file storage. A `config.yaml` that cannot be parsed stops the server and these commands.

## Tests

| Command | Scope |
|---|---|
| `make test` | all tests; those that need PostgreSQL are skipped if it is not reachable on `127.0.0.1:54329` |
| `make test-postgres` | all tests, with a throwaway PostgreSQL started by Docker |
| `make test-catalog-e2e` | with a catalogue: `CATALOG_E2E_URL` (running instance) or `CATALOG_E2E_DIR` (sources) |
| `make test-keycloak-e2e` | with a local Keycloak started by `scripts/setup-keycloak.sh` from `docker/keycloak/compose.yaml`: it imports the `eudi` realm (`docker/keycloak/realm-eudi.json`) and generates the test credentials in `.secrets/keycloak-test.env` (git-ignored); the realm is served on `http://localhost:8081/realms/eudi` |
| `PKI_SIGNER_E2E_DIR=<sources> PKI_SIGNER_E2E_PACKAGE=<command package> go test ./pkg/issuance/` | with a remote signer built from its sources (the directory, and the Go package of its command in it, for example `./cmd/signer`); the signer is not part of this repository, so the test skips without these variables |

## Repository layout

| Directory | Content |
|---|---|
| `cmd/server` | the registrar |
| `cmd/devpki` | development PKI generator |
| `cmd/i18n` | tools for the translation catalogue |
| `cmd/notices` | generator and check of `THIRD-PARTY-NOTICES.md` |
| `pkg/` | code: API, portal, issuance, storage, authentication, translation. `pkg/dcqlcheck` is a helper used by the tests of the test vectors only: no part of the server imports it |
| `db/sql/` | SQL scripts to create the database roles (docs/DB.md); the rest of `db/` is git-ignored local state |
| `docker/keycloak/` | **local development only**: a Keycloak with a realm for the end-to-end tests (default settings, not for any shared or production use) |
| `scripts/` | helper scripts (`smoke-test.sh`, `setup-keycloak.sh`, `i18n-captures.mjs`) |
| `spec/` | schemas and OpenAPI files of the implemented specifications |
| `data/seed/` | demonstration data |
| `testvectors/` | test vectors |
| `docs/` | how it works: sign-in, database, audit log, notifications, workflow, screens, CRL renewal, translations, the contract of the attestation catalogue, the test API |
| `config.yaml`, `Dockerfile`, `Makefile` | development defaults, container image, build and test commands |

## Licence

Copyright 2026 iDAKTO SAS.

Except specific files which bear a different mention, this programme is licensed under the **European Union Fair
License 1.0, EUPL 1.2 Future License** (abbreviation: EUFL-1.0-EUPL-1.2). The text of the licence is in
[`LICENSE`](LICENSE), and that text alone is binding. In short:

- you may use, copy, modify and redistribute the software for any purpose other than a *competing use*: making it
  available to others in a commercial product or service that substitutes for the software, that substitutes for
  another product or service the licensor offers with it that exists as of the date the licensor makes the software
  available, or that offers the same or substantially similar functionality;
- internal use, non-commercial education, non-commercial research, and professional services provided to a
  licensee are named by the licence as permitted purposes;
- every copy, modification or derivative carries the same terms and the copyright notices;
- each version also becomes available under the European Union Public Licence, version 1.2 (EUPL 1.2), on the
  second anniversary of the date on which that version was made available. The text of the EUPL 1.2 is at
  <https://interoperable-europe.ec.europa.eu/collection/eupl/eupl-text-eupl-12>.

Until that second anniversary a version is therefore source-available under terms that restrict competing use; it
is not under an open-source licence as the Open Source Initiative defines the term. It is from that date on.

Each source and documentation file of iDAKTO SAS carries the notice `Copyright 2026 iDAKTO SAS. Licensed under the
EUFL-1.0-EUPL-1.2 (see LICENSE).` and the identifier `SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2` (the
licence is not on the SPDX list, hence an identifier of the `LicenseRef-` form). The files of a format that has no
comment carry no notice and are under the same licence: the translation catalogues and the lint exceptions
(`pkg/i18n/locales/`, `pkg/i18n/lint/exceptions/`), the seed data (`data/seed/`), the test vectors
(`testvectors/`, in JSON, PEM, CRL or JWT), the Keycloak realm (`docker/keycloak/realm-eudi.json`), the glossary
and review tables (`docs/i18n/*.csv`), `go.sum` and the migration checksums (`pkg/db/migrations/CHECKSUMS`). The
files of third parties listed below, and the iDAKTO logos, are outside this sentence.

The following material comes from third parties and keeps its own terms:

| Path | Material | Terms |
|---|---|---|
| `pkg/ui/static/idakto/fonts/` | Poppins and Manrope typefaces | SIL Open Font License 1.1 (`OFL.txt`, `OFL-Manrope.txt` in that directory) |
| `spec/ts2/`, `spec/ts5/` (except `embed.go`), `spec/ts11/` | schemas, OpenAPI files and texts of the EUDI Wallet technical specifications of the European Commission | Creative Commons Attribution 4.0 International, as stated by their source repository (`eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications`); the source, copyright and licence of each file are in [`spec/README.md`](spec/README.md) |

The Go modules listed in `go.mod` are downloaded at build time and keep their own licences. The licences of the
modules compiled into the server, with their full text and the `NOTICE` files, and those of the assets above, are in
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md); the container image carries it and `LICENSE` in `/app`. After a
change of dependency, run `go run ./cmd/notices` to update it: `go run ./cmd/notices -check` (and the tests) fail when
a compiled module is missing. The text of CC-BY-4.0 is not yet in the file (see the file). As the Trademarks clause
of the licence says, it gives no right to the trade marks, trade names, service marks or product names of the
licensor, except to display the licence details and to identify the licensor as the origin of the software: the
iDAKTO name and logo (`pkg/ui/static/logo-idakto.png`, `pkg/ui/static/idakto/logo-*.svg`) are not covered.
