<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# Multi-provider OIDC authentication and account management

> **Component**: `eudi-registrar`
> **Normative framework**: OpenID Connect Core 1.0 (§3.1.3.7), RFC 7636 (PKCE), RFC 9207 (Issuer Identification), OAuth 2.0 Security BCP.

---

## 1. Principles and security model

### 1.1 Single source of truth: the registrar
- **The registrar is the only authority on accounts, roles and permissions**:
  - The identity provider (IdP) is used **only to authenticate** the natural person.
  - Role, group or organisational claims that the IdP may return (`roles`, `groups`, `wids`) are **ignored**.
  - An account must already exist in the registrar's `users` table before a session is granted.
  - **Sign-in is refused for any unknown account**: there is no implicit creation and no self-registration
    (just-in-time provisioning is not allowed). An unknown user is refused access (HTTP 403) and the event is
    recorded in the audit log.

### 1.2 Authentication modes (`REGISTRAR_AUTH_MODE`)
The mode is set by `REGISTRAR_AUTH_MODE` (or `AUTH_MODE`) or by `authMode` in `config.yaml`. Any value other
than `mock` selects `oidc`.

- `mock`: for a local development workstation **only**.
  - The server refuses to start unless the environment (`REGISTRAR_ENV` or `ENV`) is `local`, `dev` or `test`
    **and** the public URL is `localhost` or `127.0.0.1`.
  - The seed users (`data/seed/users.json`) are loaded at local initialisation. The sign-in page lets you pick
    one of them.
- `oidc`: the mode for any shared or production deployment.
  - The signed tokens of the `mock` mode (bearer token or `session_token` cookie) are not accepted in this
    mode: sessions come from the identity provider, and API clients use API keys.
  - **No identity provider is enabled by default.** If `oidc` is selected and no provider is enabled
    (`enabled: true`), the server refuses to start.
  - `make run` starts in `mock` mode. To use an identity provider, configure it explicitly (section 7) and run,
    for example, `REGISTRAR_AUTH_MODE=oidc make run`.

---

## 2. Roles, user accounts and safeguards

### 2.1 Application roles
Each account has exactly one of the following roles:
1. `admin`: registrar administrator.
   - Full account management (creation, invitation, enabling and disabling).
   - Access to the full audit log and to the verification of its hash chain.
   - Read-only view of the OIDC configuration.
2. `operator` (operator): reviews requests.
   - Reviews registration and update requests submitted by declarants.
   - Accepts or refuses requests, issues WRPACs and WRPRCs.
   - Read-only access to the audit log.
3. `declarant` (shown as "user" in the portal):
   - Representative or authorised representative of one or more relying parties (WRP).
   - Submits new requests, adds intended uses, downloads the certificates issued for their entities.
   - Strictly limited to the WRPs attached to their account (`wrp_identifiers`).
   - **Attachment**: by the administrator at invitation (the portal has no page that edits an existing account: attaching an account later is not possible there), or automatically when the `CREATE`
     request submitted by the account is **applied** (audit event `USER_ASSIGN_WRP`). Submitting a request does
     not attach the account by itself: a refused, automatically rejected or abandoned request gives no right
     over the organisation.
   - **Reading requests**: their own requests and those of the WRPs they are attached to. A request outside
     this scope answers 404, like a request that does not exist. Downloads from "My certificates" also check
     that the serial number or the WRPRC identifier belongs to the WRP concerned.
   - **Suspension and cancellation by the WRP** (`/declarant/wrp/{id}/suspend|cancel`): reserved to the attached
     declarant accounts; the operator uses `/operator/wrp/{id}/lifecycle`.

### 2.2 Account lifecycle and states
- **Invitation rules**: an invitation names at least one identity provider (the portal form refuses none:
  without a list any enabled provider would sign the person in) and every provider it names must be available: with
  OpenID Connect sign-in, configured and enabled in `oidc.providers`; otherwise (mock sign-in, or no OpenID Connect
  settings), one of the providers the registrar supports (`entraid`, `keycloak`, `google`). A name that is not, or a
  provider field that holds a control character, a line break or an invisible formatting character, is refused with a
  message and creates no account. The organisation identifiers it gives must
  belong to registered organisations (an identifier typed for an organisation that does not exist yet would give
  access to whichever organisation gets it later). The user name is the part of the address before the `@`;
  `system`, `cli`, `bootstrap-cli` and `oidc_subsystem` (the actors of the system in the audit log), and any name
  starting with `cli-claim:`, are refused at invitation and by `admin bootstrap`, so that a row of the log is
  never taken for the system's. The message shown after an invitation does not carry the address of the invited
  person (the link of the banner is signed, and the address would stay in the browser history).
- Account states:
  - `invited`: account created by the administrator, waiting for its first federated sign-in through an
    allowed provider.
  - `active`: account whose OIDC identity is linked and validated; it may open sessions.
  - `disabled`: account suspended by an administrator.
- Only an `active` account signs in, and only an `active` account holds working sessions and API keys. An account
  put back to `invited` (re-invitation) loses them at once, even if a sign-in was in progress.
- **Deactivation and reactivation** are refused when the account is not in the right state: a reactivation of
  an account that is not `disabled`, and a deactivation of one that already is, answer HTTP 409 in the portal
  and change nothing. Without this, a "reactivate" posted for an active account could put it back to `invited`.
  A reactivation is saved through the same last-administrator protection as the other changes of status.
- **State after a reactivation**: an account that has never been used to sign in (no linked identity and no
  sign-in time) goes back to `invited`, not `active`: as `active` it could not sign in (a new identity is linked
  only to an invited account) and it would count as an active administrator for the last-administrator rule.
  An invitation again removes the identities **and the time of the last sign-in**, so an account that was invited
  again, disabled and reactivated goes back to `invited` too.
  Any other account becomes `active` again. This is decided from the account itself. In development mode
  (`authMode: mock`) accounts sign in by user name, without an identity, so a demonstration account that was
  `active` when it was disabled (the audit row of the deactivation says so) is `active` again, and can sign in;
  an account that was invited when it was disabled stays `invited` in every mode.
- **Atomic administration**: each administration action (invite, invite again, deactivate, reactivate)
  reads the stored account again inside its transaction (with PostgreSQL the row is locked) and checks the state
  there, so that two administrators acting at the same time cannot leave a stale copy overwriting the other's
  change. A new invitation of a **disabled** account is refused: reactivate it first (an invitation never enables
  an account). The audit rows of these actions carry the address of the client.
- **No physical deletion**:
  - Accounts are never deleted from the database (traceability and retention).
  - Disabling an account (`status = 'disabled'`) revokes and destroys **immediately** all its active sessions
    in the database (`DELETE FROM sessions WHERE user_id = $1`).

### 2.3 Security safeguards and integrity rules
1. **Protection of the last active administrator**:
   - The system counts the active administrators (`role = 'admin' AND status = 'active'`).
   - The last active administrator cannot be disabled, suspended or have their role changed.
2. **No self-modification of the role**:
   - A signed-in administrator cannot change their own role.
3. **Separation of review duties**:
   - An operator cannot review, accept or refuse a request they submitted themselves. The check compares the
     **account names**: the account that submitted the request (`submitted_by`) with the signed-in account
     (`username`). It does not compare e-mail addresses: an operator who files a request for an organisation
     from a second account, or whose address is the applicant's on another account, is not caught by it.
4. **Initial bootstrap (`bootstrap`)**:
   - CLI command: `registrar admin bootstrap --email admin@domain.example --name "Initial Admin"`.
   - Options: `--email`, `--username`, `--name`, `--provider`, `--promote-existing`.
   - The command always creates or resets an `admin` account in the `invited` state, with or without `--provider`
     (without it every enabled provider is allowed). An invited account is not counted as an active administrator
     (the protection of the last administrator counts accounts that can sign in). The first sign-in with an
     identity of an allowed provider links the identity and activates the account.
   - An account that the command resets (it already exists) loses its linked identities, its sessions and its API
     keys, whatever its previous state, so the command is also the recovery path when no administrator can sign in.
   - The command refuses an existing account that is **not** an administrator (a declarant or an operator):
     it would turn it into one, and reset its sign-in. Run it again with `--promote-existing` to confirm the
     promotion; the audit row (`ADMIN_BOOTSTRAP_UPDATE`) records the previous role in `previous_role`. Resetting
     an account that already is an administrator needs no confirmation.
   - No default account or password is shipped in the image or in the source code.
   - The administration commands have no authentication of their own, so the actor of their audit rows is
     what they can know: `admin apikey create|revoke --by <name>` writes `cli-claim:<name>` (or `cli`), never a
     bare account name. A key is delivered only with its audit row, and `admin apikey revoke` fails (the key
     stays revoked) when the audit row of the revocation cannot be written.

### 2.4 Invitation by e-mail
- When an administrator creates an account, an invitation message is queued in the outbox.
- The message contains a link to the portal sign-in page (`https://registrar.example.org/login`) with **no
  secret, password or temporary token in the URL**.
- The message carries no State branding.

---

## 3. Multi-provider OIDC architecture

### 3.1 Supported providers and secure flow
The registrar supports up to three types of identity provider at the same time:
- `entraid`: Microsoft Entra ID (Azure AD) in **single-tenant** mode.
- `keycloak`: a Keycloak instance. For development, `scripts/setup-keycloak.sh` (also run by `make test-keycloak-e2e`) starts a local one from `docker/keycloak/compose.yaml` with the `eudi` realm of `docker/keycloak/realm-eudi.json` (client `eudi-registrar`, roles `admin`, `operator` and `declarant`, four test accounts). The client secret and the account passwords are generated at the first start in `.secrets/keycloak-test.env` (git-ignored). The issuer is `http://localhost:8081/realms/eudi`; to sign in to a local registrar with it, set `REGISTRAR_OIDC_KEYCLOAK_ENABLED=true`, `REGISTRAR_OIDC_KEYCLOAK_ISSUER`, `REGISTRAR_OIDC_KEYCLOAK_CLIENT_ID=eudi-registrar` and `REGISTRAR_OIDC_KEYCLOAK_CLIENT_SECRET` from that file, with `REGISTRAR_AUTH_MODE=oidc`. The realm is for **local development only**: plain HTTP, no brute-force protection, the password grant enabled, redirect addresses on `localhost`, and its display name says so. Never import it into a shared or production Keycloak, and never expose the local instance to a network; create your own realm and client for a real deployment.
- `google`: Google Identity Services (Google Workspace).

Each enabled provider has its own sign-in button on the `/login` page.

```mermaid
sequenceDiagram
    autonumber
    actor User as User
    participant Browser as Browser
    participant Registrar as Registrar (/oidc/{provider}/...)
    participant IdP as OIDC provider (IdP)

    User->>Browser: Clicks "Sign in with {Provider}"
    Browser->>Registrar: GET /oidc/{provider}/login
    Note over Registrar: Generates state (cryptographic),<br/>nonce and PKCE (code_verifier / code_challenge).<br/>Stores them in a signed, short-lived flow cookie (no server-side session yet).
    Registrar-->>Browser: 302 Redirect to the IdP authorization endpoint<br/>(client_id, redirect_uri, scope, state, nonce, code_challenge)
    Browser->>IdP: User authentication
    IdP-->>Browser: 302 Redirect to /oidc/{provider}/callback?code=...&state=...&iss=...
    Browser->>Registrar: GET /oidc/{provider}/callback?code=...&state=...&iss=...
    Note over Registrar: 1. Mix-up check (RFC 9207 iss).<br/>2. Check of the state against the signed flow cookie.<br/>3. Code exchange at the token endpoint with code_verifier.<br/>4. Strict validation of the id_token (OIDC Core 1.0).
    Registrar->>IdP: POST /token (code, code_verifier, client_secret)
    IdP-->>Registrar: 200 OK (id_token, access_token)
    Note over Registrar: 5. Account reconciliation and allow-list checks.<br/>6. Creation of the application session.
    Registrar-->>Browser: 302 to /declarant (HttpOnly session cookie)
```

### 3.2 Strict ID token checks (OpenID Connect Core 1.0 §3.1.3.7)

Each check applies the normative specification word for word:

1. **Issuer (`iss`)**:
   > *Source*: OpenID Connect Core 1.0 §3.1.3.7, rule 2:
   > "The Issuer Identifier for the OpenID Provider (which is typically obtained during Discovery) MUST exactly match the value of the `iss` (issuer) Claim."
2. **Audience (`aud`)**:
   > *Source*: OpenID Connect Core 1.0 §3.1.3.7, rule 3:
   > "The Client MUST validate that the `aud` (audience) Claim contains its `client_id` value registered at the Issuer identified by the `iss` (issuer) Claim as an audience. ... The ID Token MUST be rejected if the ID Token does not list the Client as a valid audience, or if it contains additional audiences not trusted by the Client."
3. **Algorithm and signature (`alg`)**:
   > *Source*: OpenID Connect Core 1.0 §3.1.3.7, rule 7:
   > "The Client MUST validate the signature of the ID Token according to JWS using the algorithm specified in the JWT `alg` Header Parameter. The Client MUST use the keys provided by the Issuer."

   Only asymmetric public-key algorithms (`RS256`, `ES256`) are accepted. The `none` algorithm is always
   rejected.
4. **Expiry (`exp`)**:
   > *Source*: OpenID Connect Core 1.0 §3.1.3.7, rule 9:
   > "The current time MUST be before the time represented by the `exp` Claim."
5. **Issue time (`iat`)**:
   > *Source*: OpenID Connect Core 1.0 §3.1.3.7, rule 10:
   > "The `iat` Claim can be used to reject tokens that were issued too far away from the current time, limiting the amount of time that nonces need to be stored to prevent attacks."

   The clock-skew tolerance is at most 60 seconds.
6. **Nonce (`nonce`)**:
   > *Source*: OpenID Connect Core 1.0 §3.1.3.7, rule 11:
   > "The value of the `nonce` Claim MUST be checked to verify that it is the same value as the one that was sent in the Authentication Request. The Client SHOULD check the nonce value for replay attacks."
7. **Authorized party (`azp`)**: a token with several audiences must carry `azp`, and `azp`, whenever present,
   must be the registrar's `client_id` (OpenID Connect Core 1.0 §3.1.3.7, rules 4 and 5).
8. **Subject (`sub`)**: must be present and at most 255 characters (OpenID Connect Core 1.0 §2).
9. **Discovery**: the `issuer` of the discovery document must be exactly the configured issuer (OpenID Connect
   Discovery 1.0 §4.3). The discovery, key set and token answers are read up to a fixed size.

A sign-in state is accepted once. A callback that fails before an identity is established, whatever its state, is
refused and is not written to the audit log: anyone can start a sign-in and obtain a genuine flow cookie, so a valid
state is not a sign of a real user. It is logged by the application, at a bounded rate (30 lines a minute).
Redirects are refused on every request to an identity provider (discovery, key set, token endpoint).

### 3.3 Preventing mix-up attacks (RFC 9207)

1. **One redirect URI per provider**:
   Each provider has its own callback endpoint:
   - `/oidc/entraid/callback`
   - `/oidc/keycloak/callback`
   - `/oidc/google/callback`
2. **Check of the `iss` parameter (RFC 9207 §2.3)**:
   > *Source*: RFC 9207 "OAuth 2.0 Authorization Server Issuer Identification", section 2.3:
   > "The client MUST compare the value of the 'iss' parameter in the authorization response with the issuer identifier of the authorization server to which it sent the authorization request. The values MUST match. If the values do not match, or if the 'iss' parameter is missing when required, the client MUST treat the authorization response as invalid and abort the authorization flow."

   If the provider returns the `iss` parameter in the query string of the callback, its value must exactly
   match the issuer configured for that provider.

---

## 4. Linked identities and enrolment rules

### 4.1 Identity data model
A user is identified by the immutable tuple `(provider, iss, sub)` stored in the `user_identities` table:
- An account may have several linked identities (for example Keycloak and Entra ID), but **at most one identity
  per provider**.
- An identity `(provider, iss, sub)` can be linked to **one user account only** (SQL constraint
  `UNIQUE (provider, iss, sub)`).

### 4.2 Linking rules at first sign-in
At the first sign-in of a user whose account is in the `invited` state:
1. **Allowed provider**: the provider used must be in the account's `allowed_providers` array (set by the
   administrator at invitation).
2. **Proof that the e-mail address is verified, by provider**:
   - **Keycloak**: the `email_verified` claim must be exactly `true`.
   - **Google**: the `email_verified` claim must be exactly `true`, and if `allowedHd` is configured, the `hd`
     (hosted domain) claim must be in it.
   - **Entra ID**: the `tid` claim must be exactly the configured tenant, and, **when a list of allowed domains is
     configured** (`allowedDomains`), the domain of `preferred_username` must be in it (with an empty list the
     tenant check is the only one, so configure the list). The same claim is the address used to find and link the
     account. The `email` claim is never used, because Entra ID does not verify it: a token without
     `preferred_username` is refused when the identity is linked (first sign-in); an identity that is already
     linked is found by (provider, issuer, subject) and its claims are not checked again at each sign-in.
   - **Any other provider id**: the `email_verified` claim must be exactly `true`.
3. **E-mail match**: the e-mail address carried by the token must be identical to the `email` attribute of the
   `users` account. For Keycloak and Google it is the `email` claim, which `email_verified` covers; the
   `preferred_username` claim is never used as an address for them. Addresses are compared after folding ASCII
   capitals to lower case only, and an address with a non-ASCII character is refused at invitation and never
   matches at sign-in, so that two different addresses cannot be taken for one. **Known limit**: a person whose
   address contains a non-ASCII character (for example an accented letter, as can happen with Entra ID) can
   never be invited or matched. The invitation form says so to the administrator; the person needs an ASCII
   address (an alias at the identity provider) for the account to be invited.
4. **State transition**:
   - The identity is recorded in `user_identities`.
   - The account moves from `invited` to `active`.
   - The enrolment event is recorded in the audit log.
5. **Only invited accounts are linked**: an `active` account that has no identity for the provider is refused
   (audited as `IDENTITY_LINK_NOT_INVITED_REJECTED`); an administrator must invite it again first (the
   **Invite again** button of the accounts page). Inviting an account again keeps its role, organisations and
   allowed providers, and removes its linked identities, sessions and API keys. The invitation form itself
   refuses an address that an account already holds. An identity is linked only when its provider is one of the
   account's allowed providers.
6. **Rejections**:
   - If the e-mail address is not verified, the provider is not allowed or the domain is not on the list, the
     link is rejected and HTTP 403 is returned with an explanatory message.
   - The audit log records a refusal bounded so that it cannot be flooded (see `docs/AUDIT.md` §3): a refusal for
     an account that exists writes one row per account and reason every 10 minutes, with the number of refusals
     left out; a refusal for an identity with no account is logged by the application and counted in the hourly
     row `OIDC_SIGNIN_REFUSED_SUMMARY`.
   - Application log lines of the callback are bounded in two separate budgets: callbacks that carry no valid
     sign-in state (no or forged flow cookie, replayed state) share 30 lines a minute; each class of event after
     a valid state was presented (token exchange failed, ID token rejected, mix-up attempt, provider error,
     missing code, unknown identity) has 30 lines a minute of its own. Requests anyone can send therefore never
     hide the events that matter. Every class is counted in the hourly summary row whether or not its line was
     logged.
7. **Activation**: the sign-in writes the status (`invited` to `active`) and the sign-in time only, and only while
   the account is still invited. A role or a status changed by an administrator in the meantime is never
   overwritten by an older copy of the account; the sign-in is refused if the account is no longer invited.

---

## 5. Microsoft Entra ID (single tenant)

### 5.1 Strict single-tenant configuration
- **Dedicated single-tenant endpoints**:
  - The endpoints must target your own tenant:
    `https://login.microsoftonline.com/<tenant-id>/v2.0`, for example
    `https://login.microsoftonline.com/00000000-0000-4000-8000-000000000001/v2.0`.
  - Multi-tenant endpoints (`common`, `organizations`, `consumers`) are **forbidden and rejected at startup**.
- **Normative checks on the Entra ID ID token**:
  - *Issuer*: must be exactly `https://login.microsoftonline.com/<tenant-id>/v2.0`.
  - *`tid` claim (tenant ID)*: must match the GUID of the configured tenant:
    > *Official Microsoft Learn source* ("ID tokens in the Microsoft identity platform"):
    > "`tid`: A GUID that represents the Azure AD tenant that the user is from. For a single-tenant application, this value will always be the same."
  - *User identification claim*:
    > *Official Microsoft Learn source* ("Microsoft identity platform token reference"):
    > "`preferred_username`: The primary username for the user. It could be an email address, phone number, or a user principal name (UPN). In most enterprise scenarios, this reflects the user's corporate email."

    When `allowedDomains` is configured (for example `example.org`), the system checks that the domain of
    `preferred_username` is in it; with an empty list no domain is checked.

### 5.2 Client authentication: secret or certificate
- **Client secret**:
  - This is the method implemented. The secret is supplied through the environment
    (`REGISTRAR_OIDC_ENTRAID_CLIENT_SECRET`) and is never written to the configuration file.
- **Certificate authentication (`private_key_jwt`, RFC 7523)**:
  - *Principle*: the registrar signs a client JWT with an asymmetric private key (RSA or EC) whose public
    certificate is declared in the Entra ID app registration (`Certificates & secrets`).
  - *Advantages*: no shared static secret; easier rotation.
  - *Status*: not implemented; the secret mode is used.

### 5.3 App registration settings for the Entra ID administrator
Summary for the Azure AD administrator:
1. **Application name**: any, for example `EUDI Registrar`.
2. **Supported account types**: `Accounts in this organizational directory only (single tenant)`.
3. **Redirect URI (Web)**: `https://registrar.example.org/oidc/entraid/callback`
4. **Implicit flow**: clear `Access tokens` and `ID tokens` (the authorization code flow with PKCE is used).
5. **Optional claims**:
   - `id_token`: add `email` and `preferred_username`.
6. **API permissions**: `openid`, `profile`, `email`, `offline_access`.

### 5.4 Business rule on roles
- Accounts that sign in through Entra ID are meant for the **`admin` and `operator`** roles, that is, the staff
  of the authority that operates the registrar. Declarants should preferably authenticate through an external
  corporate or third-party identity provider.

---

## 6. Google OIDC provider

### 6.1 Creating and configuring the Google OAuth client
- **Platform**: Google Cloud Console (`APIs & Services` > `Credentials`).
- **Application type**: *Web application*.
- **Client ID and secret**: supplied through the configuration
  (`REGISTRAR_OIDC_GOOGLE_CLIENT_ID`, `REGISTRAR_OIDC_GOOGLE_CLIENT_SECRET`). The client secret must not appear
  in any versioned file, log or report.

### 6.2 Authorised redirect URI
- **Exact URI to declare**:
  `https://registrar.example.org/oidc/google/callback`
- It is derived at runtime from `server.publicUrl` (`REGISTRAR_PUBLIC_URL`) as `/oidc/google/callback`.

### 6.3 Bootstrapping the first administrator
- To initialise the first administrator account federated with Google:
  ```bash
  registrar admin bootstrap --email janedoe@example.org --name "<name>" --provider google
  ```
- **Behaviour and state transition**:
  - Creates or updates the account with the `admin` role, the initial status `invited` and the list of allowed
    providers restricted to `["google"]`.
  - **Binding at first sign-in**: when the administrator signs in with Google for the first time, the registrar
    checks `email_verified=true`, links the tuple (`iss`, `sub`, `email`) in `user_identities`, updates
    `last_login_at` and moves the status to `active`.

---

## 7. Configuration

### 7.1 `config.yaml` and environment variables
The `oidc.providers` section of `config.yaml` describes the providers. Each provider is **disabled** until it is
enabled explicitly, in the file or through the environment.

```yaml
server:
  publicUrl: "https://registrar.example.org"
authMode: "oidc"            # "mock" or "oidc"
session:
  ttlMinutes: 480           # absolute lifetime (8 h)
  idleTimeoutMinutes: 30    # idle timeout
oidc:
  providers:
    entraid:
      enabled: true
      name: "Example Entra ID"
      tenantId: "00000000-0000-4000-8000-000000000001"
      clientId: "00000000-0000-4000-8000-000000000002"
      allowedDomains: ["example.org"]
    keycloak:
      enabled: true
      name: "Keycloak"
      issuer: "https://auth.example.org/realms/eudi"
      clientId: "eudi-registrar"
    google:
      enabled: true
      name: "Google"
      issuer: "https://accounts.google.com"
      clientId: "<google-client-id>.apps.googleusercontent.com"
      redirectUri: ""       # derived from server.publicUrl: https://registrar.example.org/oidc/google/callback
      allowedHd: []
```

Client secrets are never read from the file; they come from the environment:

| Provider | Variables |
|---|---|
| Entra ID | `REGISTRAR_OIDC_ENTRAID_ENABLED`, `REGISTRAR_OIDC_ENTRAID_TENANT_ID` (also sets the issuer), `REGISTRAR_OIDC_ENTRAID_CLIENT_ID`, `REGISTRAR_OIDC_ENTRAID_CLIENT_SECRET` |
| Keycloak | `REGISTRAR_OIDC_KEYCLOAK_ENABLED`, `REGISTRAR_OIDC_KEYCLOAK_ISSUER`, `REGISTRAR_OIDC_KEYCLOAK_CLIENT_ID`, `REGISTRAR_OIDC_KEYCLOAK_CLIENT_SECRET` |
| Google | `REGISTRAR_OIDC_GOOGLE_ENABLED`, `REGISTRAR_OIDC_GOOGLE_CLIENT_ID`, `REGISTRAR_OIDC_GOOGLE_CLIENT_SECRET`, `REGISTRAR_OIDC_GOOGLE_ALLOWED_HD` (comma-separated; `none` for an empty list) |

### 7.2 Changing the URL without rebuilding
- The public base URL (`server.publicUrl`, `REGISTRAR_PUBLIC_URL`) centralises **all the absolute URLs**
  generated by the service:
  - OIDC redirects (`redirect_uri = publicUrl + "/oidc/" + id + "/callback"`).
  - Issuer and metadata (`iss = publicUrl`).
  - Registry URI of the WRPs (`registry_uri = publicUrl + "/wrp/" + id`).
  - Status list and CRL URIs.
- **Startup rules**:
  - If the public URL does not use `https://` and is not `localhost` or `127.0.0.1`, the registrar **refuses
    to start**.
  - A provider redirect URI that is neither HTTPS nor local also makes the registrar refuse to start.
- The redirect URL sent to the IdPs is **derived strictly from the configuration**, never from the untrusted
  `Host` or `X-Forwarded-*` headers.

### 7.3 "OIDC configuration" admin page
A read-only administration page (`/admin/oidc`) shows:
- The configured public base URL.
- The list of providers with their state (enabled or not).
- The exact redirect URI to copy into each provider's console.
- No secret, password or private key is displayed.

---

## 8. Sessions and sign-out

### 8.1 Session cookie
- The `eudi_registrar_session` cookie carries a random 256-bit identifier (32 bytes, hexadecimal). The storage
  keeps only its SHA-256 hash: a copy of the sessions table does not give a usable cookie.
- Attributes:
  - `HttpOnly: true` (not accessible to client-side JavaScript).
  - `Secure: true` whenever the public URL is `https://`.
  - `SameSite: Lax` (protects against cross-origin CSRF while still allowing the incoming OIDC redirect).
  - `Path: /`
- The name has no `__Host-` prefix (the sign-in flow cookie has one over HTTPS, see below). The prefix would need the name to change with the scheme (it is refused
  without `Secure`, so it cannot be used in local development over plain HTTP) and the cookie name is used by
  the CSRF token derivation and the cookie page; it is left as a possible hardening.
- A new sign-in ends the session the same browser held before: the session of the old cookie is deleted, so
  that a copy of that cookie stops working. (The signed tokens of the `mock` mode are stateless and are not
  ended this way.)
- Only an **active** account holds a working session: a session (and an API key, and a mock-mode token) of an
  account that is `disabled` or was put back to `invited` is refused, and the session is deleted. Expired
  sessions are purged from the storage at most once an hour, by the requests that go through the session
  middleware.

### 8.2 Lifetime and inactivity
- Absolute lifetime: `session.ttlMinutes` (default 480, that is 8 h).
- Idle timeout: `session.idleTimeoutMinutes` (default 30). Each valid request refreshes `last_activity_at`; past
  the idle timeout the session is destroyed. The write is done at most once per minute per session.
- The `target` parameter of the login URL accepts only a local path (starts with a single `/`, no scheme, host,
  backslash or control character); anything else falls back to `/declarant`, and it is validated again at the
  callback.
- The OIDC flow cookie `oidc_flow_<provider>` is named `__Host-oidc_flow_<provider>` (`Secure`, `Path=/`, no
  `Domain`) when the public URL is `https://`, so that a sibling sub-domain cannot plant it; over plain HTTP
  (development) it keeps the name `oidc_flow_<provider>` and `Path=/oidc/`. It is signed (HMAC-SHA256, key derived by HKDF from the
  key-encryption key with its own label), valid for 10 minutes and bound to the provider of the route.
- The CSRF token is derived from the cookie that authenticated the request, and from no other: in OIDC mode a
  `session_token` cookie present in the browser plays no part. The `csrf_token` double-submit cookie is accepted
  only when there is no session cookie (login page). In a form the token is read from the body, never from the
  query string.
- A JSON endpoint called with a session cookie (`POST /wrp`, `POST /api/requests/{id}/decision`) requires
  `Content-Type: application/json` and the token in the `X-CSRF-Token` header. Callers that use an API key or a
  bearer token send no CSRF token.
- **The portal needs a session.** A request authenticated by a bearer credential (an API key, or the bearer
  token of the mock mode) and not by a session cookie is refused with HTTP 403 on `/admin/`, `/operator/`,
  `/declarant/` and `/logout`, whatever the CSRF token it sends: such a request has no session to derive a token
  from, and the double-submit `csrf_token` cookie is never accepted for an authenticated request without a
  session. API keys open the JSON API and the test API only. The helper routes that the pages call
  (`/api/catalog/...`, `/api/v1/ui/...`) belong to the portal and are refused to a bearer credential too. The
  identifier of an OIDC session is read from its cookie only; it is not accepted as an `Authorization: Bearer`
  token. The mock mode signs a browser in with the
  `session_token` cookie, so local development is not affected. **Known limit of the mock mode**: its tokens
  are stateless, so a token issued before an account was deactivated works again if the account is reactivated
  within its 24 hours (API keys and OIDC sessions do not: they are revoked at the deactivation).

- The banner of the administration pages (the message shown after an action) is passed in the redirect URL
  with a signature (HMAC) that covers the message, its parameters, the account that was redirected, the path of the
  page and an expiry of two minutes. A copied link shows nothing to another account, nor on another page, nor after
  the expiry, nor if a parameter was changed. The CSRF check of the administration handlers is never skipped.

### 8.3 Sign-out
- **Local sign-out**: the session is destroyed in the database and the cookie is removed.
- Sign-out is a `POST /logout` that carries the CSRF token of the session. `GET /logout` changes nothing: the
  user is sent to the home page and stays signed in.
- **Federated sign-out (RP-initiated logout)**:
  - If the OIDC provider exposes `end_session_endpoint` in its discovery document (Keycloak, Entra ID), the
    browser is redirected to that endpoint with `post_logout_redirect_uri = publicUrl + "/login"`.
  - For Google, which does not support the standardised RP-initiated logout, sign-out stays local to the
    registrar.
