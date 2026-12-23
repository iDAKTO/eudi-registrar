<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# EUDI Registrar – User interface

Portal screens, grouped by area. Reference: `WORKFLOW.md` (statuses).

## Principles

- **Four areas**: public (no account), declarant (WRP), operator (registrar), admin.
- A common header: logo, quick search of services, language selector (English, French, Greek), a "Sign in" button or the user menu.
- Statuses are displayed everywhere with the **same badges**:
  - request: `Draft`, `Submitted`, `Under review`, `Additional information required`, `Accepted`, `Applied`, `Refused`, `Abandoned`;
  - WRP / service: `Active`, `Suspended`, `Cancelled`;
  - certificate: `Valid`, `Expires soon`, `Expired`, `Revoked`.
- **Error pages**: for a browser that asks for HTML, a refused request (404, 405, 403 for a role or a token, a second download of a key) is answered with the themed, translated error page; callers of the API keep plain text or JSON. Because the form of an error answer depends on the `Accept` header, every error answer outside `/api` carries `Vary: Accept` (the safety net of `pkg/api` checks it on every route), so that a shared cache keeps the two forms apart.
- The physical address of a WRP never appears in the public area.
- Accessibility target: RGAA (contrast, keyboard navigation, form labels). It is a design target only: **no accessibility audit has been carried out**, and the accessibility page of the portal says so. A deployer must audit its own deployment and publish its own accessibility statement.
- **Fonts.** The theme names `Poppins` (Latin) and `Manrope` (Greek, which Poppins lacks) and falls back to the system font (`system-ui`). Both typefaces are shipped as self-hosted files under `pkg/ui/static/idakto/fonts/` (SIL Open Font License 1.1, texts next to the files and in `THIRD-PARTY-NOTICES.md`), so nothing is loaded from a third-party host. No other typeface is named or bundled: the stylesheet `pkg/ui/static/style.css`, which the theme does not load, falls back to the system sans-serif and monospace fonts.
- Mobile: the public area and the certificate pages are readable on mobile; long forms are designed for desktop. The columns of a page stack under 1100 pixels, and the navigation menu of a small screen closes with Escape.
- **Forms.** Every form that changes something is sent once (`data-single-submit`: a second click, or a second form of the page, is ignored while the answer is awaited); the exceptions (sign-in, sign-out, the exports and the key download, which answer with a file, the registration wizard) are listed in the test `TestStateChangingForms_CarryTheSingleSubmitGuard`. An action that is refused on a request or on an organisation leads back to it from the error page. Text that a user typed (a purpose, a reason, a name) wraps instead of widening the page. A "skip to the content" link is the first element a keyboard reaches.
- **Without scripts**, the operator can accept, request documents and refuse; the registration wizard shows its first step and a message that says that scripts are needed.

## Site map

```
Public
  /                          Home
  /services                  Service directory
  /services/{wrp}/{service}  Service page
  /wrp/{identifier}          WRP page (HTML) or signed API response (application/jwt)
  /trust                     Keys and trust lists
  /api                       API documentation
  /registration-policy                 Registration policy and means of redress
  /accessibility             Accessibility statement
  /legal-notice          Legal notice
  /personal-data      Personal data
  /cookies                   Cookies
  /login                     Sign-in (mock or OIDC providers)

Declarant
  /declarant                         Dashboard
  /declarant/new-request        Request wizard
  /declarant/requests/{id}           Request follow-up
  /declarant/certificates             My certificates
  /declarant/domains                Domain management

Operator
  /operator                       Work queue
  /operator/requests/{id}         Request review
  /operator/wrp/{id}              WRP management
  /operator/surveillance          After-the-fact monitoring

Admin
  /admin/accounts             Accounts
  /admin/oidc                OIDC configuration (read-only)
  /admin/audit               Audit log
```

---

## 1. Public area (no authentication)

### 1.1 Home `/`
- Short text: what the register is for, who it is aimed at (citizens, WRPs, wallets).
- Service search bar.
- Key figures: number of active WRPs, of services, of declared uses.
- Three entry points: "Browse the directory", "Register my organisation" (leads to sign-in), "API documentation".

### 1.2 Service directory `/services`
- **Table**, one row per service:

  | Service | Organisation | Country | Entitlements | Requested data (summary) | Status |
  |---|---|---|---|---|---|

- **Filter panel** (on the left on desktop, in a drawer on mobile):
  - text search (service, organisation);
  - entitlements: service provider, PID, QEAA, EAA, public body;
  - requested attestation (PID, mDL…), then requested attribute (dependent list);
  - provided attestation;
  - goes through an intermediary, or is an intermediary;
  - status, active by default.
- Sorting by name or by registration date; pagination.
- Filters are reflected in the URL so that a link can be shared.
- Empty state: "No service matches these criteria" + a button to reset the filters.

### 1.3 Service page `/services/{wrp}/{service}`
- **Header**: service name, organisation (link to its page), status badge, entitlements.
- **Description** and support contacts.
- **Declared uses**, one block per intended use:
  - purpose, in the current language;
  - link to the privacy policy;
  - table of the requested data: attestation, then attributes, with readable labels ("Date of birth") rather than technical paths, with the path visible on hover;
  - start and optionally end dates.
- **Intermediary**, if any.
- **Certificates**: public WRPAC and WRPRC, with status and dates (download of the public part).
- "View the signed API response" link.

### 1.4 WRP page `/wrp/{identifier}`
- Legal name, trade name, official identifiers (with country prefix), organisation URL, country, public body yes/no, status (active, suspended, cancelled).
- Competent data protection authority and its contact details (to report abuse).
- List of its services (same table as the directory, filtered).

### 1.5 Keys and trust `/trust`
- Register certificate, JWKS of the API.
- WRPAC and WRPRC CA certificates, CRL, status list.
- Test LoTE entries to download (in a test environment).

### 1.6 API documentation `/api`
- Rendered OpenAPI 3.1 (Swagger UI or Redoc), request examples, how to verify a JWS.

### 1.7 Registration policy `/registration-policy` (Art. 4)
- How to identify yourself, documents required, authentic sources consulted, verification rules.
- What is verified (identity and entitlements) and what is not (uses and requested data, published without prior authorisation).
- Response time.
- **Means of redress** against a refusal, a suspension or a cancellation.
- Link to this page from every refusal, suspension or cancellation.

### 1.8 Certification policies (P1, not yet routed)
- CP and CPS of the WRPAC and of the WRPRC, in readable form (Annex IV, Annex V §1-2).

---

## 2. Sign-in `/login`

- In `mock` mode (local workstation only): the list of the users declared in the seed file (`users.json`), each with its role and organisations. One click signs the user in. A permanent banner reads "Simulated authentication – demonstration environment".
- In `oidc` mode: one button per enabled identity provider (see `AUTH.md`).
- After sign-in, the user is redirected to the area matching their role (operator: `/operator`, administrator: `/admin/accounts`, declarant: `/declarant`), in `mock` and in `oidc` mode. The `redirect` address that a page adds to the sign-in link after a session has ended is not used: what was typed in the form that was refused is lost, and nothing was changed.

---

## 3. Declarant area

### 3.1 Dashboard `/declarant`
- My organisations, with their status.
- My requests in progress, with their status. Requests in `Additional information required` are **highlighted**.
- Alerts: certificate expiring soon, private key waiting to be downloaded, suspended WRP.
- "New request" button.

### 3.2 My organisation
- **Read-only** view of the registered state: identity, contacts, DPA, services, uses.
- Actions:
  - "Edit" (opens a pre-filled request);
  - "Add a service";
  - "Add a use" and "Remove a use" (immediate effect, certificates issued or revoked at once);
  - "Suspend my registration" and "Cancel my registration" (Art. 9(3), `POST /declarant/wrp/{id}/suspend` and `/cancel`): a confirmation window summarises the effect ("all your certificates will be revoked"), then the action is applied immediately.
- **History** tab: successive versions and associated requests.

### 3.3 Request wizard `/declarant/new-request`
A step-by-step form. It is saved as a draft at each step, and a progress bar lets you go back.

1. **Organisation**:
   - type (legal or natural person);
   - identifiers of your choice among those of Annex I §3 (national register number, VAT, EORI, LEI, EUID, excise, tax number, other), validated live (format, check digit, **country prefix** added automatically, `EL` for Greece);
   - legal name, trade name, **organisation URL** (with, in P1, proof of control of the domain), public body;
   - address (marked "not published"), contacts;
   - checkbox "I am not registered in another Member State".
1b. **Representative**: identity of the declarant, and upload of the **mandate** or of the proof that they legally represent the organisation.
2. **Data protection authority**: list of DPAs pre-filled according to the country, editable.
3. **Services**: one card per service with name, identifier, description (English and French), support URL, contacts and entitlements. Entitlements are chosen among the **10 entitlements** of Annex I §12. For each entitlement other than `Service_Provider`, you state where to verify it: trusted-list entry, PID list or PuB-EAA list. For an intermediary: the list of WRPs served. The DNS names needed for the access certificate (`client_id`, `redirect_uri`) are also entered here.
4. **Uses**, per service (one card per use):
   - purpose (English and French);
   - privacy policy URL;
   - **data selector**: you choose the attestation in the catalogue (known PID, mDL, EAA), then tick the attributes. Each attribute is recorded with its technical name and its readable name. A summary states "This service will be able to request: …". A note reminds you that this information is **published without prior validation**, but that requesting more than what is registered exposes you to suspension;
   - accepted format (SD-JWT VC, mdoc);
   - optional end date.
5. **Provided attestations**: visible only to PID or EAA providers.
6. **Summary**: full view and, when editing, a **diff** against the registered state. The summary shows what will be **applied immediately** (uses, contacts, descriptions) and what **goes to verification** (identity, entitlements), with the response time. The results of the automatic checks (blocking errors, warnings) are displayed there, with a checkbox committing to the accuracy of the information. The "Submit" button stays disabled while a blocking error remains.

### 3.4 Request follow-up `/declarant/requests/{id}`
- Status, timeline (submitted, under review, additional information, decision) and **response deadline**.
- In case of refusal: grounds and a link to the means of redress.
- Result of the automatic checks.
- Messages from the registrar: the comments that an operator published to the declarant (the "Publish" button of the review page), without the name of the operator; an internal note is never shown. In `Additional information required`, a "Complete" button reopens the form.
- Submitted content, read-only.
- After application: a direct link to "My certificates"; the text says which certificates the application of the request issued (both, only the registration certificates, only the access certificate, or none), as recorded in the audit log when it was applied, not guessed from dates. A request that has no such record (applied before it was recorded) is told only that it was accepted. The history says "Request accepted by the operator" and claims no certificate.
- A form refused for one of its fields (file type, missing value) is shown again with what was typed (never the file) and the reason; a change that changes nothing returns to the form with a "Nothing to change" notice. The identifier type of a new registration is required and must be one of the list of the page.

### 3.5 My certificates `/declarant/certificates`
- Grouped **by service**, then by use.
- **Access certificate (WRPAC)**, one card per service:
  - subject, serial number, dates, status badge;
  - if the private key is waiting: an alert box "Your private key is available. It can be downloaded **only once** and will then be deleted from our servers.";
  - format choice: `.p12` (with password entry and confirmation), `.pem` with the encrypted key, or JWK;
  - "Download the certificate and the key" button, followed by a confirmation before the download starts;
  - once the key has been downloaded, the status shows "Key delivered on DD/MM/YYYY" and only the certificate and the chain remain downloadable;
  - actions: "Renew" (new key pair) and "Request revocation".
- **Registration certificates (WRPRC)**, one per use: purpose, dates, status, `.jwt` download, and a "View content" button that shows the decoded JSON.
- "Download the integration kit" button (ZIP, P1).

---

## 4. Operator area

### 4.1 Work queue `/operator`
- Table of the identity and entitlement requests: reference, type, organisation, submitted on, **deadline**, warnings, assigned operator. Transparency requests (uses, contacts) do not appear there, since they are applied automatically.
- Tabs: "To process", "My requests", "Awaiting additional information", "All".
- Filters by type, deadline and presence of warnings. Requests close to their deadline are highlighted.
- Actions: "Take over" and "Assign".

### 4.2 Request review `/operator/requests/{id}`
Two-column layout:
- **Left**, the content:
  - for a creation, the full view;
  - for a change, a **diff** between the registered state and the proposed state (additions in green, deletions in red);
  - services and uses are shown **for information**, on a greyed background, with the note "Outside the scope of the decision (Art. 6(3a))".
- **Right**, the review:
  - results of the automatic checks;
  - when no mandate file was uploaded, the mandate view is a generated page that only repeats what the declarant stated (organisation, representative, who filed it and when, the mandate reference they typed) and says that no document is attached and that the registrar verified no power of attorney and no signature;
  - supporting documents (mandate, extracts): an image mandate is not loaded until the operator asks for it (a "Show the power of attorney" link that opens it in a new tab, so that the "downloaded" audit row means what it says); a PDF is never framed (a browser does not run its viewer in a sandboxed frame) and is offered as a download, served as an attachment with `Content-Security-Policy: sandbox` and `nosniff`;
  - **verification grid** to tick: identity of the organisation (source cited), identifiers and country prefix, organisation URL, representative's mandate, each entitlement with its Annex III source, intermediary, no registration in another Member State;
  - comment thread (internal to the team, or visible to the declarant);
  - decision: "Accept", "Request documents" (message mandatory) or "Refuse" (grounds mandatory; the means of redress are added automatically). "Accept" is enabled in the markup, so that the page works without scripts: the script disables it while a line of the grid is unticked, and the server refuses an incomplete acceptance in every case (400). It asks for a confirmation that says certificates will be issued. Each of the three buttons carries its own action; Enter in a box of the grid sends nothing (the first, hidden submit button carries no action, so an implicit submission is answered with 400);
  - **preview of the effect** of acceptance: access certificates that will be issued, WRPRCs issued, re-issued or revoked.
- In case of a version conflict, a "The WRP has changed since submission" banner blocks the decision.

### 4.3 WRP management `/operator/wrp/{id}`
- Full view, address included, and history.
- List of certificates, with the ability to revoke one by one (a certificate that is not the organisation's answers 404 and changes nothing; one already revoked, 409).
- The success banner after an action (revocation, suspension, decision…) comes from a link that the server signed for the account that acted and for the page it leads to, and that expires after two minutes; a link written by someone else, or copied to another page, shows nothing. After an acceptance the banner says what the application recorded (certificates issued, or none issued and why); after a refusal or a status change it says whether the notice was queued and, if not, why; after a lift it says how many certificates were issued.
- **Suspend**, **Lift suspension** and **Cancel** actions:
  - the action and the origin are chosen from lists that open on a blank option: a submission without a choice is refused by the server (400), with or without script;
  - **origin** to choose: supervisory body (reference of the request), request of the WRP, or registrar's own initiative with one of the Art. 9(2) grounds;
  - for a registrar initiative, a mandatory **proportionality assessment form** (Art. 9(4)): impact on users, seriousness of the interruption, costs, and the choice of whether to warn the WRP beforehand;
  - a confirmation window names the organisation and the action selected (suspension, lifting of the suspension, cancellation: final, every certificate revoked) and "Cancel" sends nothing; those of a revocation and of a lift name the certificate (type and use) too; Enter in a text field of the form does not send it;
  - the text of the impact is computed for the action selected when the page opens;
  - after confirmation, **notification** of the WRP and of the certificate providers with grounds and means of redress. A counter shows the time left out of the 24 h, until the notification is sent (Art. 9(5)).
- Event log of the WRP.

### 4.4 After-the-fact monitoring `/operator/surveillance`
- Feed of recently added or changed uses, with sensitive attributes highlighted. This is the proportionality check **after publication**: it is never blocking.
- Reports received (users, wallets, DPAs), each of which can open a case.
- From a case, direct access to "Suspend" with the Art. 9(2)(c) ground pre-filled.

---

## 5. Admin area

- **Accounts** (`/admin/accounts`): list, invitation of a user with a role and the allowed identity providers, deactivation and reactivation.
- **OIDC configuration** (`/admin/oidc`): read-only view of the configured providers and of the redirect URIs (see `AUTH.md`).
- **Audit log** (`/admin/audit`): search by date, actor, WRP or event type; export (`POST /admin/audit/export`, from the buttons of the page).
- **Debug tools** (`/admin/debug`): only when `REGISTRAR_DEBUG_TOOLS=true` outside production. A withdrawal made there is recorded with the role of the administrator, and a publication that is pending is shown as such, as on the operator's page.

---

## 6. Notifications

- **On screen**: temporary notifications (toasts) for actions, and banners for lasting alerts.
- **E-mail**: see `NOTIFICATIONS.md`. Suspension and cancellation notices respect the 24 h deadline of Art. 9(5).
- Each notification is **timestamped and logged**, to prove that deadlines were met.
