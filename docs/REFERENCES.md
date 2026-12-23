<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# EUDI Registrar – References and Artefacts to Fetch

Repository of the EUDI technical specifications:
https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications

Pinned version used by the project (TS5 v1.5 of 20/08/2026):
commit `ee91a294c833af5188726fd8c302c641212192aa`

```bash
SPEC_REF=ee91a294c833af5188726fd8c302c641212192aa
BASE=https://raw.githubusercontent.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/$SPEC_REF/docs/technical-specifications
```

## 1. TS5 – WRP Register (mandatory)

| Artefact | Use in the project | URL (raw, pinned version) |
|---|---|---|
| TS5 specification | Reference text | `$BASE/ts5-common-formats-and-api-for-rp-registration-information.md` |
| **OpenAPI 3.1 of the registrar API** | Generation of routes, controllers and test clients; `/api` page | `$BASE/api/ts5-openapi31-registrar-api.yml` |
| **JSON Schema of the data model** | Validation of the `data/wrp/*.json` files and of requests | `$BASE/api/ts5-json-common-rp-data-model.json` |
| XSD of the data model | Reference (not used in v0) | `$BASE/api/ts5-xsd-common-rp-data-model.xsd` |
| UML diagram | Documentation | `$BASE/api/ts5-umldiagram.uml` |

Human-readable links (latest version):
- https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts5-common-formats-and-api-for-rp-registration-information.md
- https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/api/ts5-openapi31-registrar-api.yml

## 2. Related Specifications

| Artefact | Use | URL |
|---|---|---|
| TS6 – Information to be registered | Completeness check of requests | `$BASE/ts6-common-set-of-rp-information-to-be-registered.md` |
| TS11 – Attestation catalogue (OpenAPI) | Attestation selector and attribute labels in the wizard | `$BASE/api/ts11-cat-of-attestations-jwt-openapi31.yml` |
| TS11 – Attestation catalogue data model | same | `$BASE/api/ts11-json-cat-attestations-data-model.json` |
| TS11 – Attribute catalogue data model | same | `$BASE/api/ts11-cat-of-attributes-datamodel.json` |
| TS2 – Provider notification | Data to prepare for the notification of the register / WRPAC / WRPRC providers | `$BASE/api/ts2-openapi-eudi-provider.json` |
| TS7 – Data deletion request | Out of scope, context | `$BASE/ts7-common-interface-for-data-deletion-request.md` |
| TS8 – Reporting a WRP to the DPA | Out of scope, context | `$BASE/ts8-common-interface-for-reporting-of-wrp-to-dpa.md` |

## 3. ETSI Standards

| Standard | Use | URL |
|---|---|---|
| ETSI TS 119 475 V1.2.1 | WRPRC profile (claims, `typ: rc-wrp+jwt`, status list, link with the WRPAC) | https://www.etsi.org/deliver/etsi_ts/119400_119499/119475/01.02.01_60/ts_119475v010201p.pdf |
| ETSI TS 119 411-8 V1.1.1 | WRPAC profile (X.509 access certificate) | https://www.etsi.org/deliver/etsi_ts/119400_119499/11941108/01.01.01_60/ts_11941108v010101p.pdf |
| ETSI TS 119 602 V1.1.1 | LoTE format (lists of trusted entities) | https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/01.01.01_60/ts_119602v010101p.pdf |
| Draft ETSI EN 319 602 V1.1.3 | Annex I: profile of the "registrars and registers" list | https://docbox.etsi.org/ESI/Open/Latest_Drafts/ETSI%20DRAFT%20EN_319_602v1.1.3-public.pdf |

## 4. Regulatory Texts

| Text | URL |
|---|---|
| Implementing Regulation (EU) 2025/848 – registration of WRPs | http://data.europa.eu/eli/reg_impl/2025/848/oj |
| Implementing Regulation (EU) 2026/1730 – amendment of 2025/848 | http://data.europa.eu/eli/reg_impl/2026/1730/oj |

## 5. Fetch Script

Run it from the project root; the files land in `spec/` and are versioned with the code.

```bash
#!/usr/bin/env bash
set -euo pipefail
SPEC_REF=ee91a294c833af5188726fd8c302c641212192aa
BASE=https://raw.githubusercontent.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/$SPEC_REF/docs/technical-specifications
mkdir -p spec/ts5 spec/ts11 spec/ts2
curl -fsSL "$BASE/ts5-common-formats-and-api-for-rp-registration-information.md" -o spec/ts5/ts5.md
curl -fsSL "$BASE/api/ts5-openapi31-registrar-api.yml"                          -o spec/ts5/openapi.yml
curl -fsSL "$BASE/api/ts5-json-common-rp-data-model.json"                        -o spec/ts5/data-model.schema.json
curl -fsSL "$BASE/api/ts5-xsd-common-rp-data-model.xsd"                          -o spec/ts5/data-model.xsd
curl -fsSL "$BASE/ts6-common-set-of-rp-information-to-be-registered.md"          -o spec/ts5/ts6.md
curl -fsSL "$BASE/api/ts11-cat-of-attestations-jwt-openapi31.yml"                -o spec/ts11/catalogue-openapi.yml
curl -fsSL "$BASE/api/ts11-json-cat-attestations-data-model.json"                -o spec/ts11/attestations.schema.json
curl -fsSL "$BASE/api/ts11-cat-of-attributes-datamodel.json"                     -o spec/ts11/attributes.schema.json
curl -fsSL "$BASE/api/ts2-openapi-eudi-provider.json"                            -o spec/ts2/provider-openapi.json
echo "Specifications fetched (ref $SPEC_REF)"
```

To follow a new version of TS5: change `SPEC_REF`, run the script again, then review the diff of `spec/` before updating the code.
