<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# Specification files

The files of this directory are **not** written by iDAKTO and are **not** under the licence of this project
(except `ts5/embed.go`, which embeds two of them in the server). They come from the European Commission:

- source repository: `eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications`, directory
  `docs/technical-specifications/` and its `api/` folder;
- copyright: © European Union, 2025-2026;
- licence: Creative Commons Attribution 4.0 International (CC BY 4.0), <https://creativecommons.org/licenses/by/4.0/legalcode>.
  The README of the source repository says "This repository is licensed under the Attribution 4.0 International
  (CC BY 4.0)"; each specification document says "made available under the Creative Commons Attribution 4.0
  International licence (CC BY 4.0), unless otherwise stated"; the API files carry no licence line of their own.

**Changes.** The licence asks to indicate changes. These files were copied for use in this project and they have
**not been compared with the source for this release**: treat each of them as possibly modified. The file names
here differ from the names in the source.

| File here | File of the source | Directory of the source | Licence |
|---|---|---|---|
| `ts2/provider-openapi.json` | `ts2-openapi-eudi-provider.json` | `docs/technical-specifications/api/` | CC BY 4.0 |
| `ts5/openapi.yml` | `ts5-openapi31-registrar-api.yml` | `docs/technical-specifications/api/` | CC BY 4.0 |
| `ts5/data-model.schema.json` | `ts5-json-common-rp-data-model.json` | `docs/technical-specifications/api/` | CC BY 4.0 |
| `ts5/data-model.xsd` | `ts5-xsd-common-rp-data-model.xsd` | `docs/technical-specifications/api/` | CC BY 4.0 |
| `ts5/ts5.md` | `ts5-common-formats-and-api-for-rp-registration-information.md` | `docs/technical-specifications/` | CC BY 4.0 |
| `ts5/ts6.md` | `ts6-common-set-of-rp-information-to-be-registered.md` | `docs/technical-specifications/` | CC BY 4.0 |
| `ts11/catalogue-openapi.yml` | `ts11-cat-of-attestations-jwt-openapi31.yml` | `docs/technical-specifications/api/` | CC BY 4.0 |
| `ts11/attributes.schema.json` | `ts11-cat-of-attributes-datamodel.json` | `docs/technical-specifications/api/` | CC BY 4.0 |
| `ts11/attestations.schema.json` | `ts11-json-cat-attestations-data-model.json` | `docs/technical-specifications/api/` | CC BY 4.0 |

Relative links and images inside `ts5/ts5.md` and `ts5/ts6.md` point to files of the source repository that are not
here. The same list is in [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md).
