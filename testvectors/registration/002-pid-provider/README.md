<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# Test vector 002: PID Provider (attestation issuer)

## 1. Context and role
This vector documents and validates the registration and issuance of a **WRPRC** (Wallet Relying Party Registration Certificate) token for a demonstration **person identification data provider (PID Provider)**, within the meaning of Implementing Regulation (EU) 2025/848 and ETSI TS 119 475.

- **Legal entity**: DEMO PID Provider
- **NTR identifier**: NTRFR-000000067 (SIREN 000000067)
- **Public status**: public_body: false
- **Legal entitlement**: https://uri.etsi.org/19475/Entitlement/PID_Provider
- **Issued attestations (provides_attestations)**:
  1. mso_mdoc (ISO/IEC 18013-5): doctype_value = eu.europa.ec.eudi.pid.1
  2. dc+sd-jwt (IETF SD-JWT VC): vct_values = ["urn:eudi:pid:1"]

## 2. Rules of the specifications that this vector follows
- **ETSI TS 119 475 Table 7**: issuer token containing **no** relying-party block (intended_use_id, purpose, credentials).
- **ETSI TS 119 475 Annex A.2**: entitlement given as a full canonical URI (https://uri.etsi.org/19475/Entitlement/PID_Provider).
- **OpenID4VP § 6.1 & Annex C**: attestation metadata (meta) as an object with doctype_value or vct_values.
- **OpenID4VCI**: issuer_info.json format ({"format": "registration_cert", "data": "<jwt>"}).

## 3. Vector files
- request.json: original registration request submitted by the declarant.
- wrprc.jwt: compact JWS token signed (JAdES B-B) by the registration authority.
- wrprc.payload.json: decoded JSON payload of the WRPRC token.
- issuer_info.json: OpenID4VCI snippet for the PID provider configuration.
- chain.pem: certification chain of the associated WRPAC certificate.

## 4. Automated verification
```bash
go test -v -count=1 -run TestProduceAndVerifyVector002_PIDProvider ./pkg/dcqlcheck
```
