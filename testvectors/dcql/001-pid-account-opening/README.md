<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# DCQL test vector 001 - PID account opening

## Context and network
- **Network**: demonstration (`https://registrar.example.org`)
- **WRP** : `FR-SIREN-000000018` (Acme Bank & Trust S.A.)
- **Service** : `srv-acme-onboarding`
- **Intended Use** : `ouverture-compte`
- **Generation date**: 2026-12-22T06:58:24Z

## PKI used (a throw-away demonstration authority)
The certificates of this vector were issued by "DEMO Trust Services", an authority made for the tests: it is not a national authority, and nothing it signs is valid outside this repository.

- **WRPAC CA (`ca-wrpac-v1`)**:
  - Subject: CN=DEMO AC WRPAC,O=DEMO Trust Services,C=FR,2.5.4.97=#13134e545246522d44454d4f303030303030303031
  - SHA-256: 9da61b8ea5f779fe1dd6a0779c03b6231595c65844a37f0bb561c75d1fd542d1
- **WRPAC CA root (`ca-root-wrpac-v1`)**:
  - Subject: CN=DEMO Root AC WRPAC,O=DEMO Trust Services,C=FR,2.5.4.97=#13134e545246522d44454d4f303030303030303031
  - SHA-256: 58f588a8f93c2f893d3851744de46b86fa22edaa5a28ab4bc3a3da6b24bc64ff
- **WRPRC CA (`ca-wrprc-signer-v1`)**:
  - Subject: CN=DEMO AC WRPRC,O=DEMO Trust Services,C=FR,2.5.4.97=#13134e545246522d44454d4f303030303030303031
  - SHA-256: f31b97b9d2a736c0dda1abcb05d52fc358b7a5d8a69684626f245efa0607fd41
- **WRPRC signer (`wrprc-signer-v2`)**:
  - Subject: CN=DEMO WRPRC Provider Signer 01,O=DEMO Trust Services,C=FR,2.5.4.97=#13134e545246522d44454d4f303030303030303032
  - SHA-256: 6f8b269a959ff932484df153c3c8868eb4bc08e625412a8e4f59654d4f18a237
- **Status list signer (`wrprc-statuslist-signer-v1`)**:
  - Subject: CN=DEMO WRPRC Status List Signer 01,O=DEMO Trust Services,C=FR,2.5.4.97=#13134e545246522d44454d4f303030303030303032
  - SHA-256: 6f7df274d28275e5c3444c0b0af46a25ca7e6b28aaabfaef97024456e3d3c72a

## Observed dates and validity
- **WRPRC (`wrprc.jwt`)**:
  - iat: 2026-12-22T06:58:24Z
  - exp: 2027-12-22T06:58:24Z
- **WRPAC (`wrpac.pem`)**:
  - notBefore: 2026-12-22T06:53:24Z
  - notAfter: 2027-12-22T06:58:24Z
- **Status list (`status-list.jwt`)**:
  - iat: 2026-12-22T06:58:24Z
  - exp: 2027-06-20T06:58:24Z
  - ttl: 3600 seconds
- **WRPAC CRL (`ca-wrpac.crl`)**:
  - thisUpdate: 2026-12-22T06:58:23Z
  - nextUpdate: 2026-12-23T06:58:23Z

## How it was produced
The WRPRC was never built by hand. It was issued end to end by the registrar through the regular workflow:
1. Creation/update request by the declarant (`model.Request`)
2. Review and formal acceptance by the operator (`model.ReqStatusAccepted`)
3. Execution of the issuance service (`issuance.Service.ApplyAcceptedRequest`)
   - Key pair generation and issuance of the access certificate `WRPAC` via `ca-wrpac-v1`
   - ES256 JWS signature of the `WRPRC` token via `wrprc-signer-v2`
   - Index registration in the OAuth (IETF) Token Status List signed via `wrprc-statuslist-signer-v1`

For test case KO-07, a second WRPRC (`wrprc-index0.jwt`) was issued through the same workflow for the intended use `ouverture-compte-index0`, declaring only the claim `["nationalities", 0]`.

## Included files
- `wrprc.jwt`: the signed WRPRC token issued by the registrar.
- `wrprc.payload.json`: the WRPRC payload decoded from `wrprc.jwt` with a Python script.
- `wrpac.pem`: the WRPAC certificate (X.509 v3) of the associated WRP.
- `ca-wrpac.pem`: certificate of the CA that issued the WRPAC (`ca-wrpac-v1`).
- `ca-root-wrpac.pem`: root certificate of the WRPAC CA (`ca-root-wrpac-v1`).
- `ca-wrpac.crl`: X.509 revocation list of the WRPAC CA, matching the distribution point in the WRPAC.
- `chain.pem`: the full certification chain of the WRPRC signer (`wrprc-signer-v2 -> ca-wrprc-signer-v1 -> ca-root-wrprc-v1`).
- `status-list.jwt`: the Token Status List referenced in the WRPRC, signed by `wrprc-statuslist-signer-v1`.
- `wrprc-index0.jwt`: the second WRPRC, issued to test case KO-07.
- `wrprc-index0.payload.json`: the decoded payload of the second WRPRC.
- `dcql-cases.json`: the suite of 15 DCQL queries with the expected verdict and the DCQL / OpenID4VP rule.
- `sources.json`: complete inventory of the vector files with their origin and SHA-256 hash.

## Exact reproduction commands
```bash
# Run the regeneration test and check the DCQL cases
go test -v -count=1 -run TestProduceAndVerifyVector001 ./pkg/dcqlcheck -update

# Decode the WRPRC token into readable JSON
python3 -c "import json, base64, sys; parts = open('wrprc.jwt').read().strip().split('.'); print(json.dumps(json.loads(base64.urlsafe_b64decode(parts[1] + '=' * (-len(parts[1]) % 4))), indent=2))" > wrprc.payload.json
```
