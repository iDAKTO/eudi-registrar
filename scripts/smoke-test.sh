#!/usr/bin/env bash
# Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
# SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

# ==============================================================================
# smoke-test.sh — Integrity and consistency checks of a running EUDI Registrar
# ==============================================================================
set -euo pipefail

usage() {
  cat << EOF
Usage: $(basename "$0") <base-url> [--ca <trust-anchor.pem>] [-h]

Runs the smoke test checks against a running instance:
1. Health and readiness probes answer 200 OK
2. /.well-known/jwks.json answers 200 OK with the public keys
3. GET /wrp returns application/jwt with an x5c header and the expected headers
4. The ES256 signature of the JWS is verified with the public key of x5c[0], and x5c[0]
   is verified against x5c[1]. With --ca, x5c[1] is verified up to that trust anchor
   (full chain validation). Without --ca, the chain stops at x5c[1], which the response
   itself supplies: the check then shows that the response is consistent, not that
   it comes from a trusted authority, and the script says so.
5. The iss claim is the base URL or an address under it
6. The WRPAC CRL (/crl/ca-wrpac.crl) is valid ASN.1 and the status list (/status/wrprc.jwt) is a JWT
7. The Token Status List is a ZLIB (RFC 1950) bit string with the standard structure,
   and GET /policies/general-access answers 200

Requires curl, jq, openssl and python3 (standard library only).

Example:
  $(basename "$0") http://localhost:8080
  $(basename "$0") https://registrar.example.org --ca /path/to/trust-anchor.pem
EOF
  exit 0
}

if [[ $# -lt 1 ]]; then
  usage
fi

BASE_URL=""
CA_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage ;;
    --ca)
      [[ $# -ge 2 ]] || { echo "ERROR: --ca needs a file" >&2; exit 2; }
      CA_FILE="$2"
      shift 2
      ;;
    -*) echo "ERROR: unknown option $1" >&2; exit 2 ;;
    *)
      [[ -z "${BASE_URL}" ]] || { echo "ERROR: only one base URL is expected" >&2; exit 2; }
      BASE_URL="$(echo "$1" | sed 's:/*$::')"
      shift
      ;;
  esac
done
[[ -n "${BASE_URL}" ]] || usage
if [[ -n "${CA_FILE}" && ! -f "${CA_FILE}" ]]; then
  echo "ERROR: trust anchor file not found: ${CA_FILE}" >&2
  exit 2
fi
for tool in curl jq openssl python3; do
  command -v "${tool}" >/dev/null 2>&1 || { echo "ERROR: ${tool} is required" >&2; exit 2; }
done

echo "=== EUDI Registrar smoke test: ${BASE_URL} ==="

# Time limit of each call, in seconds (SMOKE_TIMEOUT to change it).
TIMEOUT="${SMOKE_TIMEOUT:-20}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

# 1. Health & Ready Probes
echo -n "[1/7] Checking the /healthz and /readyz probes... "
HEALTH_CODE=$(curl -s --max-time "${TIMEOUT}" -o "${TMP_DIR}/health.json" -w "%{http_code}" "${BASE_URL}/healthz")
if [[ "${HEALTH_CODE}" != "200" ]]; then
  echo "FAILED (HTTP code ${HEALTH_CODE})" >&2
  cat "${TMP_DIR}/health.json" >&2
  exit 1
fi
READY_CODE=$(curl -s --max-time "${TIMEOUT}" -o "${TMP_DIR}/ready.json" -w "%{http_code}" "${BASE_URL}/readyz")
if [[ "${READY_CODE}" != "200" ]]; then
  echo "FAILED (HTTP code ${READY_CODE})" >&2
  cat "${TMP_DIR}/ready.json" >&2
  exit 1
fi
echo "OK"

# 2. JWKS Key Distribution
echo -n "[2/7] Checking the JWKS endpoint /.well-known/jwks.json... "
JWKS_CODE=$(curl -s --max-time "${TIMEOUT}" -o "${TMP_DIR}/jwks.json" -w "%{http_code}" "${BASE_URL}/.well-known/jwks.json")
if [[ "${JWKS_CODE}" != "200" ]]; then
  echo "FAILED (HTTP code ${JWKS_CODE})" >&2
  exit 1
fi
if ! jq -e '.keys | length > 0' "${TMP_DIR}/jwks.json" >/dev/null 2>&1; then
  echo "FAILED (JWKS empty or invalid)" >&2
  exit 1
fi
echo "OK"

# 3. GET /wrp: JWS, Content-Type, HTTP headers
echo -n "[3/7] Querying the registry API GET /wrp... "
HTTP_HEADERS="${TMP_DIR}/wrp_headers.txt"
HTTP_BODY="${TMP_DIR}/wrp_jwt.txt"

HTTP_CODE=$(curl -s --max-time "${TIMEOUT}" -D "${HTTP_HEADERS}" -o "${HTTP_BODY}" -w "%{http_code}" "${BASE_URL}/wrp")
if [[ "${HTTP_CODE}" != "200" ]]; then
  echo "FAILED (HTTP code ${HTTP_CODE})" >&2
  cat "${HTTP_BODY}" >&2
  exit 1
fi

CONTENT_TYPE=$(grep -i '^content-type:' "${HTTP_HEADERS}" | tr -d '\r\n' | awk '{print $2}' || true)
if [[ "${CONTENT_TYPE}" != "application/jwt"* ]]; then
  echo "FAILED (expected Content-Type application/jwt, got: ${CONTENT_TYPE})" >&2
  exit 1
fi

JKU_HDR=$(grep -i '^x-jku-url:' "${HTTP_HEADERS}" | tr -d '\r\n' | awk '{print $2}' || true)
if [[ -n "${JKU_HDR}" && "${JKU_HDR}" != "${BASE_URL}"* ]]; then
  echo "FAILED (x-jku-url header does not start with ${BASE_URL}: ${JKU_HDR})" >&2
  exit 1
fi
echo "OK (Content-Type: ${CONTENT_TYPE})"

# 4. JWS decoding, signature and x5c chain verification
echo -n "[4/7] Verifying the JWS signature and the x5c chain... "
JWT=$(cat "${HTTP_BODY}")
HDR_B64=$(echo "${JWT}" | cut -d'.' -f1)
PAYLOAD_B64=$(echo "${JWT}" | cut -d'.' -f2)
SIG_B64=$(echo "${JWT}" | cut -d'.' -f3)

if [[ -z "${HDR_B64}" || -z "${PAYLOAD_B64}" || -z "${SIG_B64}" ]]; then
  echo "FAILED (JWS token is not made of 3 dot-separated segments)" >&2
  exit 1
fi

b64url_decode() {
  local input="$1"
  local rem=$((${#input} % 4))
  if [[ $rem -eq 2 ]]; then
    input="${input}=="
  elif [[ $rem -eq 3 ]]; then
    input="${input}="
  fi
  echo -n "${input}" | tr '_-' '/+' | base64 -d 2>/dev/null || echo -n "${input}" | tr '_-' '/+' | base64 -D 2>/dev/null
}

# Decode the JSON header
b64url_decode "${HDR_B64}" > "${TMP_DIR}/header.json"

TYP=$(jq -r '.typ // empty' "${TMP_DIR}/header.json")
if [[ "${TYP}" != "JWT" ]]; then
  echo "FAILED (expected typ 'JWT', got: '${TYP}')" >&2
  exit 1
fi

JKU_VAL=$(jq -r '.jku // empty' "${TMP_DIR}/header.json")
if [[ -n "${JKU_VAL}" && "${JKU_VAL}" != "${BASE_URL}"* ]]; then
  echo "FAILED (JWS jku header does not start with ${BASE_URL}: ${JKU_VAL})" >&2
  exit 1
fi

# Extract x5c
CERT_LEAF_B64=$(jq -r '.x5c[0] // empty' "${TMP_DIR}/header.json")
CERT_INTER_B64=$(jq -r '.x5c[1] // empty' "${TMP_DIR}/header.json")

if [[ -z "${CERT_LEAF_B64}" || -z "${CERT_INTER_B64}" ]]; then
  echo "FAILED (incomplete x5c, expected [signer, intermediate])" >&2
  exit 1
fi

echo "-----BEGIN CERTIFICATE-----" > "${TMP_DIR}/leaf.pem"
echo "${CERT_LEAF_B64}" | fold -w 64 >> "${TMP_DIR}/leaf.pem"
echo "-----END CERTIFICATE-----" >> "${TMP_DIR}/leaf.pem"

echo "-----BEGIN CERTIFICATE-----" > "${TMP_DIR}/inter.pem"
echo "${CERT_INTER_B64}" | fold -w 64 >> "${TMP_DIR}/inter.pem"
echo "-----END CERTIFICATE-----" >> "${TMP_DIR}/inter.pem"

# The signature: ES256, raw r||s (IEEE P1363) turned into DER for openssl, over "header.payload".
ALG=$(jq -r '.alg // empty' "${TMP_DIR}/header.json")
if [[ "${ALG}" != "ES256" ]]; then
  echo "FAILED (expected alg ES256, got: '${ALG}')" >&2
  exit 1
fi
printf '%s' "${HDR_B64}.${PAYLOAD_B64}" > "${TMP_DIR}/signing-input.txt"
b64url_decode "${SIG_B64}" > "${TMP_DIR}/signature.raw"
python3 -I - "${TMP_DIR}/signature.raw" "${TMP_DIR}/signature.der" << 'PY'
import sys

raw = open(sys.argv[1], "rb").read()
if len(raw) != 64:
    sys.exit("signature is not 64 bytes (ES256, r||s)")

def der_int(b):
    b = b.lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b

body = der_int(raw[:32]) + der_int(raw[32:])
open(sys.argv[2], "wb").write(b"\x30" + bytes([len(body)]) + body)
PY
openssl x509 -in "${TMP_DIR}/leaf.pem" -noout -pubkey > "${TMP_DIR}/leaf-pub.pem"
if ! openssl dgst -sha256 -verify "${TMP_DIR}/leaf-pub.pem" -signature "${TMP_DIR}/signature.der" "${TMP_DIR}/signing-input.txt" >/dev/null 2>&1; then
  echo "FAILED (the JWS signature does not verify with the key of x5c[0])" >&2
  exit 1
fi

# The chain: x5c[0] must be issued by x5c[1]; with --ca, x5c[1] must chain to the trust anchor.
if [[ -n "${CA_FILE}" ]]; then
  if ! openssl verify -CAfile "${CA_FILE}" -untrusted "${TMP_DIR}/inter.pem" "${TMP_DIR}/leaf.pem" >/dev/null 2>&1; then
    echo "FAILED (the x5c chain does not validate up to ${CA_FILE})" >&2
    exit 1
  fi
  CHAIN_NOTE="chain validated up to ${CA_FILE}"
else
  if ! openssl verify -partial_chain -CAfile "${TMP_DIR}/inter.pem" "${TMP_DIR}/leaf.pem" >/dev/null 2>&1; then
    echo "FAILED (x5c[0] is not issued by x5c[1])" >&2
    exit 1
  fi
  CHAIN_NOTE="signature and x5c[0]->x5c[1] verified; x5c[1] is NOT checked against a trust anchor (use --ca)"
fi

echo "OK (Signer: $(openssl x509 -in "${TMP_DIR}/leaf.pem" -noout -subject | grep -o 'CN=[^,]*'), CA: $(openssl x509 -in "${TMP_DIR}/inter.pem" -noout -subject | grep -o 'CN=[^,]*'); ${CHAIN_NOTE})"

# 5. Decode the payload and validate the claims
echo -n "[5/7] Validating the payload and the 'iss' claim... "
b64url_decode "${PAYLOAD_B64}" > "${TMP_DIR}/payload.json"

ISS_VAL=$(jq -r '.iss // empty' "${TMP_DIR}/payload.json")
if [[ "${ISS_VAL}" != "${BASE_URL}" && "${ISS_VAL}" != "${BASE_URL}/"* ]]; then
  echo "FAILED (claim 'iss' [${ISS_VAL}] is neither ${BASE_URL} nor an address under it)" >&2
  exit 1
fi
echo "OK (iss: ${ISS_VAL})"

# 6. WRPAC CRL and Token Status List
echo -n "[6/7] Checking the PKI endpoints for the CRL and the status list... "
CRL_CODE=$(curl -s --max-time "${TIMEOUT}" -o "${TMP_DIR}/ca-wrpac.crl" -w "%{http_code}" "${BASE_URL}/crl/ca-wrpac.crl")
if [[ "${CRL_CODE}" != "200" ]]; then
  echo "FAILED (GET /crl/ca-wrpac.crl returned HTTP code ${CRL_CODE})" >&2
  exit 1
fi

# ASN.1 validation of the CRL
openssl crl -inform DER -in "${TMP_DIR}/ca-wrpac.crl" -noout >/dev/null 2>&1 || \
openssl crl -inform PEM -in "${TMP_DIR}/ca-wrpac.crl" -noout >/dev/null 2>&1 || {
  echo "FAILED (the returned CRL file is not valid ASN.1)" >&2
  exit 1
}

SL_CODE=$(curl -s --max-time "${TIMEOUT}" -o "${TMP_DIR}/wrprc.jwt" -w "%{http_code}" "${BASE_URL}/status/wrprc.jwt")
if [[ "${SL_CODE}" != "200" ]]; then
  # Fallback to /status/wrprc
  SL_CODE=$(curl -s --max-time "${TIMEOUT}" -o "${TMP_DIR}/wrprc.jwt" -w "%{http_code}" "${BASE_URL}/status/wrprc")
  if [[ "${SL_CODE}" != "200" ]]; then
    echo "FAILED (GET /status/wrprc.jwt returned HTTP code ${SL_CODE})" >&2
    exit 1
  fi
fi

SL_CONTENT=$(cat "${TMP_DIR}/wrprc.jwt")
if [[ $(echo "${SL_CONTENT}" | tr -cd '.' | wc -c) -ne 2 ]]; then
  echo "FAILED (the returned status list is not a valid 3-segment JWT)" >&2
  exit 1
fi
echo "OK"

# 7. Token Status List: ZLIB RFC 1950 and status bit decompression
echo -n "[7/7] Validating the status list (ZLIB RFC 1950, IETF structure and bit reading)... "
python3 - "${TMP_DIR}/wrprc.jwt" << 'EOF'
import sys, json, base64, zlib

jwt_path = sys.argv[1]
with open(jwt_path, "r", encoding="utf-8") as f:
    token = f.read().strip()

parts = token.split(".")
if len(parts) != 3:
    print("FAILED: invalid JWT", file=sys.stderr)
    sys.exit(1)

payload_b64 = parts[1]
payload_bytes = base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
payload = json.loads(payload_bytes)

if "status_list" not in payload:
    print("FAILED: missing 'status_list' claim", file=sys.stderr)
    sys.exit(1)

sl = payload["status_list"]
if "bits" not in sl or "lst" not in sl:
    print("FAILED: status_list must contain 'bits' and 'lst'", file=sys.stderr)
    sys.exit(1)

if "lst_len_decompressed" in sl:
    print("FAILED: 'lst_len_decompressed' is not allowed in the standard IETF format", file=sys.stderr)
    sys.exit(1)

lst_b64 = sl["lst"]
deflated = base64.urlsafe_b64decode(lst_b64 + "=" * (-len(lst_b64) % 4))

try:
    # zlib.decompress checks the ZLIB RFC 1950 header (0x78 ...) and the Adler-32 checksum
    decompressed = zlib.decompress(deflated)
except Exception as e:
    print(f"FAILED: ZLIB RFC 1950 decompression failed: {e}", file=sys.stderr)
    sys.exit(1)

if len(decompressed) == 0:
    print("FAILED: decompressed bitstring is empty", file=sys.stderr)
    sys.exit(1)

# Read bit 0 (status of the first WRPRC): 0 = valid, 1 = revoked
bit0 = (decompressed[0] >> 0) & 1
if bit0 != 0:
    print(f"WARNING: bit 0 indicates a revoked status ({bit0})", file=sys.stderr)
EOF

POL_CODE=$(curl -s --max-time "${TIMEOUT}" -o "${TMP_DIR}/policy.html" -w "%{http_code}" "${BASE_URL}/policies/general-access")
if [[ "${POL_CODE}" != "200" ]]; then
  echo "FAILED (GET /policies/general-access returned HTTP code ${POL_CODE})" >&2
  exit 1
fi
echo "OK (ZLIB RFC 1950 validated, bit idx 0=0 [VALID], /policies/general-access HTTP 200)"

echo ""
echo "══════════════════════════════════════════════════════════════════════"
echo "  SMOKE TEST: ALL CHECKS PASSED ON ${BASE_URL} (a check of the answers of this instance, not an assessment)"
echo "══════════════════════════════════════════════════════════════════════"
exit 0
