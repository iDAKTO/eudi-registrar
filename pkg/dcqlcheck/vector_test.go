// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package dcqlcheck_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/dcqlcheck"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

var updateVectors = flag.Bool("update", false, "regenerate test vector files")

func shouldUpdateVectors() bool {
	return (updateVectors != nil && *updateVectors) || os.Getenv("UPDATE_VECTORS") == "1"
}

type TestCase struct {
	ID          string          `json:"id"`
	DCQLQuery   json.RawMessage `json:"dcql_query"`
	Expected    string          `json:"expected"`
	Rule        string          `json:"rule"`
	Explanation string          `json:"explanation"`
}

func TestProduceAndVerifyVector001(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "dcql-vector-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	caDir := os.Getenv("REGISTRAR_CA_DIR")
	if caDir == "" {
		t.Skip("REGISTRAR_CA_DIR not set, test vector 001 skipped (no default relative path)")
	}
	if _, err := os.Stat(caDir); err != nil {
		t.Skipf("REGISTRAR_CA_DIR directory (%s) not found, test vector 001 skipped: %v", caDir, err)
	}

	cfg := &config.Config{
		Paths: config.PathsConfig{
			DataDir: tempDir,
			CADir:   caDir,
		},
		Server: config.ServerConfig{
			PublicURL: "https://registrar.example.org",
		},
		Security: config.SecurityConfig{
			KEKSecret:        "test-kek-passphrase-32bytes-secret!",
			KeyRetentionDays: 7,
		},
		PKI: config.PKIConfig{
			RegisterSignerName:   "registrar-signer-v1",
			WRPACCAName:          "ca-wrpac-v1",
			WRPRCSignerName:      "wrprc-signer-v2",
			StatusListSignerName: "wrprc-statuslist-signer-v1",
		},
	}

	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("failed to load CA: %v", err)
	}

	repo, err := repository.NewFileRepository(tempDir)
	if err != nil {
		t.Fatalf("failed to create repository: %v", err)
	}

	svc, err := issuance.NewService(repo, loader, cfg, tempDir)
	if err != nil {
		t.Fatalf("failed to create issuance service: %v", err)
	}

	// 1. Load seed WRP for FR-SIREN-000000018
	seedFile := "../../data/seed/wrp/FR-SIREN-000000018.json"
	rawWRP, err := os.ReadFile(seedFile)
	if err != nil {
		t.Fatalf("failed to read seed WRP: %v", err)
	}
	var wrp model.WalletRelyingParty
	if err := json.Unmarshal(rawWRP, &wrp); err != nil {
		t.Fatalf("failed to parse seed WRP: %v", err)
	}

	// Remove previous certificate history to generate a clean new issuance
	wrp.Certificates = nil

	// 2. Normal workflow: Request submitted -> Operator accepted -> Issuance
	now := time.Now().UTC()
	req := &model.Request{
		RequestID:     "req-vector-001",
		Type:          model.ReqTypeCreate,
		WRPIdentifier: wrp.Identifier,
		Status:        model.ReqStatusAccepted,
		SubmittedBy:   "declarant_acme",
		SubmittedAt:   &now,
		Proposed:      wrp,
	}

	if err := svc.ApplyAcceptedRequest(req, "operator_audit"); err != nil {
		t.Fatalf("ApplyAcceptedRequest failed: %v", err)
	}

	savedWRP, err := repo.GetWRP(wrp.Identifier)
	if err != nil {
		t.Fatalf("GetWRP failed: %v", err)
	}

	var wrprcID string
	var wrpacSerial string
	for _, c := range savedWRP.Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" && c.IUseID == "ouverture-compte" {
			wrprcID = c.ID
		}
		if c.Type == "WRPAC" && c.Status == "VALID" {
			wrpacSerial = c.SerialHex
		}
	}

	if wrprcID == "" {
		t.Fatalf("no valid WRPRC found in saved WRP")
	}
	if wrpacSerial == "" {
		t.Fatalf("no valid WRPAC found in saved WRP")
	}

	wrprcJWTBytes, err := repo.GetWRPRCJWS(wrp.Identifier, wrprcID)
	if err != nil {
		t.Fatalf("failed to read WRPRC JWS: %v", err)
	}

	wrpacPEM, err := repo.GetWRPACCert(wrp.Identifier, wrpacSerial)
	if err != nil {
		t.Fatalf("failed to read WRPAC PEM: %v", err)
	}

	slJWT := svc.GetStatusList()
	if slJWT == "" {
		t.Fatalf("status list JWT is empty")
	}

	// Build chain.pem for WRPRC signer
	var chainBuf bytes.Buffer
	for _, cert := range loader.WRPRCSigner.Chain {
		_ = pem.Encode(&chainBuf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})
	}
	if loader.WRPRCSigner.RootCert != nil {
		_ = pem.Encode(&chainBuf, &pem.Block{
			Type:  "CERTIFICATE",
			Bytes: loader.WRPRCSigner.RootCert.Raw,
		})
	}

	// 3. Emit 2nd WRPRC for KO-07 with ["nationalities", 0]
	wrp2 := wrp
	wrp2.Services[0].IntendedUses[0].IntendedUseID = "ouverture-compte-index0"
	wrp2.Services[0].IntendedUses[0].Credentials[0].Claims[4].Path = []any{"nationalities", 0}
	req2 := &model.Request{
		RequestID:     "req-vector-002-ko07",
		Type:          model.ReqTypeUpdateTransparency,
		WRPIdentifier: wrp.Identifier,
		Status:        model.ReqStatusAccepted,
		SubmittedBy:   "declarant_acme",
		SubmittedAt:   &now,
		Proposed:      wrp2,
	}
	if err := svc.ApplyAcceptedRequest(req2, "operator_audit"); err != nil {
		t.Fatalf("ApplyAcceptedRequest for KO-07 failed: %v", err)
	}
	savedWRP2, err := repo.GetWRP(wrp.Identifier)
	if err != nil {
		t.Fatalf("GetWRP 2 failed: %v", err)
	}
	var wrprcIndex0ID string
	for _, c := range savedWRP2.Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" && c.IUseID == "ouverture-compte-index0" {
			wrprcIndex0ID = c.ID
		}
	}
	if wrprcIndex0ID == "" {
		t.Fatalf("no valid WRPRC found for KO-07")
	}
	wrprcIndex0JWTBytes, err := repo.GetWRPRCJWS(wrp.Identifier, wrprcIndex0ID)
	if err != nil {
		t.Fatalf("failed to read WRPRC index0 JWS: %v", err)
	}

	// 4. Target vector directory
	vectorDir := "../../testvectors/dcql/001-pid-account-opening"

	if shouldUpdateVectors() {
		if err := os.MkdirAll(vectorDir, 0755); err != nil {
			t.Fatalf("failed to create vector dir: %v", err)
		}

		if err := os.WriteFile(filepath.Join(vectorDir, "wrprc.jwt"), wrprcJWTBytes, 0644); err != nil {
			t.Fatalf("failed to write wrprc.jwt: %v", err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "wrpac.pem"), wrpacPEM, 0644); err != nil {
			t.Fatalf("failed to write wrpac.pem: %v", err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "chain.pem"), chainBuf.Bytes(), 0644); err != nil {
			t.Fatalf("failed to write chain.pem: %v", err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "status-list.jwt"), []byte(slJWT), 0644); err != nil {
			t.Fatalf("failed to write status-list.jwt: %v", err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "wrprc-index0.jwt"), wrprcIndex0JWTBytes, 0644); err != nil {
			t.Fatalf("failed to write wrprc-index0.jwt: %v", err)
		}

		// Export the WRPAC CA and the root so that the vector is self-contained
		if loader.WRPACCA != nil && loader.WRPACCA.Certificate != nil {
			var caWRPACBuf bytes.Buffer
			_ = pem.Encode(&caWRPACBuf, &pem.Block{
				Type:  "CERTIFICATE",
				Bytes: loader.WRPACCA.Certificate.Raw,
			})
			if err := os.WriteFile(filepath.Join(vectorDir, "ca-wrpac.pem"), caWRPACBuf.Bytes(), 0644); err != nil {
				t.Fatalf("failed to write ca-wrpac.pem: %v", err)
			}
		}
		if loader.WRPACCA != nil && loader.WRPACCA.RootCert != nil {
			var caRootWRPACBuf bytes.Buffer
			_ = pem.Encode(&caRootWRPACBuf, &pem.Block{
				Type:  "CERTIFICATE",
				Bytes: loader.WRPACCA.RootCert.Raw,
			})
			if err := os.WriteFile(filepath.Join(vectorDir, "ca-root-wrpac.pem"), caRootWRPACBuf.Bytes(), 0644); err != nil {
				t.Fatalf("failed to write ca-root-wrpac.pem: %v", err)
			}
		}

		// CRL de l'AC WRPAC correspondant au point de distribution
		crlSourcePath := filepath.Join(caDir, "crl", "ca-wrpac.crl")
		crlBytes, err := os.ReadFile(crlSourcePath)
		if err != nil {
			t.Fatalf("failed to read source CRL %s: %v", crlSourcePath, err)
		}
		if err := os.WriteFile(filepath.Join(vectorDir, "ca-wrpac.crl"), crlBytes, 0644); err != nil {
			t.Fatalf("failed to write ca-wrpac.crl: %v", err)
		}

		// 5. Decode wrprc.jwt and wrprc-index0.jwt using Python script to produce wrprc.payload.json
		pyScript := `
import json, base64, sys

def decode_jwt(jwt_str):
    parts = jwt_str.strip().split('.')
    if len(parts) != 3:
        raise ValueError("Invalid JWT")
    payload = parts[1]
    # base64url padding
    payload += '=' * (-len(payload) % 4)
    data = base64.urlsafe_b64decode(payload)
    return json.loads(data.decode('utf-8'))

with open(sys.argv[1], 'r') as f:
    token = f.read()

payload = decode_jwt(token)
with open(sys.argv[2], 'w') as f:
    json.dump(payload, f, indent=2, ensure_ascii=False)
`
		pyFile := filepath.Join(tempDir, "decode.py")
		if err := os.WriteFile(pyFile, []byte(pyScript), 0644); err != nil {
			t.Fatalf("failed to write py decode script: %v", err)
		}

		cmd := exec.Command("python3", pyFile, filepath.Join(vectorDir, "wrprc.jwt"), filepath.Join(vectorDir, "wrprc.payload.json"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python decode failed: %v, out: %s", err, string(out))
		}

		cmd2 := exec.Command("python3", pyFile, filepath.Join(vectorDir, "wrprc-index0.jwt"), filepath.Join(vectorDir, "wrprc-index0.payload.json"))
		if out, err := cmd2.CombinedOutput(); err != nil {
			t.Fatalf("python decode index0 failed: %v, out: %s", err, string(out))
		}
	} else {
		// When not updating vectors, verify existing vector files exist
		for _, fname := range []string{
			"wrprc.jwt", "wrpac.pem", "chain.pem", "status-list.jwt",
			"wrprc-index0.jwt", "wrprc.payload.json", "wrprc-index0.payload.json",
			"ca-wrpac.pem", "ca-root-wrpac.pem", "ca-wrpac.crl",
			"sources.json", "dcql-cases.json", "README.md",
		} {
			if _, err := os.Stat(filepath.Join(vectorDir, fname)); err != nil {
				t.Fatalf("existing vector file missing: %s", filepath.Join(vectorDir, fname))
			}
		}
	}

	// 6. Verify credentials block matches expected 3.2
	rawPayload, err := os.ReadFile(filepath.Join(vectorDir, "wrprc.payload.json"))
	if err != nil {
		t.Fatalf("failed to read decoded payload: %v", err)
	}
	var decodedPayload struct {
		Credentials []model.DCQLCredential `json:"credentials"`
	}
	if err := json.Unmarshal(rawPayload, &decodedPayload); err != nil {
		t.Fatalf("failed to parse decoded payload: %v", err)
	}

	expectedDCQLJSON := `[
  {"format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]},"claims":[
    {"path":["family_name"]},{"path":["given_name"]},{"path":["birthdate"]},
    {"path":["place_of_birth","country"]},{"path":["nationalities",null]}]},
  {"format":"mso_mdoc","meta":{"doctype_value":"eu.europa.ec.eudi.pid.1"},"claims":[
    {"path":["eu.europa.ec.eudi.pid.1","age_over_18"]}]}
]`
	var expectedCreds []model.DCQLCredential
	if err := json.Unmarshal([]byte(expectedDCQLJSON), &expectedCreds); err != nil {
		t.Fatalf("failed to unmarshal expected DCQL JSON: %v", err)
	}

	actualCredsJSON, _ := json.Marshal(decodedPayload.Credentials)
	expectedCredsJSON, _ := json.Marshal(expectedCreds)
	if string(actualCredsJSON) != string(expectedCredsJSON) {
		t.Errorf("credentials block mismatch!\nExpected: %s\nGot: %s", string(expectedCredsJSON), string(actualCredsJSON))
	}

	// 7. Write dcql-cases.json
	dcqlCasesContent := `[
  {
    "id": "OK-01",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"path": ["family_name"]},
            {"path": ["given_name"]},
            {"path": ["birthdate"]}
          ]
        }
      ]
    },
    "expected": "OK",
    "rule": "R2",
    "explanation": "simple subset of authorised claims"
  },
  {
    "id": "OK-02",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"path": ["place_of_birth", "country"]},
            {"path": ["nationalities", null]}
          ]
        }
      ]
    },
    "expected": "OK",
    "rule": "R2",
    "explanation": "nested claim and array with null wildcard"
  },
  {
    "id": "OK-03",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"path": ["nationalities", 0]}
          ]
        }
      ]
    },
    "expected": "OK",
    "rule": "R2",
    "explanation": "index covered by the null wildcard of the WRPRC"
  },
  {
    "id": "OK-04",
    "dcql_query": {
      "credentials": [
        {
          "id": "age",
          "format": "mso_mdoc",
          "meta": {
            "doctype_value": "eu.europa.ec.eudi.pid.1"
          },
          "claims": [
            {
              "path": ["eu.europa.ec.eudi.pid.1", "age_over_18"],
              "intent_to_retain": false
            }
          ]
        }
      ]
    },
    "expected": "OK",
    "rule": "R2",
    "explanation": "mdoc namespace and element declared"
  },
  {
    "id": "OK-05",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"id": "fn", "path": ["family_name"]},
            {"id": "gn", "path": ["given_name"]},
            {"id": "bd", "path": ["birthdate"]}
          ],
          "claim_sets": [
            ["fn", "gn", "bd"],
            ["fn", "bd"]
          ]
        }
      ]
    },
    "expected": "OK",
    "rule": "R4",
    "explanation": "all claim_sets options are fully covered"
  },
  {
    "id": "OK-06",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          }
        }
      ]
    },
    "expected": "OK",
    "rule": "R3",
    "explanation": "credential query without claims: credential authorised by the WRPRC (OpenID4VP 1.0 §6.1)"
  },
  {
    "id": "OK-07",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {
              "path": ["family_name"],
              "values": ["DUPONT", "MARTIN"]
            }
          ]
        }
      ]
    },
    "expected": "OK",
    "rule": "R6",
    "explanation": "claims with values: restriction outside the verdict, displayed only (OpenID4VP 1.0 §6.3)"
  },
  {
    "id": "KO-01",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"path": ["family_name"]},
            {"path": ["email"]}
          ]
        }
      ]
    },
    "expected": "KO",
    "rule": "R2",
    "explanation": "R2 undeclared claim (exists in the catalogue but not in the WRPRC)"
  },
  {
    "id": "KO-02",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"path": ["place_of_birth"]}
          ]
        }
      ]
    },
    "expected": "KO",
    "rule": "R2",
    "explanation": "R2 prefix: whole object requested while only country is authorised"
  },
  {
    "id": "KO-03",
    "dcql_query": {
      "credentials": [
        {
          "id": "age",
          "format": "mso_mdoc",
          "meta": {
            "doctype_value": "eu.europa.ec.eudi.pid.1"
          },
          "claims": [
            {"path": ["eu.europa.ec.eudi.pid.1", "birth_date"]}
          ]
        }
      ]
    },
    "expected": "KO",
    "rule": "R2",
    "explanation": "R2 mdoc: undeclared claim"
  },
  {
    "id": "KO-04",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:2"]
          },
          "claims": [
            {"path": ["family_name"]}
          ]
        }
      ]
    },
    "expected": "KO",
    "rule": "R1",
    "explanation": "R1 vct not allowed"
  },
  {
    "id": "KO-05",
    "dcql_query": {
      "credentials": [
        {
          "id": "dl",
          "format": "mso_mdoc",
          "meta": {
            "doctype_value": "org.iso.18013.5.1.mDL"
          },
          "claims": [
            {"path": ["org.iso.18013.5.1", "family_name"]}
          ]
        }
      ]
    },
    "expected": "KO",
    "rule": "R1",
    "explanation": "R1 doctype not allowed"
  },
  {
    "id": "KO-06",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"id": "fn", "path": ["family_name"]},
            {"id": "em", "path": ["email"]}
          ],
          "claim_sets": [
            ["fn"],
            ["fn", "em"]
          ]
        }
      ]
    },
    "expected": "KO",
    "rule": "R4",
    "explanation": "R4 claim_sets with an out-of-scope option (strict mode)"
  },
  {
    "id": "KO-07",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"path": ["nationalities", null]}
          ]
        }
      ]
    },
    "expected": "KO",
    "rule": "R2",
    "explanation": "R2 null requested while the WRPRC declares only an index"
  },
  {
    "id": "KO-08",
    "dcql_query": {
      "credentials": [
        {
          "id": "pid",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:pid:1"]
          },
          "claims": [
            {"path": ["family_name"]}
          ]
        },
        {
          "id": "unknown_cred",
          "format": "dc+sd-jwt",
          "meta": {
            "vct_values": ["urn:eudi:unknown:1"]
          },
          "claims": [
            {"path": ["some_claim"]}
          ]
        }
      ],
      "credential_sets": [
        {
          "options": [
            ["pid"],
            ["unknown_cred"]
          ],
          "required": true
        }
      ]
    },
    "expected": "KO",
    "rule": "R5",
    "explanation": "R5 required credential_sets entry references a non-compliant credential: unknown_cred"
  }
]
`
	if err := os.WriteFile(filepath.Join(vectorDir, "dcql-cases.json"), []byte(dcqlCasesContent), 0644); err != nil {
		t.Fatalf("failed to write dcql-cases.json: %v", err)
	}

	// 8. Write README.md
	parts := strings.Split(string(wrprcJWTBytes), ".")
	var wrprcClaims struct {
		Iat int64 `json:"iat"`
		Exp int64 `json:"exp"`
	}
	if len(parts) >= 2 {
		cBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(cBytes, &wrprcClaims)
	}
	wrprcIat := time.Unix(wrprcClaims.Iat, 0).UTC().Format(time.RFC3339)
	wrprcExp := time.Unix(wrprcClaims.Exp, 0).UTC().Format(time.RFC3339)

	var wrpacNotBefore, wrpacNotAfter string
	wrpacBlock, _ := pem.Decode(wrpacPEM)
	if wrpacBlock != nil {
		if c, err := x509.ParseCertificate(wrpacBlock.Bytes); err == nil {
			wrpacNotBefore = c.NotBefore.UTC().Format(time.RFC3339)
			wrpacNotAfter = c.NotAfter.UTC().Format(time.RFC3339)
		}
	}

	slParts := strings.Split(slJWT, ".")
	var slClaims struct {
		Iat int64 `json:"iat"`
		Exp int64 `json:"exp"`
		TTL int64 `json:"ttl"`
	}
	if len(slParts) >= 2 {
		cBytes, _ := base64.RawURLEncoding.DecodeString(slParts[1])
		_ = json.Unmarshal(cBytes, &slClaims)
	}
	slIat := time.Unix(slClaims.Iat, 0).UTC().Format(time.RFC3339)
	slExp := time.Unix(slClaims.Exp, 0).UTC().Format(time.RFC3339)

	crlSourcePath := filepath.Join(caDir, "crl", "ca-wrpac.crl")
	crlBytes, _ := os.ReadFile(crlSourcePath)
	var crlThisUpdate, crlNextUpdate string
	if crlParsed, err := x509.ParseRevocationList(crlBytes); err == nil {
		crlThisUpdate = crlParsed.ThisUpdate.UTC().Format(time.RFC3339)
		crlNextUpdate = crlParsed.NextUpdate.UTC().Format(time.RFC3339)
	}

	var caWRPACFp, caRootWRPACFp, caWRPRCFp, wrprcSignerFp, slSignerFp string
	if loader.WRPACCA != nil && loader.WRPACCA.Certificate != nil {
		caWRPACFp = fmt.Sprintf("%x", sha256.Sum256(loader.WRPACCA.Certificate.Raw))
	}
	if loader.WRPACCA != nil && loader.WRPACCA.RootCert != nil {
		caRootWRPACFp = fmt.Sprintf("%x", sha256.Sum256(loader.WRPACCA.RootCert.Raw))
	}
	if loader.WRPRCSigner != nil && len(loader.WRPRCSigner.Chain) > 1 {
		caWRPRCFp = fmt.Sprintf("%x", sha256.Sum256(loader.WRPRCSigner.Chain[1].Raw))
	}
	if loader.WRPRCSigner != nil && loader.WRPRCSigner.Certificate != nil {
		wrprcSignerFp = fmt.Sprintf("%x", sha256.Sum256(loader.WRPRCSigner.Certificate.Raw))
	}
	if loader.WRPRCStatusSigner != nil && loader.WRPRCStatusSigner.Certificate != nil {
		slSignerFp = fmt.Sprintf("%x", sha256.Sum256(loader.WRPRCStatusSigner.Certificate.Raw))
	}

	readmeContent := fmt.Sprintf(`# Real DCQL test vector 001 - PID account opening

## Context and network
- **Network**: National (`+"`https://registrar.example.org`"+`)
- **WRP** : `+"`FR-SIREN-000000018`"+` (Acme Bank & Trust S.A.)
- **Service** : `+"`srv-acme-onboarding`"+`
- **Intended Use** : `+"`ouverture-compte`"+`
- **Generation date**: %s

## PKI used (current national authorities)
- **WRPAC CA (`+"`ca-wrpac-v1`"+`)**:
  - Subject: %s
  - SHA-256: %s
- **WRPAC CA root (`+"`ca-root-wrpac-v1`"+`)**:
  - Subject: %s
  - SHA-256: %s
- **WRPRC CA (`+"`ca-wrprc-signer-v1`"+`)**:
  - Subject: %s
  - SHA-256: %s
- **WRPRC signer (`+"`wrprc-signer-v2`"+`)**:
  - Subject: %s
  - SHA-256: %s
- **Status list signer (`+"`wrprc-statuslist-signer-v1`"+`)**:
  - Subject: %s
  - SHA-256: %s

## Observed dates and validity
- **WRPRC (`+"`wrprc.jwt`"+`)**:
  - iat: %s
  - exp: %s
- **WRPAC (`+"`wrpac.pem`"+`)**:
  - notBefore: %s
  - notAfter: %s
- **Status list (`+"`status-list.jwt`"+`)**:
  - iat: %s
  - exp: %s
  - ttl: %d seconds
- **WRPAC CRL (`+"`ca-wrpac.crl`"+`)**:
  - thisUpdate: %s
  - nextUpdate: %s

## How it was produced
The WRPRC was never built by hand. It was issued end to end by the registrar through the regular workflow:
1. Creation/update request by the declarant (`+"`model.Request`"+`)
2. Review and formal acceptance by the operator (`+"`model.ReqStatusAccepted`"+`)
3. Execution of the issuance service (`+"`issuance.Service.ApplyAcceptedRequest`"+`)
   - Key pair generation and issuance of the access certificate `+"`WRPAC`"+` via `+"`ca-wrpac-v1`"+`
   - ES256 JWS signature of the `+"`WRPRC`"+` token via `+"`wrprc-signer-v2`"+`
   - Index registration in the OAuth (IETF) Token Status List signed via `+"`wrprc-statuslist-signer-v1`"+`

For test case KO-07, a second WRPRC (`+"`wrprc-index0.jwt`"+`) was issued through the same workflow for the intended use `+"`ouverture-compte-index0`"+`, declaring only the claim `+"`[\"nationalities\", 0]`"+`.

## Included files
- `+"`wrprc.jwt`"+`: the signed WRPRC token issued by the registrar.
- `+"`wrprc.payload.json`"+`: the WRPRC payload decoded from `+"`wrprc.jwt`"+` with a Python script.
- `+"`wrpac.pem`"+`: the WRPAC certificate (X.509 v3) of the associated WRP.
- `+"`ca-wrpac.pem`"+`: certificate of the CA that issued the WRPAC (`+"`ca-wrpac-v1`"+`).
- `+"`ca-root-wrpac.pem`"+`: root certificate of the WRPAC CA (`+"`ca-root-wrpac-v1`"+`).
- `+"`ca-wrpac.crl`"+`: X.509 revocation list of the WRPAC CA, matching the distribution point in the WRPAC.
- `+"`chain.pem`"+`: the full certification chain of the WRPRC signer (`+"`wrprc-signer-v2 -> ca-wrprc-signer-v1 -> ca-root-wrprc-v1`"+`).
- `+"`status-list.jwt`"+`: the Token Status List referenced in the WRPRC, signed by `+"`wrprc-statuslist-signer-v1`"+`.
- `+"`wrprc-index0.jwt`"+`: the second WRPRC, issued to test case KO-07.
- `+"`wrprc-index0.payload.json`"+`: the decoded payload of the second WRPRC.
- `+"`dcql-cases.json`"+`: the suite of 15 DCQL queries with the expected verdict and the DCQL / OpenID4VP rule.
- `+"`sources.json`"+`: complete inventory of the vector files with their origin and SHA-256 hash.

## Exact reproduction commands
`+"```bash"+`
# Run the regeneration test and check the DCQL cases
go test -v -count=1 -run TestProduceAndVerifyVector001 ./pkg/dcqlcheck -update

# Decode the WRPRC token into readable JSON
python3 -c "import json, base64, sys; parts = open('wrprc.jwt').read().strip().split('.'); print(json.dumps(json.loads(base64.urlsafe_b64decode(parts[1] + '=' * (-len(parts[1]) %% 4))), indent=2))" > wrprc.payload.json
`+"```"+`
`,
		now.Format(time.RFC3339),
		loader.WRPACCA.Certificate.Subject.String(), caWRPACFp,
		loader.WRPACCA.RootCert.Subject.String(), caRootWRPACFp,
		loader.WRPRCSigner.Chain[1].Subject.String(), caWRPRCFp,
		loader.WRPRCSigner.Certificate.Subject.String(), wrprcSignerFp,
		loader.WRPRCStatusSigner.Certificate.Subject.String(), slSignerFp,
		wrprcIat, wrprcExp,
		wrpacNotBefore, wrpacNotAfter,
		slIat, slExp, slClaims.TTL,
		crlThisUpdate, crlNextUpdate,
	)

	if err := os.WriteFile(filepath.Join(vectorDir, "README.md"), []byte(readmeContent), 0644); err != nil {
		t.Fatalf("failed to write README.md: %v", err)
	}

	// 8bis. Write sources.json
	type SourceEntry struct {
		Origin string `json:"origin"`
		SHA256 string `json:"sha256"`
	}
	sourcesMap := map[string]SourceEntry{
		"ca-root-wrpac.pem": {
			Origin: "<REGISTRAR_CA_DIR>/certs/ca-root-wrpac-v1.pem (crypto.CALoader.WRPACCA.RootCert)",
		},
		"ca-wrpac.crl": {
			Origin: "<REGISTRAR_CA_DIR>/crl/ca-wrpac.crl",
		},
		"ca-wrpac.pem": {
			Origin: "<REGISTRAR_CA_DIR>/certs/ca-wrpac-v1.pem (crypto.CALoader.WRPACCA.Certificate)",
		},
		"chain.pem": {
			Origin: "crypto.CALoader.WRPRCSigner (Chain [wrprc-signer-v2, ca-wrprc-signer-v1] + RootCert ca-root-wrprc-v1)",
		},
		"dcql-cases.json": {
			Origin: "pkg/dcqlcheck/vector_test.go (15 DCQL query cases)",
		},
		"README.md": {
			Origin: "pkg/dcqlcheck/vector_test.go (documentation of vector 001)",
		},
		"status-list.jwt": {
			Origin: "issuance.Service.GetStatusList (signed by wrprc-statuslist-signer-v1)",
		},
		"wrpac.pem": {
			Origin: "issuance.Service.ApplyAcceptedRequest -> crypto.IssueWRPAC (issued by ca-wrpac-v1)",
		},
		"wrprc-index0.jwt": {
			Origin: "issuance.Service.ApplyAcceptedRequest (req2) -> crypto.SignWRPRCJWS (signed by wrprc-signer-v2)",
		},
		"wrprc-index0.payload.json": {
			Origin: "python decode_jwt(wrprc-index0.jwt)",
		},
		"wrprc.jwt": {
			Origin: "issuance.Service.ApplyAcceptedRequest (req) -> crypto.SignWRPRCJWS (signed by wrprc-signer-v2)",
		},
		"wrprc.payload.json": {
			Origin: "python decode_jwt(wrprc.jwt)",
		},
	}

	for fname, entry := range sourcesMap {
		fBytes, err := os.ReadFile(filepath.Join(vectorDir, fname))
		if err != nil {
			t.Fatalf("failed to read %s for sources.json: %v", fname, err)
		}
		entry.SHA256 = fmt.Sprintf("%x", sha256.Sum256(fBytes))
		sourcesMap[fname] = entry
	}

	sourcesJSON, err := json.MarshalIndent(sourcesMap, "", "  ")
	if err != nil {
		t.Fatalf("marshal sources.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(vectorDir, "sources.json"), append(sourcesJSON, '\n'), 0644); err != nil {
		t.Fatalf("write sources.json: %v", err)
	}

	// 9. Execute and assert each case from dcql-cases.json
	var cases []TestCase
	if err := json.Unmarshal([]byte(dcqlCasesContent), &cases); err != nil {
		t.Fatalf("failed to parse test cases: %v", err)
	}

	rawPayloadIndex0, err := os.ReadFile(filepath.Join(vectorDir, "wrprc-index0.payload.json"))
	if err != nil {
		t.Fatalf("failed to read wrprc-index0 payload: %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.ID, func(t *testing.T) {
			payloadToUse := rawPayload
			if tc.ID == "KO-07" {
				payloadToUse = rawPayloadIndex0
			}

			strictMode := true
			res, err := dcqlcheck.EvaluatePayload(payloadToUse, tc.DCQLQuery, strictMode)
			if err != nil {
				t.Fatalf("evaluation error: %v", err)
			}

			if res.Verdict != tc.Expected {
				t.Errorf("[%s] Expected verdict %s, got %s (Rule: %s, Explanation: %s)", tc.ID, tc.Expected, res.Verdict, res.Rule, res.Explanation)
			}
			if tc.Rule != "" && res.Rule != tc.Rule {
				t.Errorf("[%s] Expected rule %s, got %s (Verdict: %s, Explanation: %s)", tc.ID, tc.Rule, res.Rule, res.Verdict, res.Explanation)
			}
			t.Logf("[%s] OK verdict=%s rule=%s explanation=%s", tc.ID, res.Verdict, res.Rule, res.Explanation)
		})
	}
}

func TestLoadAllVectors(t *testing.T) {
	matches, err := filepath.Glob("../../testvectors/dcql/*")
	if err != nil {
		t.Fatalf("Glob failed: %v", err)
	}
	if len(matches) == 0 {
		t.Fatalf("No test vectors found in testvectors/dcql/*")
	}

	for _, vDir := range matches {
		info, err := os.Stat(vDir)
		if err != nil || !info.IsDir() {
			continue
		}
		dirName := filepath.Base(vDir)
		t.Run(dirName, func(t *testing.T) {
			casesPath := filepath.Join(vDir, "dcql-cases.json")
			casesRaw, err := os.ReadFile(casesPath)
			if err != nil {
				t.Fatalf("reading %s: %v", casesPath, err)
			}
			var cases []TestCase
			if err := json.Unmarshal(casesRaw, &cases); err != nil {
				t.Fatalf("parsing %s: %v", casesPath, err)
			}

			payloadPath := filepath.Join(vDir, "wrprc.payload.json")
			payloadRaw, err := os.ReadFile(payloadPath)
			if err != nil {
				t.Fatalf("reading %s: %v", payloadPath, err)
			}

			var payloadIndex0Raw []byte
			idx0Path := filepath.Join(vDir, "wrprc-index0.payload.json")
			if _, err := os.Stat(idx0Path); err == nil {
				payloadIndex0Raw, _ = os.ReadFile(idx0Path)
			}

			for _, tc := range cases {
				t.Run(tc.ID, func(t *testing.T) {
					pRaw := payloadRaw
					if tc.ID == "KO-07" && len(payloadIndex0Raw) > 0 {
						pRaw = payloadIndex0Raw
					}

					strictMode := true
					res, err := dcqlcheck.EvaluatePayload(pRaw, tc.DCQLQuery, strictMode)
					if err != nil {
						t.Fatalf("evaluation error: %v", err)
					}

					if res.Verdict != tc.Expected {
						t.Errorf("[%s] Expected %s, got %s (Rule: %s, Explanation: %s)", tc.ID, tc.Expected, res.Verdict, res.Rule, res.Explanation)
					}
					if tc.Rule != "" && res.Rule != tc.Rule {
						t.Errorf("[%s] Expected rule %s, got %s (Verdict: %s, Explanation: %s)", tc.ID, tc.Rule, res.Rule, res.Verdict, res.Explanation)
					}
					t.Logf("[%s] OK verdict=%s rule=%s explanation=%s", tc.ID, res.Verdict, res.Rule, res.Explanation)
				})
			}
		})
	}
}
