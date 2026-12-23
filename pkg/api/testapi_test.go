// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/validator"
	"software.sslmate.com/src/go-pkcs12"
)

type testAPIEnv struct {
	router  http.Handler
	repo    *repository.FileRepository
	authSvc *auth.Service
}

func newTestAPIEnv(t *testing.T, enabled bool) testAPIEnv {
	t.Helper()
	return newTestAPIEnvWrapped(t, enabled, nil)
}

// newTestAPIEnvWrapped is newTestAPIEnv with a wrapper around the repository of the issuance service
// (may be nil), to make a storage step fail.
func newTestAPIEnvWrapped(t *testing.T, enabled bool, wrapIssuance func(repository.Repository) repository.Repository) testAPIEnv {
	t.Helper()
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "test")
	repo, baseDir := seedTempDataDir(t, false)
	caDir, _ := filepath.Abs(testpki.Dir(t))
	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = baseDir
	cfg.Paths.CADir = caDir
	cfg.Security.KEKSecret = "super-secret-kek-key-for-test-32b"
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatalf("creating CALoader: %v", err)
	}
	signer, _ := api.NewSigner(loader.RegisterSigner.Certificate, loader.RegisterSigner.PrivateKey, loader.RegisterSigner.Chain, cfg.Server.PublicURL)
	var issuanceRepo repository.Repository = repo
	if wrapIssuance != nil {
		issuanceRepo = wrapIssuance(repo)
	}
	issuanceSvc, err := issuance.NewService(issuanceRepo, loader, cfg, baseDir)
	if err != nil {
		t.Fatalf("issuance service: %v", err)
	}
	authSvc := auth.NewService(repo, cfg.Security.KEKSecret)
	handler := api.NewAPIHandler(repo, signer, cfg.Server.PublicURL)
	handler.SetCALoader(loader)
	handler.SetIssuanceService(issuanceSvc)
	handler.EnableTestAPI(enabled, "test", cfg.Security.KEKSecret)
	return testAPIEnv{router: api.NewRouter(handler, authSvc), repo: repo, authSvc: authSvc}
}

func (e testAPIEnv) do(t *testing.T, method, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func freshSIRENID(t *testing.T, repo repository.Repository) string {
	t.Helper()
	for i := 0; i < 1000; i++ {
		prefix := fmt.Sprintf("%08d", (time.Now().UnixNano()+int64(i*7919))%100000000)
		for c := 0; c <= 9; c++ {
			cand := fmt.Sprintf("%s%d", prefix, c)
			if validator.VerifyLuhn(cand) {
				if _, err := repo.GetWRP("FR-SIREN-" + cand); err != nil {
					return "FR-SIREN-" + cand
				}
			}
		}
	}
	t.Fatal("no free SIREN")
	return ""
}

func testEntity(id string) model.WalletRelyingParty {
	return model.WalletRelyingParty{
		Identifier: id,
		LegalName:  "Test API Bank",
		Country:    "FR",
		Contact:    &model.ElectronicAddress{Email: "contact@test-api.example", Phone: "+33199001234"},
		Services: []model.WalletRelyingPartyService{{
			ServiceIdentifier: "srv-test-api",
			ServiceTradeName:  "Test API Service",
			Entitlements:      []string{"Service_Provider"},
		}},
	}
}

func TestTestAPI_DisabledIsNotRouted(t *testing.T) {
	env := newTestAPIEnv(t, false)
	secret, _, err := auth.CreateAPIKey(env.repo, "admin", "t", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	rec := env.do(t, http.MethodPost, "/api/v1/test/entities", secret, map[string]any{"wrp": testEntity("FR-SIREN-000000018")})
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected the test API to be absent, got %d", rec.Code)
	}
}

func TestTestAPI_ProductionNeverRouted(t *testing.T) {
	env := newTestAPIEnv(t, true)
	t.Setenv("ENV", "production")
	secret, _, _ := auth.CreateAPIKey(env.repo, "admin", "t", "test", 1)
	rec := env.do(t, http.MethodGet, "/api/v1/test/entities/FR-SIREN-000000018", secret, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 in production, got %d", rec.Code)
	}
}

func TestTestAPI_Authentication(t *testing.T) {
	env := newTestAPIEnv(t, true)
	path := "/api/v1/test/entities/FR-SIREN-000000018"

	if rec := env.do(t, http.MethodGet, path, "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: expected 401, got %d", rec.Code)
	}
	// A session token (browser credential) is not enough: an API key is required.
	session, _, err := env.authSvc.Authenticate("admin")
	if err != nil {
		t.Fatal(err)
	}
	if rec := env.do(t, http.MethodGet, path, session, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session token: expected 401, got %d", rec.Code)
	}
	if rec := env.do(t, http.MethodGet, path, "rk_not-a-real-key", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown key: expected 401, got %d", rec.Code)
	}
	declKey, _, err := auth.CreateAPIKey(env.repo, "alice", "decl", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	if rec := env.do(t, http.MethodGet, path, declKey, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("declarant key: expected 403, got %d", rec.Code)
	}
	opKey, opRec, err := auth.CreateAPIKey(env.repo, "claire", "op", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	if rec := env.do(t, http.MethodGet, path, opKey, nil); rec.Code != http.StatusOK {
		t.Fatalf("operator key: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := env.repo.RevokeAPIKey(opRec.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if rec := env.do(t, http.MethodGet, path, opKey, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key: expected 401, got %d", rec.Code)
	}
	// Expired key
	expKey, expRec, _ := auth.CreateAPIKey(env.repo, "claire", "exp", "test", 1)
	expRec.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	if err := env.repo.SaveAPIKey(expRec); err != nil {
		t.Fatal(err)
	}
	if rec := env.do(t, http.MethodGet, path, expKey, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired key: expected 401, got %d", rec.Code)
	}
	if _, _, err := auth.CreateAPIKey(env.repo, "admin", "too-long", "test", auth.MaxAPIKeyDays+1); err == nil {
		t.Fatal("expected a lifetime above the maximum to be refused")
	}
	// Only the hash is stored
	keys, _ := env.repo.ListAPIKeys("")
	for _, k := range keys {
		if k.TokenHash == "" || k.TokenHash == opKey {
			t.Fatalf("key %s: the clear secret must never be stored", k.ID)
		}
		if k.ID == opRec.ID && k.TokenHash != auth.HashAPIKey(opKey) {
			t.Fatalf("key %s: stored hash mismatch", k.ID)
		}
	}
}

func decodeSummary(t *testing.T, rec *httptest.ResponseRecorder) api.TestEntitySummary {
	t.Helper()
	var s api.TestEntitySummary
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
		t.Fatalf("decoding summary: %v (%s)", err, rec.Body.String())
	}
	return s
}

func wrpacCert(t *testing.T, env testAPIEnv, key, id string) *x509.Certificate {
	t.Helper()
	rec := env.do(t, http.MethodGet, "/api/v1/test/entities/"+id+"/wrpac?format=pem", key, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET wrpac: %d %s", rec.Code, rec.Body.String())
	}
	block, _ := pem.Decode(rec.Body.Bytes())
	if block == nil {
		t.Fatal("no PEM in wrpac response")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestTestAPI_ServerKeygenLifecycle(t *testing.T) {
	env := newTestAPIEnv(t, true)
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "lifecycle", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	id := freshSIRENID(t, env.repo)

	rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(id)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	sum := decodeSummary(t, rec)
	if sum.WRPACSerial == "" || !sum.KeyAvailable || sum.Status != string(model.WRPStatusRegistered) {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(id)}); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate: expected 409, got %d", rec.Code)
	}

	cert := wrpacCert(t, env, key, id)
	// The key can be fetched several times in test mode and matches the certificate.
	for i := 0; i < 2; i++ {
		rec := env.do(t, http.MethodPost, "/api/v1/test/entities/"+id+"/wrpac/key?format=pem", key, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("key download %d: %d %s", i, rec.Code, rec.Body.String())
		}
		block, _ := pem.Decode(rec.Body.Bytes())
		if block == nil || block.Type != "PRIVATE KEY" {
			t.Fatal("expected a PKCS#8 PEM key first")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if !k.(*ecdsa.PrivateKey).PublicKey.Equal(cert.PublicKey) {
			t.Fatal("downloaded key does not match the WRPAC")
		}
	}
	for _, f := range []string{"jwk", "p12"} {
		if rec := env.do(t, http.MethodPost, "/api/v1/test/entities/"+id+"/wrpac/key?format="+f, key, nil); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("format %s: %d", f, rec.Code)
		}
	}
	if rec := env.do(t, http.MethodGet, "/api/v1/test/entities/"+id+"/wrprc", key, nil); rec.Code != http.StatusOK {
		t.Fatalf("wrprc: %d", rec.Code)
	}

	rec = env.do(t, http.MethodPost, "/api/v1/test/entities/"+id+"/revoke", key, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	if s := decodeSummary(t, rec); s.WRPACSerial != "" {
		t.Fatalf("expected no valid WRPAC after revocation, got %s", s.WRPACSerial)
	}

	if rec := env.do(t, http.MethodDelete, "/api/v1/test/entities/"+id, key, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(t, http.MethodGet, "/api/v1/test/entities/"+id, key, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("after delete: expected 404, got %d", rec.Code)
	}

	entries, _ := env.repo.ListAudit(repository.AuditFilter{})
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
	}
	for _, a := range []string{"API_KEY_CREATED", "TEST_API_ENTITY_CREATED", "TEST_API_WRPAC_KEY_DOWNLOADED", "TEST_API_ENTITY_REVOKED", "TEST_API_ENTITY_PURGED"} {
		if !seen[a] {
			t.Errorf("missing audit action %s", a)
		}
	}
}

func makeCSR(t *testing.T, curve elliptic.Curve) (*ecdsa.PrivateKey, string) {
	t.Helper()
	// Ephemeral in-memory test key, never written to disk.
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ignored by the registrar"}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestTestAPI_CSR(t *testing.T) {
	env := newTestAPIEnv(t, true)
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "csr", "test", 1)
	if err != nil {
		t.Fatal(err)
	}

	// Bad CSRs are refused before anything is created.
	_, p384 := makeCSR(t, elliptic.P384())
	badID := freshSIRENID(t, env.repo)
	for name, csr := range map[string]string{"garbage": "not a csr", "p384": p384} {
		rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(badID), "csr": csr})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s CSR: expected 400, got %d", name, rec.Code)
		}
	}
	if _, err := env.repo.GetWRP(badID); err == nil {
		t.Fatal("a refused CSR must not create the entity")
	}

	priv, csr := makeCSR(t, elliptic.P256())
	id := freshSIRENID(t, env.repo)
	rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(id), "csr": csr})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create with CSR: %d %s", rec.Code, rec.Body.String())
	}
	sum := decodeSummary(t, rec)
	if sum.KeyAvailable {
		t.Fatal("no private key must be stored for a CSR issuance")
	}
	cert := wrpacCert(t, env, key, id)
	if !priv.PublicKey.Equal(cert.PublicKey) {
		t.Fatal("the WRPAC does not certify the CSR key")
	}
	if cert.Subject.CommonName == "ignored by the registrar" {
		t.Fatal("the subject must come from the registered entity, not from the CSR")
	}
	if rec := env.do(t, http.MethodPost, "/api/v1/test/entities/"+id+"/wrpac/key", key, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("key of a CSR WRPAC: expected 404, got %d", rec.Code)
	}
}

// An unset, empty or unknown environment is production: the test API is never
// routed there, even with the debug flag, whatever the configured value.
func TestTestAPI_OnlyInExplicitNonProductionEnvironment(t *testing.T) {
	t.Setenv("ENV", "")
	t.Setenv("REGISTRAR_ENV", "")
	for env, want := range map[string]bool{
		"local": true, "dev": true, "development": true, "test": true,
		"": false, "prod": false, "production": false, "staging": false, "prd": false,
	} {
		h := api.NewAPIHandler(nil, nil, "http://localhost:8080")
		h.EnableTestAPI(true, env, "k")
		if got := h.TestAPIEnabled(); got != want {
			t.Errorf("env %q with the flag set: TestAPIEnabled = %v, want %v", env, got, want)
		}
		h.EnableTestAPI(false, env, "k")
		if h.TestAPIEnabled() {
			t.Errorf("env %q without the flag: must be off", env)
		}
	}
	h := api.NewAPIHandler(nil, nil, "http://localhost:8080")
	h.EnableTestAPI(true, "dev", "k")
	t.Setenv("REGISTRAR_ENV", "staging")
	if h.TestAPIEnabled() {
		t.Error("REGISTRAR_ENV=staging must switch the test API off")
	}
}

// Through the whole router: an oversized JSON body is refused with 413 and
// HSTS follows the scheme of the public URL.
func TestRouter_OversizedJSONBodyRefused_And_HSTS(t *testing.T) {
	env := newTestAPIEnv(t, false)
	body := bytes.NewReader([]byte(`{"x":"` + strings.Repeat("a", 2<<20) + `"}`))
	req := httptest.NewRequest(http.MethodPost, "/wrp", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	env.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for a 2 MB JSON body, got %d", rec.Code)
	}

	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("no HSTS expected for an http public URL, got %q", got)
	}
	h := api.NewAPIHandler(env.repo, nil, "https://registrar.example.org")
	rec = httptest.NewRecorder()
	api.NewRouter(h, env.authSvc).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("HSTS = %q", got)
	}
}

// A submission that the blocking checks reject is refused by the test API:
// nothing is registered or issued.
func TestTestAPI_BlockingChecksRejectionIsKept(t *testing.T) {
	env := newTestAPIEnv(t, true)
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "rejected", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	// A service identifier that breaks the format rule fails a blocking check.
	id := freshSIRENID(t, env.repo)
	bad := testEntity(id)
	bad.Services[0].ServiceIdentifier = "srv é & co"
	rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": bad})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for a submission rejected by the blocking checks, got %d: %s", rec.Code, rec.Body.String())
	}
	if wrp, _ := env.repo.GetWRP(id); wrp != nil {
		t.Fatalf("a rejected submission must not create the entity, got %+v", wrp.Identifier)
	}
}

// The PKCS#12 download has no fixed password: the caller's, or a random one returned in a header.
func TestTestAPI_PKCS12PasswordIsNeverFixed(t *testing.T) {
	env := newTestAPIEnv(t, true)
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "p12", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	id := freshSIRENID(t, env.repo)
	if rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(id)}); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	url := "/api/v1/test/entities/" + id + "/wrpac/key?format=p12"

	rec := env.do(t, http.MethodPost, url, key, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("p12: %d %s", rec.Code, rec.Body.String())
	}
	generated := rec.Header().Get("X-Pkcs12-Password")
	if len(generated) < 20 || generated == "changeit" {
		t.Fatalf("a random password must be returned, got %q", generated)
	}
	if _, _, _, err := pkcs12.DecodeChain(rec.Body.Bytes(), generated); err != nil {
		t.Fatalf("the container does not open with the returned password: %v", err)
	}
	if _, _, _, err := pkcs12.DecodeChain(rec.Body.Bytes(), "changeit"); err == nil {
		t.Fatal("the container must not open with the old fixed password")
	}
	if rec2 := env.do(t, http.MethodPost, url, key, nil); rec2.Header().Get("X-Pkcs12-Password") == generated {
		t.Fatal("the generated password must differ between downloads")
	}

	rec = env.do(t, http.MethodPost, url+"&password=caller-chosen-secret", key, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Pkcs12-Password") != "" {
		t.Fatalf("a supplied password is used and not echoed: %d %q", rec.Code, rec.Header().Get("X-Pkcs12-Password"))
	}
	if _, _, _, err := pkcs12.DecodeChain(rec.Body.Bytes(), "caller-chosen-secret"); err != nil {
		t.Fatalf("the container does not open with the supplied password: %v", err)
	}
}
