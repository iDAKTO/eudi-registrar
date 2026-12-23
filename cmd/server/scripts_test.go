// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"bytes"
	"compress/zlib"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func requireTools(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
}

// The build context excludes key material at any depth, and keeps the Go packages that have
// the same name as a root-only directory (pkg/db).
func TestDockerignore_KeyMaterialPatternsMatchAtAnyDepth(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".dockerignore"))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		have[strings.TrimSpace(line)] = true
	}
	for _, want := range []string{"**/*.key", "**/*.key.enc", "**/*.p12", "**/*.jks", "**/keys/", "**/secrets/"} {
		if !have[want] {
			t.Errorf(".dockerignore lacks %q: a pattern without \"**/\" only matches at the root of the build context", want)
		}
	}
	for _, bad := range []string{"*.key", "*.key.enc", "*.p12", "*.jks", "keys/", "secrets/", "**/db/"} {
		if have[bad] {
			t.Errorf(".dockerignore contains %q", bad)
		}
	}
}

// No setting is read by nothing: the image no longer sets REGISTRAR_SPEC_DIR and the
// configuration no longer has the unused paths.
func TestImageAndConfigCarryNoUnusedPathSettings(t *testing.T) {
	root := repoRoot(t)
	for _, f := range []string{"Dockerfile", "config.yaml", "pkg/config/config.go"} {
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"REGISTRAR_SPEC_DIR", "REGISTRAR_KEYS_DIR", "specDir", "keysDir"} {
			if strings.Contains(string(data), name) {
				t.Errorf("%s still mentions the unused setting %s", f, name)
			}
		}
	}
}

// smokeFixture serves what smoke-test.sh reads, with a /wrp response signed by a signer
// certificate issued by an intermediate, itself issued by a root.
type smokeFixture struct {
	srv      *httptest.Server
	rootPEM  string
	tamper   bool
	otherPEM string
}

func newSmokeFixture(t *testing.T) *smokeFixture {
	t.Helper()
	newCert := func(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, isCA bool, serial int64) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			BasicConstraintsValid: true, IsCA: isCA,
		}
		if isCA {
			tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		} else {
			tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		}
		signer, signerKey := tmpl, key
		if parent != nil {
			signer, signerKey = parent, parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, key
	}
	root, rootKey := newCert("Test Root", nil, nil, true, 1)
	inter, interKey := newCert("Test Intermediate", root, rootKey, true, 2)
	leaf, leafKey := newCert("Test Signer", inter, interKey, false, 3)
	other, _ := newCert("Unrelated Root", nil, nil, true, 9)
	toPEM := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	b64 := base64.RawURLEncoding.EncodeToString
	f := &smokeFixture{rootPEM: toPEM(root), otherPEM: toPEM(other)}

	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour)}, inter, interKey)
	if err != nil {
		t.Fatal(err)
	}
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write(make([]byte, 16))
	_ = zw.Close()

	mux := http.NewServeMux()
	ok := func(path, ctype, body string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ctype)
			_, _ = w.Write([]byte(body))
		})
	}
	ok("/healthz", "application/json", `{"status":"ok"}`)
	ok("/readyz", "application/json", `{"status":"ok"}`)
	ok("/.well-known/jwks.json", "application/json", `{"keys":[{"kty":"EC"}]}`)
	ok("/policies/general-access", "text/html", "<html></html>")
	mux.HandleFunc("/crl/ca-wrpac.crl", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(crl) })
	statusJWT := b64([]byte(`{"alg":"none"}`)) + "." + b64([]byte(`{"status_list":{"bits":1,"lst":"`+b64(zbuf.Bytes())+`"}}`)) + ".c2ln"
	ok("/status/wrprc.jwt", "application/jwt", statusJWT)
	mux.HandleFunc("/wrp", func(w http.ResponseWriter, r *http.Request) {
		hdr, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "x5c": []string{base64.StdEncoding.EncodeToString(leaf.Raw), base64.StdEncoding.EncodeToString(inter.Raw)}})
		payload, _ := json.Marshal(map[string]any{"iss": f.srv.URL, "wrp": []any{}})
		input := b64(hdr) + "." + b64(payload)
		digest := sha256.Sum256([]byte(input))
		rr, ss, err := ecdsa.Sign(rand.Reader, leafKey, digest[:])
		if err != nil {
			t.Error(err)
			return
		}
		sig := make([]byte, 64)
		rr.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		if f.tamper { // a different payload under the same signature
			input = b64(hdr) + "." + b64([]byte(`{"iss":"`+f.srv.URL+`","wrp":["forged"]}`))
		}
		w.Header().Set("Content-Type", "application/jwt")
		_, _ = w.Write([]byte(input + "." + b64(sig)))
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// smoke-test.sh verifies the signature of the response and its chain: a forged payload is
// refused; with --ca the chain must reach the trust anchor, and an unrelated anchor is refused;
// without --ca it says that the anchor was not checked.
func TestSmokeTest_VerifiesTheSignatureAndTheChain(t *testing.T) {
	requireTools(t, "bash", "curl", "jq", "openssl", "python3")
	f := newSmokeFixture(t)
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "root.pem")
	otherFile := filepath.Join(dir, "other.pem")
	if err := os.WriteFile(rootFile, []byte(f.rootPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherFile, []byte(f.otherPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(repoRoot(t), "scripts", "smoke-test.sh")
	run := func(args ...string) (string, error) {
		out, err := exec.Command("bash", append([]string{script}, args...)...).CombinedOutput()
		return string(out), err
	}

	out, err := run(f.srv.URL)
	if err != nil || !strings.Contains(out, "NOT checked against a trust anchor") {
		t.Fatalf("without --ca the script must pass and say that the anchor is not checked: %v\n%s", err, out)
	}
	out, err = run(f.srv.URL, "--ca", rootFile)
	if err != nil || !strings.Contains(out, "chain validated up to") {
		t.Fatalf("with the right trust anchor the script must pass: %v\n%s", err, out)
	}
	if out, err = run(f.srv.URL, "--ca", otherFile); err == nil || !strings.Contains(out, "does not validate up to") {
		t.Fatalf("an unrelated trust anchor must be refused: %v\n%s", err, out)
	}
	f.tamper = true
	if out, err = run(f.srv.URL); err == nil || !strings.Contains(out, "signature does not verify") {
		t.Fatalf("a forged payload must be refused: %v\n%s", err, out)
	}
}
