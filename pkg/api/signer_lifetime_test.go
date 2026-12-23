// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/api"
)

// The signer refuses a key that is not on P-256: ES256 signatures and the JWKS assume that curve.
func TestNewSigner_RefusesAKeyThatIsNotP256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "p384"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	if _, err := api.NewSigner(cert, key, nil, "http://localhost:8080"); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Fatalf("a P-384 key must be refused with a clear error, got %v", err)
	}
}

// The answer of the intended-use check is valid for a shorter time than the list, and both are settings.
func TestSignedResponsesHaveTheirOwnLifetime(t *testing.T) {
	router, signer, _ := setupTestServer(t)
	lifetime := func(target string) time.Duration {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", target, rec.Code)
		}
		parsed, err := api.VerifyJWS(rec.Body.String())
		if err != nil {
			t.Fatal(err)
		}
		iat, _ := parsed.PayloadRaw["iat"].(float64)
		exp, _ := parsed.PayloadRaw["exp"].(float64)
		return time.Duration(exp-iat) * time.Second
	}
	const check = "/wrp/check-intended-use?identifier=FR-SIREN-000000018&serviceidentifier=srv-acme-onboarding&intendeduseidentifier=ouverture-compte"
	if got := lifetime(check); got != api.CheckResponseLifetime {
		t.Errorf("check answer lifetime %v, want %v", got, api.CheckResponseLifetime)
	}
	if got := lifetime("/wrp/FR-SIREN-000000018"); got != api.ResponseLifetime {
		t.Errorf("record lifetime %v, want %v", got, api.ResponseLifetime)
	}
	signer.SetLifetimes(10*time.Minute, time.Minute)
	if got := lifetime(check); got != time.Minute {
		t.Errorf("check answer lifetime after the setting: %v", got)
	}
	if got := lifetime("/wrp/FR-SIREN-000000018"); got != 10*time.Minute {
		t.Errorf("record lifetime after the setting: %v", got)
	}
}

// A signed answer carries a Cache-Control that never outlives its exp claim.
func TestSignedResponsesAreCachedNoLongerThanTheirLifetime(t *testing.T) {
	router, signer, _ := setupTestServer(t)
	const check = "/wrp/check-intended-use?identifier=FR-SIREN-000000018&serviceidentifier=srv-acme-onboarding&intendeduseidentifier=ouverture-compte"
	maxAge := func(target string) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", target, rec.Code)
		}
		cc := rec.Header().Get("Cache-Control")
		if cc == "" {
			t.Fatalf("GET %s: no Cache-Control on a signed answer", target)
		}
		if !strings.HasPrefix(cc, "public, max-age=") {
			return 0, cc
		}
		n, err := strconv.Atoi(strings.TrimPrefix(cc, "public, max-age="))
		if err != nil {
			t.Fatalf("Cache-Control %q: %v", cc, err)
		}
		parsed, err := api.VerifyJWS(rec.Body.String())
		if err != nil {
			t.Fatal(err)
		}
		exp, _ := parsed.PayloadRaw["exp"].(float64)
		if limit := time.Until(time.Unix(int64(exp), 0)); time.Duration(n)*time.Second > limit+time.Second {
			t.Errorf("max-age %ds outlives the exp of the answer (%v left)", n, limit)
		}
		return n, cc
	}
	if n, cc := maxAge("/wrp/FR-SIREN-000000018"); n <= 0 || n > 60 {
		t.Errorf("record: Cache-Control %q", cc)
	}
	signer.SetLifetimes(time.Hour, 20*time.Second)
	if n, cc := maxAge(check); n <= 0 || n > 20 {
		t.Errorf("check answer with a 20 s lifetime: Cache-Control %q", cc)
	}
	signer.SetLifetimes(time.Hour, time.Second)
	if _, cc := maxAge(check); cc != "no-store" {
		t.Errorf("an answer that lives one second is not stored: Cache-Control %q", cc)
	}
}
