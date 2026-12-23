// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
)

// Ephemeral in-memory keys only: nothing here touches the real PKI material.
func ephemeralCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "csr"}}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// wrpacTestCA is an ephemeral CA standing in for the WRPAC CA of a remote signer.
type wrpacTestCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newWRPACTestCA(t *testing.T, name string) *wrpacTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &wrpacTestCA{key: key, cert: cert}
}

func (c *wrpacTestCA) entity() *crypto.CAEntity {
	return &crypto.CAEntity{Role: "WRPAC", Name: "test", Certificate: c.cert, PrivateKey: c.key}
}

// sign issues the certificate a correct signer would produce for the organisation.
func (c *wrpacTestCA) sign(t *testing.T, wrp *model.WalletRelyingParty, pub *ecdsa.PublicKey, serial int64, mutate func(*x509.Certificate)) []byte {
	t.Helper()
	params := crypto.ExtractWRPACParams(wrp, "https://registrar.example")
	policyOID, err := x509.OIDFromInts([]uint64{0, 4, 0, 194118, 1, 4})
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			Country: []string{params.Country}, Organization: []string{params.Org}, CommonName: params.CN,
			ExtraNames: []pkix.AttributeTypeAndValue{{Type: crypto.OIDOrganizationIdentifier, Value: params.OrgID}},
		},
		// The profile of a WRPAC: what the registrar's own issuer puts on one.
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: c.cert.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		Policies:              []x509.OID{policyOID},
		IssuingCertificateURL: []string{params.CAIssuerURL},
		CRLDistributionPoints: []string{params.CRLDistributionPoint},
	}
	for _, u := range params.SANURIs {
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		tpl.URIs = append(tpl.URIs, parsed)
	}
	tpl.DNSNames = params.SANDNS
	tpl.EmailAddresses = params.SANEmails
	if mutate != nil {
		mutate(tpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, pub, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// remoteSigner returns a fake signer whose certificate is built by answer, together
// with the serial it claims in the response body.
func remoteSigner(t *testing.T, answer func(csr *x509.CertificateRequest) []byte, claimedSerial string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/v1/wrpac" {
			http.NotFound(w, r)
			return
		}
		var got map[string]any
		_ = json.NewDecoder(r.Body).Decode(&got)
		block, _ := pem.Decode([]byte(got["csr"].(string)))
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"serialNumber": claimedSerial, "certificate": string(answer(csr))})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRemoteIssuer_IssueWRPACFromCSR(t *testing.T) {
	ca := newWRPACTestCA(t, "test CA")
	wrp := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", LegalName: "Test", Country: "FR"}
	srv := remoteSigner(t, func(csr *x509.CertificateRequest) []byte {
		return ca.sign(t, wrp, csr.PublicKey.(*ecdsa.PublicKey), 42, nil)
	}, "2a")

	priv, csrPEM := ephemeralCSR(t)
	iss := NewRemoteIssuer(srv.URL, 5*time.Second).WithWRPACCA(ca.entity())
	res, err := iss.IssueWRPACFromCSR(context.Background(), wrp, "https://registrar.example", 30, csrPEM)
	if err != nil {
		t.Fatalf("IssueWRPACFromCSR: %v", err)
	}
	if res.PrivateKey != nil || res.PrivateKeyPEM != nil {
		t.Fatal("no private key must be returned for a CSR request")
	}
	if !priv.PublicKey.Equal(res.Certificate.PublicKey) {
		t.Fatal("certificate does not certify the CSR key")
	}

	if _, err := iss.IssueWRPACFromCSR(context.Background(), wrp, "https://registrar.example", 30, "garbage"); err == nil {
		t.Fatal("an invalid CSR must be refused before calling the signer")
	}
}

// The serial that is stored and published comes from the certificate itself, never from
// the signer's response body.
func TestRemoteIssuer_SerialComesFromTheCertificate(t *testing.T) {
	ca := newWRPACTestCA(t, "test CA")
	wrp := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", LegalName: "Test", Country: "FR"}
	srv := remoteSigner(t, func(csr *x509.CertificateRequest) []byte {
		return ca.sign(t, wrp, csr.PublicKey.(*ecdsa.PublicKey), 42, nil)
	}, "deadbeef")
	_, csrPEM := ephemeralCSR(t)
	res, err := NewRemoteIssuer(srv.URL, 5*time.Second).WithWRPACCA(ca.entity()).
		IssueWRPACFromCSR(context.Background(), wrp, "https://registrar.example", 30, csrPEM)
	if err != nil {
		t.Fatalf("IssueWRPACFromCSR: %v", err)
	}
	if want := crypto.WRPACSerialHex(res.Certificate); res.SerialHex != want {
		t.Fatalf("serial %q, want %q taken from the certificate", res.SerialHex, want)
	}
}

// A signer that answers with a certificate that is not the one requested is refused.
func TestRemoteIssuer_RefusesUnexpectedCertificates(t *testing.T) {
	ca := newWRPACTestCA(t, "test CA")
	otherCA := newWRPACTestCA(t, "other CA")
	wrp := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", LegalName: "Test", Country: "FR"}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	cases := []struct {
		name   string
		answer func(csr *x509.CertificateRequest) []byte
	}{
		{"another public key", func(csr *x509.CertificateRequest) []byte { return ca.sign(t, wrp, &otherKey.PublicKey, 42, nil) }},
		{"another subject", func(csr *x509.CertificateRequest) []byte {
			other := *wrp
			other.LegalName = "Someone else"
			return ca.sign(t, &other, csr.PublicKey.(*ecdsa.PublicKey), 42, nil)
		}},
		{"another CA", func(csr *x509.CertificateRequest) []byte {
			return otherCA.sign(t, wrp, csr.PublicKey.(*ecdsa.PublicKey), 42, nil)
		}},
		{"an extra DNS name", func(csr *x509.CertificateRequest) []byte {
			return ca.sign(t, wrp, csr.PublicKey.(*ecdsa.PublicKey), 42, func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "victim-bank.example") })
		}},
		{"a CA certificate", func(csr *x509.CertificateRequest) []byte {
			return ca.sign(t, wrp, csr.PublicKey.(*ecdsa.PublicKey), 42, func(c *x509.Certificate) { c.IsCA = true; c.BasicConstraintsValid = true })
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := remoteSigner(t, tc.answer, "2a")
			_, csrPEM := ephemeralCSR(t)
			iss := NewRemoteIssuer(srv.URL, 5*time.Second).WithWRPACCA(ca.entity())
			if _, err := iss.IssueWRPACFromCSR(context.Background(), wrp, "https://registrar.example", 30, csrPEM); err == nil {
				t.Fatal("the certificate must be refused")
			}
		})
	}
}

func TestRemoteIssuer_RefusesCertificatesWithoutACA(t *testing.T) {
	ca := newWRPACTestCA(t, "test CA")
	wrp := &model.WalletRelyingParty{Identifier: "FR-SIREN-000000018", LegalName: "Test", Country: "FR"}
	srv := remoteSigner(t, func(csr *x509.CertificateRequest) []byte {
		return ca.sign(t, wrp, csr.PublicKey.(*ecdsa.PublicKey), 42, nil)
	}, "2a")
	_, csrPEM := ephemeralCSR(t)
	if _, err := NewRemoteIssuer(srv.URL, 5*time.Second).IssueWRPACFromCSR(context.Background(), wrp, "https://registrar.example", 30, csrPEM); err == nil {
		t.Fatal("without a configured CA nothing can be verified: the certificate must be refused")
	}
}
