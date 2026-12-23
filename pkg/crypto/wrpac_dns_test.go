// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"reflect"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

func TestExtractWRPACParams_StrictSANDNS(t *testing.T) {
	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank SAS",
		TradeName:  "Acme Bank",
		Country:    "FR",
		URL:        "https://www.acme-bank.example/corporate",
		Contact: &model.ElectronicAddress{
			Email: "contact@acme-bank.example",
			URI:   "https://contact.acme-bank.example",
		},
		Services: []model.WalletRelyingPartyService{
			{
				ServiceIdentifier: "srv-01",
				ServiceTradeName:  "Service Web",
				SupportURI:        "https://support.acme-bank.example",
				Contact: &model.ElectronicAddress{
					URI: "https://srv-contact.acme-bank.example",
				},
				DNSNames: []string{
					"auth.acme-bank.example",
					"login.acme-bank.example",
				},
			},
			{
				ServiceIdentifier: "srv-02",
				ServiceTradeName:  "Service API",
				DNSNames: []string{
					"api.acme-bank.example",
					"auth.acme-bank.example", // duplicate should be deduplicated
					"café.example",           // IDN should be converted to punycode xn--caf-dma.example
				},
			},
		},
	}

	params := ExtractWRPACParams(wrp, "https://registrar.example.org")

	// 1. Check no auto-derived domains in SANDNS
	forbidden := []string{
		"www.acme-bank.example",
		"contact.acme-bank.example",
		"support.acme-bank.example",
		"srv-contact.acme-bank.example",
		"registrar.example.org",
	}
	for _, f := range forbidden {
		if contains(params.SANDNS, f) {
			t.Errorf("SANDNS must NOT contain auto-derived host %q, got: %v", f, params.SANDNS)
		}
	}

	// 2. Expected SAN DNS: sorted, deduplicated, IDN punycoded
	expectedDNS := []string{
		"api.acme-bank.example",
		"auth.acme-bank.example",
		"login.acme-bank.example",
		"xn--caf-dma.example",
	}

	if !reflect.DeepEqual(params.SANDNS, expectedDNS) {
		t.Errorf("SANDNS mismatch:\nExpected: %v\nGot:      %v", expectedDNS, params.SANDNS)
	}

	// 3. But SANURIs should still contain the official URLs
	if !contains(params.SANURIs, "https://www.acme-bank.example/corporate") {
		t.Errorf("SANURIs should contain WRP official URL, got: %v", params.SANURIs)
	}
	if !contains(params.SANURIs, "https://support.acme-bank.example") {
		t.Errorf("SANURIs should contain service support URI, got: %v", params.SANURIs)
	}
}

// An internationalised URL host or mail domain goes to the certificate in its ASCII form, and
// the certificate is issued and read back.
func TestIssueWRPAC_InternationalisedContactValues(t *testing.T) {
	now := time.Now().UTC()
	ca := testValidityCA(t, now.Add(-24*time.Hour), now.Add(30*24*time.Hour))
	wrp := validityTestWRP()
	wrp.URL = "https://café.example/accueil"
	wrp.Contact = &model.ElectronicAddress{Email: "o'brien@bücher.example", URI: "https://bücher.example/été"}
	res, err := IssueWRPAC(ca, wrp, "https://registrar.example.org", 365)
	if err != nil {
		t.Fatalf("IssueWRPAC: %v", err)
	}
	c := res.Certificate
	if len(c.EmailAddresses) != 1 || c.EmailAddresses[0] != "o'brien@xn--bcher-kva.example" {
		t.Errorf("e-mail addresses %q", c.EmailAddresses)
	}
	var uris []string
	for _, u := range c.URIs {
		uris = append(uris, u.String())
	}
	for _, want := range []string{"https://xn--caf-dma.example/accueil", "https://xn--bcher-kva.example/%C3%A9t%C3%A9"} {
		if !contains(uris, want) {
			t.Errorf("URIs %q lack %q", uris, want)
		}
	}
}

// A stored DNS name that cannot be converted to its ASCII form is left out of the certificate,
// not kept as it is.
func TestExtractSANDNSNamesLeavesOutAnUnconvertibleName(t *testing.T) {
	wrp := &model.WalletRelyingParty{Services: []model.WalletRelyingPartyService{{
		DNSNames: []string{"Auth.Acme-Bank.example", "bad_name.example", "xn--a.example", "BÜCHER.example", " "},
	}}}
	got := ExtractSANDNSNames(wrp)
	want := []string{"auth.acme-bank.example", "xn--bcher-kva.example"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
