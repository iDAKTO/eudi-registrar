// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
)

// fillAddress gives every string field of an address a distinct value of the right shape (an
// e-mail address, a telephone number or a URL, from the name of the field), so that a field the
// issuer starts to read is carried by the declaration of the test.
func fillAddress(a *model.ElectronicAddress, tag string) {
	v := reflect.ValueOf(a).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		if f.Type.Kind() != reflect.String {
			continue
		}
		switch {
		case strings.Contains(strings.ToLower(f.Name), "mail"):
			v.Field(i).SetString(fmt.Sprintf("%s-%d@example.org", tag, i))
		case strings.Contains(strings.ToLower(f.Name), "phone"):
			v.Field(i).SetString(fmt.Sprintf("+3319900%s%02d", tag[len(tag)-1:], i))
		default:
			v.Field(i).SetString(fmt.Sprintf("https://%s-%d.example.org/", tag, i))
		}
	}
}

// The addresses that the page of the operator lists are the ones that the access certificate
// carries, the telephone numbers included: a value that the issuer writes in the certificate and
// that the page leaves out fails here.
func TestCertAddresses_ListEveryValueTheIssuerWrites(t *testing.T) {
	w := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018", LegalName: "Acme", Country: "FR",
		URL:      "https://acme.example.org/",
		Contact:  &model.ElectronicAddress{},
		Services: []model.WalletRelyingPartyService{{ServiceIdentifier: "s1", SupportURI: "https://support.example.org/", Contact: &model.ElectronicAddress{}}},
	}
	fillAddress(w.Contact, "org")
	fillAddress(w.Services[0].Contact, "svc")

	params := crypto.ExtractWRPACParams(w, "http://localhost:8080")
	var written []string
	written = append(written, params.SANURIs[1:]...) // the first URI is the register's own
	written = append(written, params.SANEmails...)
	written = append(written, params.SANPhones...)
	if len(params.SANPhones) != 2 {
		t.Fatalf("the certificate carries %d telephone numbers, the declaration has 2: %v", len(params.SANPhones), params.SANPhones)
	}

	var listed []string
	for _, row := range certAddresses(w) {
		if row.Signed != "" {
			listed = append(listed, row.Signed)
		} else {
			listed = append(listed, row.Value)
		}
	}
	sort.Strings(written)
	sort.Strings(listed)
	if !reflect.DeepEqual(written, listed) {
		t.Errorf("the certificate carries %v\nthe page lists %v", written, listed)
	}
}
