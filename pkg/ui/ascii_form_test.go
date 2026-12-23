// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"testing"

	"eudi-registrar/pkg/model"
)

func TestAsciiFormShowsOnlyAFormThatDiffers(t *testing.T) {
	for in, want := range map[string]string{
		"a@bücher.example":               "a@xn--bcher-kva.example",
		"https://bücher.example/p?q=1":   "https://xn--bcher-kva.example/p?q=1",
		"bücher.example":                 "xn--bcher-kva.example",
		"a@Plain.example":                "",
		"https://plain.example/Path":     "",
		"plain.example":                  "",
		"":                               "",
		"not an address with a b@d host": "",
	} {
		if got := asciiForm(in); got != want {
			t.Errorf("asciiForm(%q) = %q, want %q", in, got, want)
		}
	}
	if asciiForm(42) != "" {
		t.Error("a value that is not a string")
	}
}

func TestCertAddressesFlagsWhatIsFoldedOrLeftOut(t *testing.T) {
	w := &model.WalletRelyingParty{
		URL:     "https://bücher.example/",
		Contact: &model.ElectronicAddress{Email: "a@Plain.example", URI: "https://plain.example/"},
		Services: []model.WalletRelyingPartyService{{ServiceIdentifier: "s1", SupportURI: "https://plain.example/x",
			Contact: &model.ElectronicAddress{Email: "a%b@old.example", URI: "bücher.example/page"}}},
	}
	got := map[string]certAddress{}
	for _, r := range certAddresses(w) {
		got[r.Key+"/"+r.Service] = r
	}
	if len(got) != 6 {
		t.Fatalf("%d rows, want 6: %v", len(got), got)
	}
	if r := got["operator.common.cert_addr_website/"]; r.Signed != "https://xn--bcher-kva.example/" || r.LeftOut {
		t.Errorf("website: %+v", r)
	}
	if r := got["operator.common.cert_addr_contact_email/"]; r.Signed != "" || r.LeftOut {
		t.Errorf("a change of case only is not a different form: %+v", r)
	}
	if r := got["operator.common.cert_addr_service_uri/s1"]; !r.LeftOut {
		t.Errorf("a URL the issuer cannot convert is flagged as left out: %+v", r)
	}
	if certAddresses(nil) != nil || certAddresses(42) != nil {
		t.Error("nothing to list")
	}
}
