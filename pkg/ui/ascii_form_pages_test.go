// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
)

// idnDeclaration has an internationalised domain in every address and URL that the access
// certificate carries: the URL, the contact address and URI, and for a service the support URI
// and its contact address and URI.
func idnDeclaration(id string) model.WalletRelyingParty {
	w := guardFixture(id, "000000091", "Büro Test", "buero")
	w.URL = "https://bücher-a.example/"
	w.Contact = &model.ElectronicAddress{Email: "c@bücher-b.example", Phone: "+33199000000", URI: "https://bücher-c.example/support"}
	w.Services[0].SupportURI = "https://bücher-d.example/help"
	w.Services[0].Contact = &model.ElectronicAddress{Email: "s@bücher-e.example", URI: "https://bücher-f.example/contact"}
	return w
}

// The operator sees, for every address and URL that reaches the access certificate, the ASCII
// form that is signed when it differs from what was typed: the pages of a request and of a
// registered organisation list the same values that the certificate takes.
func TestOperatorPages_ShowTheSignedFormOfEveryAddress(t *testing.T) {
	e := setupGuardEnv(t, false)
	now := time.Now().UTC()
	const reqID = "req-idn-forms"
	req := &model.Request{RequestID: reqID, Type: model.ReqTypeCreate, WRPIdentifier: "FR-SIREN-000000091", Status: model.ReqStatusUnderReview,
		SubmittedBy: "alice", SubmittedAt: &now, Proposed: idnDeclaration("FR-SIREN-000000091"), CreatedAt: now, UpdatedAt: now}
	if err := e.fileRepo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}
	stored := e.wrp(guardWRPA)
	typed := idnDeclaration(guardWRPA)
	stored.URL, stored.Contact, stored.Services[0].SupportURI, stored.Services[0].Contact = typed.URL, typed.Contact, typed.Services[0].SupportURI, typed.Services[0].Contact
	if err := e.fileRepo.SaveWRP(stored); err != nil {
		t.Fatal(err)
	}

	// What the certificate takes is read from the issuer, not restated here.
	params := crypto.ExtractWRPACParams(&typed, "http://localhost:8080")
	signed := append(append([]string{}, params.SANURIs[1:]...), params.SANEmails...) // the first URI is the register's own
	if len(signed) != 6 {
		t.Fatalf("the certificate carries %d addresses and URLs, the test declares 6: %v", len(signed), signed)
	}

	for name, path := range map[string]string{"request": "/operator/requests/" + reqID, "organisation": "/operator/wrp/" + guardWRPA} {
		rec := e.do(http.MethodGet, path, "oscar", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s page: HTTP %d", name, rec.Code)
		}
		page := rec.Body.String()
		for _, s := range signed {
			if !strings.Contains(page, s) {
				t.Errorf("%s page: the form that the certificate carries, %q, is not shown", name, s)
			}
		}
	}
}
