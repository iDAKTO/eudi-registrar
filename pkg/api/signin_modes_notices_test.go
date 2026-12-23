// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/url"
	"testing"
)

// The notices of the portal that carry a message of the operator, or a security alert, go to the
// address of the account that filed the request, and to no other. The contact address of a
// declaration is typed in the form and nobody verified it: an account without an address gets no
// notice, and the declared contact never gets it instead. Both sign-in modes: an account
// without an address is what an identity provider that gives none produces.
func TestNotices_GoToTheAddressOfTheAccountOnly(t *testing.T) {
	const declared = "someone-else@declared-contact.example"
	const account = "alice@account-address.example"

	type notice struct {
		name string
		// do makes the request that queues the notice and checks that it was accepted.
		do func(t *testing.T, reg *signInRegister)
	}
	notices := []notice{
		{"request for documents", func(t *testing.T, reg *signInRegister) {
			rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/decision",
				url.Values{"action": {"SUPPLEMENT"}, "supplement_message": {"Please send the signed mandate"}})
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("request for documents: HTTP %d: %s", rec.Code, rec.Body.String())
			}
		}},
		{"closing of a request", func(t *testing.T, reg *signInRegister) {
			rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/delete",
				url.Values{"reason": {"The organisation withdrew its application"}})
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("closing of a request: HTTP %d: %s", rec.Code, rec.Body.String())
			}
		}},
		{"download of a key", func(t *testing.T, reg *signInRegister) {
			rec := reg.Do("declarant", http.MethodPost, "/declarant/certificates/download-key",
				url.Values{"wrp_id": {reg.IDs.OwnWRP}, "serial_hex": {reg.IDs.WRPACSerial}, "format": {"pem"}})
			if rec.Code != http.StatusOK {
				t.Fatalf("download of a key: HTTP %d: %s", rec.Code, rec.Body.String())
			}
		}},
	}

	recipients := func(reg *signInRegister) []string {
		var to []string
		for _, m := range reg.Notifier.GetMessages() {
			to = append(to, m.To...)
		}
		return to
	}
	prepare := func(t *testing.T, reg *signInRegister, accountEmail string) {
		t.Helper()
		alice, err := reg.Repo.GetUser("alice")
		if err != nil {
			t.Fatal(err)
		}
		alice.Email = accountEmail
		if err := reg.Repo.SaveUser(alice); err != nil {
			t.Fatal(err)
		}
		// The organisation and the request both declare a contact address.
		w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		orgContact := *w.Contact
		orgContact.Email = declared
		w.Contact = &orgContact
		if err := reg.Repo.SaveWRP(w); err != nil {
			t.Fatal(err)
		}
		req, err := reg.Repo.GetRequest(reg.IDs.OwnRequest)
		if err != nil {
			t.Fatal(err)
		}
		contact := *req.Proposed.Contact
		contact.Email = declared
		req.Proposed.Contact = &contact
		if err := reg.Repo.SaveRequest(req); err != nil {
			t.Fatal(err)
		}
	}

	for _, n := range notices {
		n := n
		t.Run(n.name, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, reg *signInRegister) {
				// An account without an address: nothing is queued for the declared contact.
				prepare(t, reg, "")
				n.do(t, reg)
				if to := recipients(reg); len(to) != 0 {
					t.Errorf("the account has no address, and the notice was queued for %v", to)
				}
			})
			forEachMode(t, func(t *testing.T, reg *signInRegister) {
				// The legitimate case: the account has an address and it is the one that is told.
				prepare(t, reg, account)
				n.do(t, reg)
				to := recipients(reg)
				if len(to) != 1 || to[0] != account {
					t.Errorf("the notice went to %v, want only %s", to, account)
				}
			})
		})
	}
}
