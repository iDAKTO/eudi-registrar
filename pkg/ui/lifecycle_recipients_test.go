// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
)

// recipientsOf returns, sorted, the recipients of the mandatory messages of a category sent since
// the given count.
func (e *noticeEnv) recipientsOf(category string, already int) []string {
	var out []string
	for _, m := range e.mock.GetMessages()[already:] {
		if m.IsMandatory && m.Category == category {
			out = append(out, m.To...)
		}
	}
	sort.Strings(out)
	return out
}

// The notices of Article 9(5) on a suspension, a cancellation and a resumption go to the contact of
// the organisation as it is declared, to its legal representative and to the contact of each of its
// services, each address once, and to the providers for a suspension and a cancellation. They do not
// go to the address of the account of the person who filed the declaration, which is the address of
// the other notices on a request. The documents say the same.
func TestLifecycleNotices_RecipientsAreTheDeclaredContactsOnce(t *testing.T) {
	e := newNoticeEnv(t, nil)
	w := e.wrp(guardWRPA).Clone()
	w.Contact = &model.ElectronicAddress{Email: "contact@acme.example"}
	w.LegalRepresentative = &model.LegalRepresentative{Name: "Alex Martin", Role: "CEO", Email: "rep@acme.example"}
	base := w.Services[0]
	w.Services = nil
	for i, contact := range []string{"first@acme.example", "SECOND@acme.example", "second@acme.example"} { // the last two are one address
		srv := base
		srv.ServiceIdentifier = "srv-" + string(rune('a'+i))
		srv.IntendedUses = nil
		srv.Contact = &model.ElectronicAddress{Email: contact}
		w.Services = append(w.Services, srv)
	}
	if err := e.fileRepo.SaveWRP(w); err != nil {
		t.Fatal(err)
	}
	if account := e.user("alice").Email; account != "alice@acme.example" {
		t.Fatalf("test set-up: the account address is %q", account)
	}
	want := []string{"SECOND@acme.example", "contact@acme.example", "first@acme.example", "rep@acme.example"}
	sort.Strings(want)

	form := func(action string) url.Values {
		return url.Values{"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"REF-1"}, "lifecycle_reason": {"Supervisory request"}}
	}
	step := func(action string, withProviders bool) {
		t.Helper()
		before := len(e.mock.GetMessages())
		if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form(action)); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: HTTP %d: %s", action, rec.Code, rec.Body.String())
		}
		got := e.recipientsOf(notify.CategoryLegalWRP, before)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: the organisation's notices went to %v, want exactly %v", action, got, want)
		}
		for _, to := range got {
			if strings.EqualFold(to, "alice@acme.example") {
				t.Errorf("%s: a notice went to the address of the account", action)
			}
		}
		for _, category := range []string{notify.CategoryLegalWRPACProvider, notify.CategoryLegalWRPRCProvider} {
			if got := e.recipientsOf(category, before); (len(got) == 1) != withProviders || len(got) > 1 {
				t.Errorf("%s: provider notices %s went to %v, want one: %v", action, category, got, withProviders)
			}
		}
	}
	step("SUSPEND", true)
	step("RESUME", false)
	step("SUSPEND", true)

	// The documents say what the code does.
	doc, err := os.ReadFile("../../docs/NOTIFICATIONS.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, phrase := range []string{
		"the declared contact of the organisation, the e-mail of its legal representative and the contact of each of its services",
		"and not to the address of the account",
	} {
		if !strings.Contains(string(doc), phrase) {
			t.Errorf("docs/NOTIFICATIONS.md does not say %q", phrase)
		}
	}
}
