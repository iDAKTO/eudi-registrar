// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// The invitation dialog of the administration page: no identity provider is ticked when it opens
// (an invitation is open to the providers that the administrator chooses), and an invitation that
// names none is refused with a message.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestInvitationDialog_NoIdentityProviderIsTickedWhenItOpens(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		rec, doc := pageOf(t, reg, "admin", "/admin/accounts")
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d", rec.Code)
		}
		dialogs := findAll(doc, byID("invite-modal"))
		if len(dialogs) != 1 {
			t.Fatalf("%d invitation dialogs", len(dialogs))
		}
		boxes := findAll(dialogs[0], func(n *html.Node) bool { return n.Data == "input" && attrOf(n, "name") == "providers" })
		if len(boxes) < 2 {
			t.Fatalf("%d provider boxes, want the list of providers", len(boxes))
		}
		for _, b := range boxes {
			if hasAttr(b, "checked") {
				t.Errorf("the provider %q is ticked when the dialog opens", attrOf(b, "value"))
			}
		}
	})
}

func TestInvitation_NamingNoIdentityProviderIsRefusedWithAMessage(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		before, _ := reg.Repo.ListUsers()
		rec := reg.Do("admin", http.MethodPost, "/admin/accounts/invite", url.Values{"email": {"new.person@example.org"}, "role": {"operator"}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("HTTP %d, want 303 back to the page", rec.Code)
		}
		loc := rec.Header().Get("Location")
		if !strings.HasPrefix(loc, "/admin/accounts") {
			t.Fatalf("redirected to %q", loc)
		}
		page, doc := pageOf(t, reg, "admin", loc)
		if page.Code != http.StatusOK {
			t.Fatalf("the page: HTTP %d", page.Code)
		}
		const want = "Select at least one identity provider"
		if !strings.Contains(textOf(doc), want) {
			t.Errorf("the page does not tell that a provider is needed")
		}
		var announced string
		for _, a := range findAll(doc, func(n *html.Node) bool { return attrOf(n, "role") == "alert" }) {
			announced += " " + textOf(a)
		}
		if !strings.Contains(announced, want) {
			t.Errorf("the message is not in an element that assistive technology announces (role=alert): %q", announced)
		}
		if after, _ := reg.Repo.ListUsers(); len(after) != len(before) {
			t.Errorf("an invitation with no provider created an account: %d accounts before, %d after", len(before), len(after))
		}
	})
}
