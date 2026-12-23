// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// The decision form of the operator's review page, as the browser receives it: each decision has
// its own confirmation text that names the action and the organisation, the texts of a refusal
// and of a request for documents are marked required and belong to the form of their own button
// (so that an acceptance is never blocked by an empty text area), the form cannot be sent twice,
// and a refusal by the server shows the form again with what was typed.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"eudi-registrar/pkg/model"
)

// formOwner returns the form a control belongs to: the form its "form" attribute names, else the
// form it sits in.
func formOwner(doc, control *html.Node) *html.Node {
	if id := attrOf(control, "form"); id != "" {
		if forms := findAll(doc, func(n *html.Node) bool { return n.Data == "form" && attrOf(n, "id") == id }); len(forms) == 1 {
			return forms[0]
		}
		return nil
	}
	for n := control.Parent; n != nil; n = n.Parent {
		if n.Type == html.ElementNode && n.Data == "form" {
			return n
		}
	}
	return nil
}

func decisionButton(doc *html.Node, action string) *html.Node {
	for _, b := range findAll(doc, byTag("button")) {
		if attrOf(b, "name") == "action" && attrOf(b, "value") == action {
			return b
		}
	}
	return nil
}

func controlNamed(doc *html.Node, tag, name string) *html.Node {
	for _, c := range findAll(doc, byTag(tag)) {
		if attrOf(c, "name") == name {
			return c
		}
	}
	return nil
}

func TestDecisionForm_EachDecisionHasItsOwnConfirmationAndRequiredText(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		org := "Acme Bank & Trust S.A."
		if w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP); err == nil {
			org = w.LegalName
		}
		confirm := map[string]map[string]string{}
		for _, lang := range []string{"en", "fr", "el"} {
			rec, doc := pageOf(t, reg, "operator", "/operator/requests/"+reg.IDs.OwnRequest+"?lang="+lang)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: HTTP %d", lang, rec.Code)
			}
			confirm[lang] = map[string]string{}
			for _, action := range []string{"ACCEPT", "SUPPLEMENT", "REFUSE"} {
				b := decisionButton(doc, action)
				if b == nil {
					t.Fatalf("%s: no %s button", lang, action)
				}
				text := attrOf(b, "data-confirm")
				if text == "" {
					t.Errorf("%s: the %s button asks no confirmation", lang, action)
				}
				if !strings.Contains(text, org) {
					t.Errorf("%s: the confirmation of %s does not name the organisation %q: %q", lang, action, org, text)
				}
				confirm[lang][action] = text
				owner := formOwner(doc, b)
				if owner == nil {
					t.Fatalf("%s: the %s button belongs to no form", lang, action)
				}
				if !hasAttr(owner, "data-single-submit") {
					t.Errorf("%s: the form of the %s button can be sent twice from the page", lang, action)
				}
			}
			if confirm[lang]["ACCEPT"] == confirm[lang]["REFUSE"] || confirm[lang]["ACCEPT"] == confirm[lang]["SUPPLEMENT"] || confirm[lang]["REFUSE"] == confirm[lang]["SUPPLEMENT"] {
				t.Errorf("%s: two decisions share one confirmation text: %v", lang, confirm[lang])
			}
			for action, field := range map[string]string{"SUPPLEMENT": "supplement_message", "REFUSE": "refusal_reason"} {
				ta := controlNamed(doc, "textarea", field)
				if ta == nil {
					t.Fatalf("%s: no %s text area", lang, field)
				}
				if !hasAttr(ta, "required") {
					t.Errorf("%s: the text area %s is not required", lang, field)
				}
				if formOwner(doc, ta) != formOwner(doc, decisionButton(doc, action)) {
					t.Errorf("%s: the text area %s is not in the form of its own button", lang, field)
				}
				if formOwner(doc, ta) == formOwner(doc, decisionButton(doc, "ACCEPT")) {
					t.Errorf("%s: the required text area %s sits in the form of the acceptance, which it would block", lang, field)
				}
			}
		}
		for _, action := range []string{"ACCEPT", "SUPPLEMENT", "REFUSE"} {
			if confirm["fr"][action] == confirm["en"][action] || confirm["el"][action] == confirm["en"][action] {
				t.Errorf("%s: the confirmation is not translated: en %q, fr %q, el %q", action, confirm["en"][action], confirm["fr"][action], confirm["el"][action])
			}
		}
	})
}

// The server still refuses an empty text, and shows the form again, with a message, with the
// other text area as it was and the text of the refused one as typed.
func TestDecisionForm_ServerRefusalComesBackToTheFormWithTheTypedText(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		target := "/operator/requests/" + reg.IDs.OwnRequest + "/decision"
		post := func(form url.Values) (int, *html.Node, string) {
			req := reg.NewRequest("operator", http.MethodPost, target, form)
			req.Header.Set("Accept", "text/html")
			rec := reg.Serve(req)
			doc, err := html.Parse(strings.NewReader(rec.Body.String()))
			if err != nil {
				t.Fatal(err)
			}
			return rec.Code, doc, rec.Body.String()
		}
		// Empty text.
		code, doc, body := post(url.Values{"action": {"REFUSE"}, "refusal_reason": {"   "}})
		if code != http.StatusBadRequest {
			t.Fatalf("empty refusal: HTTP %d, want 400", code)
		}
		if decisionButton(doc, "REFUSE") == nil || controlNamed(doc, "textarea", "refusal_reason") == nil {
			t.Errorf("empty refusal: the answer is not the review page with its form: %.300s", body)
		}
		if alerts := findAll(doc, func(n *html.Node) bool { return attrOf(n, "role") == "alert" }); len(alerts) == 0 {
			t.Errorf("empty refusal: the page shows no message")
		}
		// Text too long: it comes back as typed.
		long := strings.Repeat("é", 4001)
		code, doc, _ = post(url.Values{"action": {"SUPPLEMENT"}, "supplement_message": {long}})
		if code != http.StatusBadRequest {
			t.Fatalf("long request for documents: HTTP %d, want 400", code)
		}
		ta := controlNamed(doc, "textarea", "supplement_message")
		if ta == nil || strings.TrimSpace(textOf(ta)) != long {
			t.Errorf("long request for documents: the text area does not hold what was typed")
		}
		if hasAttr(findAll(doc, byID("supplementBox"))[0], "open") == false {
			t.Errorf("long request for documents: the box of the refused text is closed")
		}
		// Nothing was decided.
		if got, _ := reg.Repo.GetRequest(reg.IDs.OwnRequest); got == nil || got.Decision != nil {
			t.Errorf("a refused form changed the request")
		}
	})
}

// A web address that a declarant typed is shown on the review page in a way that wraps, so that a
// very long one does not make the page scroll sideways.
func TestReviewPage_AddressesTypedByTheDeclarantWrap(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		_, doc := pageOf(t, reg, "operator", "/operator/requests/"+reg.IDs.OwnRequest)
		seen := 0
		for _, a := range findAll(doc, byTag("a")) {
			if !strings.HasPrefix(strings.TrimSpace(textOf(a)), "http") {
				continue
			}
			seen++
			if !hasClass(a, "url-wrap") {
				t.Errorf("the link %q does not wrap (class url-wrap)", textOf(a))
			}
		}
		if seen == 0 {
			t.Fatal("no address is shown on the review page: the test checks nothing")
		}
	})
}

// A domain that was already registered is shown as such, not with the internal word that records it.
func TestReviewPage_DomainAlreadyRegisteredIsNotShownAsAToken(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		req, err := reg.Repo.GetRequest(reg.IDs.OwnRequest)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		req.DomainValidations = map[string]*model.DomainValidationEntry{"auth.acme-bank.example": {Domain: "auth.acme-bank.example", Status: "verified", VerifiedAt: &now, VerifiedBy: "previously_registered"}}
		if err := reg.Repo.SaveRequest(req); err != nil {
			t.Fatal(err)
		}
		for _, lang := range []string{"en", "fr", "el"} {
			_, doc := pageOf(t, reg, "operator", "/operator/requests/"+reg.IDs.OwnRequest+"?lang="+lang)
			if text := textOf(doc); strings.Contains(text, "previously_registered") {
				t.Errorf("%s: the review page shows the internal word previously_registered", lang)
			}
		}
	})
}
