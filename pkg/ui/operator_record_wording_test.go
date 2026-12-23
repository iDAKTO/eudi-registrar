// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// heldEditOfTheWithdrawnUse withdraws the certificate of the first use, files an edit of that use
// (held for an operator) and returns the held request.
func heldEditOfTheWithdrawnUse(t *testing.T, e *guardEnv) *model.Request {
	t.Helper()
	first, _ := e.withdrawFirstUse()
	if code := e.editFirstUse(first); code != http.StatusSeeOther {
		t.Fatalf("edit of the withdrawn use: HTTP %d", code)
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 || held[0].Status != model.ReqStatusUnderReview {
		t.Fatalf("one held request under review expected, got %d", len(held))
	}
	return held[0]
}

// measureBox returns the part of a review page that holds the confirmation of the uses under a measure.
func measureBox(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, `name="confirm_measure"`)
	if i < 0 {
		t.Fatal("the review page has no confirmation of a measure")
	}
	start := strings.LastIndex(page[:i], "<fieldset")
	end := strings.Index(page[i:], "</fieldset>")
	if start < 0 || end < 0 {
		t.Fatal("the confirmation of a measure is not in a box")
	}
	return page[start : i+end]
}

// The operator who confirms an acceptance under a measure reads, in the box that holds the
// confirmation, what will be signed (the content of the use).
func TestReviewPage_TheBoxOfAMeasureShowsTheContentToSign(t *testing.T) {
	e := measureEnv(t)
	held := heldEditOfTheWithdrawnUse(t, e)
	box := measureBox(t, e.get("/operator/requests/"+held.RequestID, "ada"))
	for _, want := range []string{"EDITED WHILE WITHHELD", "birthdate"} {
		if !strings.Contains(box, want) {
			t.Errorf("the box of the measure does not show the content to sign (%q missing)", want)
		}
	}
	fr := measureBox(t, e.get("/operator/requests/"+held.RequestID+"?lang=fr", "ada"))
	if !strings.Contains(fr, "EDITED WHILE WITHHELD") {
		t.Errorf("the French box of the measure does not show the content to sign")
	}
}

// The review page of a request with uses under a measure does not announce, in its preview, the
// issuance of an access certificate and of a registration certificate for each service.
func TestReviewPage_UnderAMeasureThePreviewDoesNotPromiseCertificates(t *testing.T) {
	e := measureEnv(t)
	held := heldEditOfTheWithdrawnUse(t, e)
	page := e.get("/operator/requests/"+held.RequestID, "ada")
	if strings.Contains(page, "1 WRPAC access certificate") || strings.Contains(page, "WRPRC token</strong> signed") {
		t.Errorf("the preview of the effect of an acceptance under a measure lists certificates that it may not issue")
	}
	// The use of this request is withheld: accepting it issues nothing, and the preview says so.
	if !strings.Contains(page, "No registration certificate is issued by this acceptance") {
		t.Errorf("the preview does not say that the acceptance issues no registration certificate for a withheld use")
	}
}

// What the operator is told after an acceptance, and what the history of the request says, come
// from what the application recorded: an acceptance confirmed under a measure that withholds the
// certificate issued nothing and does not say so.
func TestOperatorBanner_AfterAnAcceptanceUnderAMeasureSaysNothingWasIssued(t *testing.T) {
	e := measureEnv(t)
	held := heldEditOfTheWithdrawnUse(t, e)
	review := e.get("/operator/requests/"+held.RequestID, "ada")
	form := reviewForm("ACCEPT")
	for _, id := range measureIDs(review) {
		form.Add("confirm_measure", id)
	}
	rec := e.do(http.MethodPost, "/operator/requests/"+held.RequestID+"/decision", "ada", form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !auditHas(e, "APPLY_REQUEST", "wrprcIssued", "0") {
		t.Fatal("test set-up: the application was expected to issue nothing")
	}
	landing := e.get(rec.Header().Get("Location"), "ada")
	if strings.Contains(landing, "certificates issued") {
		t.Errorf("the banner says that certificates were issued, though the application issued none")
	}
	if !strings.Contains(landing, "No certificate was issued") {
		t.Errorf("the banner does not say that nothing was issued")
	}
	fr := e.get(rec.Header().Get("Location")+"&lang=fr", "ada")
	if strings.Contains(fr, "No certificate was issued") || !strings.Contains(fr, "Aucun certificat n") {
		t.Errorf("the French banner is not the translated one")
	}

	// The history, in the language of the declarant, claims no issuance and is translated.
	for _, lang := range []string{"en", "fr", "el"} {
		page := e.get("/declarant/requests/"+held.RequestID+"?lang="+lang, "alice")
		if strings.Contains(page, "confirmed the issuance") {
			t.Errorf("?lang=%s: the history says that the operator confirmed an issuance", lang)
		}
		if got := strings.Contains(page, "Operator accepted a change to uses under a measure"); got != (lang == "en") {
			t.Errorf("?lang=%s: the history line is in English: %v, want %v", lang, got, lang == "en")
		}
	}
}

// An acceptance that issued certificates says so, and the banner follows the record.
func TestOperatorBanner_AfterAnAcceptanceThatIssuedSaysSo(t *testing.T) {
	e := measureEnv(t)
	e.withdrawFirstRegistrationCertificate()
	if c := e.fileUsage("iuse-declared-again"); c != http.StatusSeeOther {
		t.Fatalf("new intended use: HTTP %d", c)
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 {
		t.Fatalf("one held request expected, got %d", len(held))
	}
	form := reviewForm("ACCEPT")
	for _, id := range measureIDs(e.get("/operator/requests/"+held[0].RequestID, "ada")) {
		form.Add("confirm_measure", id)
	}
	rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !auditHas(e, "APPLY_REQUEST", "wrprcIssued", "1") {
		t.Fatal("test set-up: the application was expected to issue a registration certificate")
	}
	landing := e.get(rec.Header().Get("Location"), "ada")
	if !strings.Contains(landing, "registration certificates were issued") || strings.Contains(landing, "No certificate was issued") {
		t.Errorf("the banner of an acceptance that issued a registration certificate does not say so")
	}
}

// The mandate field of a change filed for an organisation that is already registered opens empty:
// nothing the registrar did not check is written in it as if it were the declarant's reference.
func TestNewRequestForm_TheMandateFieldIsNotPrefilledWithAClaim(t *testing.T) {
	e := measureEnv(t)
	// A change in progress blocks the shortcut: the form asks for the representative and the mandate.
	if rec := e.do(http.MethodPost, "/declarant/domains", "alice", url.Values{"wrp": {guardWRPA}, "service_id": {"srv-acme"}, "dns_names": {"api.acme.example"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("test set-up: domain change: HTTP %d", rec.Code)
	}
	input := regexp.MustCompile(`<input[^>]*name="mandate_ref"[^>]*>`)
	value := regexp.MustCompile(`value="([^"]*)"`)
	for _, lang := range []string{"en", "fr", "el"} {
		page := e.get("/declarant/new-request?from_wrp="+guardWRPA+"&lang="+lang, "alice")
		tag := input.FindString(page)
		if tag == "" {
			t.Fatalf("?lang=%s: no mandate reference field on the form of a change", lang)
		}
		if m := value.FindStringSubmatch(tag); m != nil && m[1] != "" {
			t.Errorf("?lang=%s: the mandate reference opens filled with %q", lang, m[1])
		}
		for _, claim := range []string{"verified file", "dossier vérifié", "επαληθευμένος"} {
			if strings.Contains(page, claim) {
				t.Errorf("?lang=%s: the form says %q about a mandate", lang, claim)
			}
		}
	}
}

// The domains form of an account with several organisations never takes the first one for the
// organisation that was not named when it files; opening the page stays convenient.
func TestDeclarantDomains_ASubmissionNamesItsOrganisation(t *testing.T) {
	e := setupGuardEnv(t, false)
	form := func(wrp string) url.Values {
		f := url.Values{"dns_names": {"new.acme.example"}, "service_id": {"srv-acme"}}
		if wrp != "" {
			f.Set("wrp", wrp)
		}
		return f
	}
	filed := func() int {
		reqs, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{})
		n := 0
		for _, r := range reqs {
			if r.Type == model.ReqTypeUpdateIdentity {
				n++
			}
		}
		return n
	}
	// One organisation: a missing one is that one, as before.
	if rec := e.do(http.MethodPost, "/declarant/domains", "alice", form("")); rec.Code != http.StatusSeeOther {
		t.Fatalf("one organisation, POST without wrp: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
	}
	e = setupGuardEnv(t, false)
	alice := e.user("alice")
	alice.WRPIdentifiers = append(alice.WRPIdentifiers, guardWRPB)
	if err := e.fileRepo.SaveUser(alice); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(http.MethodPost, "/declarant/domains", "alice", form("")); rec.Code != http.StatusBadRequest {
		t.Errorf("two organisations, POST without wrp: HTTP %d, want 400", rec.Code)
	}
	if got := filed(); got != 0 {
		t.Errorf("%d request(s) filed by a submission that named no organisation", got)
	}
	// The page opens on the first organisation and its form names it, so that the form submits.
	rec := e.do(http.MethodGet, "/declarant/domains", "alice", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("two organisations, GET without wrp: HTTP %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `name="wrp" value="`+guardWRPA+`"`) {
		t.Errorf("the form of the page does not name its organisation")
	}
	if rec := e.do(http.MethodPost, "/declarant/domains", "alice", form(guardWRPA)); rec.Code != http.StatusSeeOther {
		t.Errorf("two organisations, POST naming one: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
	}
}
