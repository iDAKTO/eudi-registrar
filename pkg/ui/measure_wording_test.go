// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// acceptDialog returns the text of the confirmation dialog of the Accept button of a review page.
func acceptDialog(t *testing.T, page string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)id="btnAccept"[^>]*data-confirm="([^"]*)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("the review page has no Accept button with a confirmation dialog")
	}
	return html.UnescapeString(m[1])
}

// previewBox returns the box of the review page that says what accepting the request does.
func previewBox(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, "Registration certificates")
	if i < 0 {
		i = strings.Index(page, "No registration certificate")
	}
	if i < 0 {
		t.Fatal("the review page has no description of what an acceptance does")
	}
	return page[i : i+400]
}

// Under a measure, the box that confirms an acceptance, its introduction, the preview and the
// dialog say what the acceptance does, and the application then records the same. For a use whose
// certificate is withheld and whose content changed, the acceptance issues nothing (only the lift
// does): the page must not say that a certificate is issued. For a new use under a measure that
// covers the whole organisation, the acceptance does issue it, and the page says so.
func TestReviewPage_UnderAMeasureTheWordingFollowsWhatTheAcceptanceIssues(t *testing.T) {
	t.Run("withheld use whose content changed: nothing is issued", func(t *testing.T) {
		e := measureEnv(t)
		held := heldEditOfTheWithdrawnUse(t, e)
		for lang, want := range map[string]string{"en": "when an operator lifts the measure", "fr": "lorsqu'un opérateur lève la mesure", "el": ""} {
			page := e.get("/operator/requests/"+held.RequestID+"?lang="+lang, "ada")
			box := html.UnescapeString(measureBox(t, page))
			dialog := acceptDialog(t, page)
			if want != "" && !strings.Contains(box, want) {
				t.Errorf("?lang=%s: the box does not say that the certificate is signed when the measure is lifted (%q): %s", lang, want, box)
			}
			if want != "" && !strings.Contains(dialog, want) {
				t.Errorf("?lang=%s: the dialog does not say that nothing is issued now (%q): %s", lang, want, dialog)
			}
			if strings.Contains(page, "operator.instruction.") {
				t.Errorf("?lang=%s: a catalogue key is shown instead of its text", lang)
			}
		}
		page := e.get("/operator/requests/"+held.RequestID, "ada")
		box, dialog, preview := html.UnescapeString(measureBox(t, page)), acceptDialog(t, page), previewBox(t, page)
		for _, claim := range []string{"a certificate is issued", "issues or replaces"} {
			if strings.Contains(box, claim) {
				t.Errorf("the box says %q for a certificate that is withheld", claim)
			}
		}
		if strings.Contains(dialog, "Registration certificates are issued") || strings.Contains(preview, "Registration certificates are issued") {
			t.Errorf("the dialog or the preview says that certificates are issued: %q / %q", dialog, preview)
		}
		form := reviewForm("ACCEPT")
		for _, id := range measureIDs(page) {
			form.Add("confirm_measure", id)
		}
		if rec := e.do(http.MethodPost, "/operator/requests/"+held.RequestID+"/decision", "ada", form); rec.Code != http.StatusSeeOther {
			t.Fatalf("acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		if !auditHas(e, "APPLY_REQUEST", "wrprcIssued", "0") {
			t.Error("the page said that nothing is issued now, and the application issued a certificate")
		}
	})

	t.Run("new use: the acceptance issues it", func(t *testing.T) {
		e := measureEnv(t)
		e.withdrawFirstRegistrationCertificate()
		if c := e.fileUsage("iuse-declared-again"); c != http.StatusSeeOther {
			t.Fatalf("new intended use: HTTP %d", c)
		}
		held := e.heldRequests(guardWRPA)
		if len(held) != 1 {
			t.Fatalf("one held request expected, got %d", len(held))
		}
		page := e.get("/operator/requests/"+held[0].RequestID, "ada")
		box, dialog := html.UnescapeString(measureBox(t, page)), acceptDialog(t, page)
		if !strings.Contains(box, "a certificate is issued") {
			t.Errorf("the box does not say that the acceptance issues a certificate: %s", box)
		}
		if strings.Contains(box, "when an operator lifts the measure") {
			t.Errorf("the box says that a new use waits for the lift: %s", box)
		}
		if !strings.Contains(dialog, "Registration certificates are issued") {
			t.Errorf("the dialog does not say that the confirmed uses are issued: %s", dialog)
		}
		form := reviewForm("ACCEPT")
		for _, id := range measureIDs(page) {
			form.Add("confirm_measure", id)
		}
		if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", form); rec.Code != http.StatusSeeOther {
			t.Fatalf("acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		if !auditHas(e, "APPLY_REQUEST", "wrprcIssued", "1") {
			t.Error("the page said that a certificate is issued, and the application issued none")
		}
	})
}
