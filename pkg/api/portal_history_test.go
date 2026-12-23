// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

// The history of a request, read by the declarant in the language of the page: the lines that the
// registrar writes itself are translated, and the text that a person typed after them is kept as it
// was typed.

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

func TestRequestHistory_LinesOfTheRegistrarAreInTheLanguageOfThePage(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		req, err := reg.Repo.GetRequest(reg.IDs.OwnRequest)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		lines := []struct{ english, typed string }{
			{"Request submitted", ""},
			{"Running automatic completeness and format checks", ""},
			{"Automatic checks passed — application sent for operator review", ""},
			{"Request accepted by the operator", ""},
			{"Immediate application of the request failed", ""},
			{"Request taken into review (it was filed without being sent to the operators)", ""},
			{"Additional information requested: ", "Please send the signed mandate."},
			{"Additional information provided by the declarant: ", "Here is the signed mandate."},
			{"Request refused: ", "The mandate is not signed."},
		}
		for _, c := range lines {
			req.History = append(req.History, model.RequestHistoryEntry{At: now, By: "system", From: model.ReqStatusUnderReview, To: model.ReqStatusUnderReview, Comment: c.english + c.typed})
		}
		// Requests accepted by an earlier version carry a line that claims certificates the decision
		// may not have issued: the page shows the acceptance and leaves the claim out, in every language.
		req.History = append(req.History, model.RequestHistoryEntry{At: now, By: "system", From: model.ReqStatusUnderReview, To: model.ReqStatusUnderReview,
			Comment: "Request accepted by the operator (WRPAC and WRPRC certificates issued)"})
		issuedClaims := []string{"certificates issued)", "WRPRC émis)", "WRPAC και WRPRC)"}
		if err := reg.Repo.SaveRequest(req); err != nil {
			t.Fatal(err)
		}
		for _, lang := range []string{"fr", "el"} {
			rec, doc := pageOf(t, reg, "declarant", "/declarant/requests/"+reg.IDs.OwnRequest+"?lang="+lang)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s: HTTP %d", lang, rec.Code)
			}
			text := textOf(doc)
			for _, claim := range issuedClaims {
				if strings.Contains(text, claim) {
					t.Errorf("%s: the history claims that certificates were issued (%q)", lang, claim)
				}
			}
			for _, c := range lines {
				if english := strings.TrimSuffix(c.english, ": "); strings.Contains(text, english) {
					t.Errorf("%s: the page still carries the English text %q", lang, english)
				}
				if c.typed != "" && !strings.Contains(text, c.typed) {
					t.Errorf("%s: the text that a person typed (%q) is not kept", lang, c.typed)
				}
			}
		}
		// In English the lines are shown as they are.
		_, doc := pageOf(t, reg, "declarant", "/declarant/requests/"+reg.IDs.OwnRequest+"?lang=en")
		for _, claim := range issuedClaims {
			if strings.Contains(textOf(doc), claim) {
				t.Errorf("en: the history claims that certificates were issued (%q)", claim)
			}
		}
		for _, c := range lines {
			if !strings.Contains(textOf(doc), c.english+c.typed) {
				t.Errorf("en: the line %q is not shown as written", c.english+c.typed)
			}
		}
	})
}
