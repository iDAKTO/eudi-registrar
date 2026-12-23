// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"strings"
	"testing"
)

// A request filed with a mandate reference and no mandate file has nothing that the registrar
// verified: the statement shown to the operator says what the declarant gave, never that a
// signature was checked.
func TestOperatorMandateStatement_NoFileClaimsNoVerification(t *testing.T) {
	e := setupGuardEnv(t, false)
	rec := e.do(http.MethodPost, "/declarant/new-request", "carol", createForm("000000026", "Sans Fichier"))
	reqID := requestIDFromLocation(t, rec)

	forbidden := map[string][]string{
		"en": {"electronically signed", "verified as", "compliant"},
		"fr": {"signée électroniquement", "vérifiée", "conforme"},
		"el": {"φέρει ηλεκτρονική", "επαληθεύτηκε"},
	}
	for lang, words := range forbidden {
		page := e.do(http.MethodGet, "/operator/requests/"+reqID+"/mandate?lang="+lang, "oscar", nil)
		if page.Code != http.StatusOK {
			t.Fatalf("[%s] statement: HTTP %d", lang, page.Code)
		}
		body := page.Body.String()
		for _, w := range words {
			if strings.Contains(strings.ToLower(body), strings.ToLower(w)) {
				t.Errorf("[%s] the statement of a request without a file contains %q:\n%s", lang, w, body)
			}
		}
		if !strings.Contains(body, "Mandat 2026-12") {
			t.Errorf("[%s] the statement does not show the reference given by the declarant", lang)
		}
		if strings.Contains(body, "✓") {
			t.Errorf("[%s] the statement carries a confirmation mark", lang)
		}
	}
	// The reference is escaped.
	form := createForm("000000034", "Balise")
	form.Set("mandate_ref", `<b>x</b>`)
	id2 := requestIDFromLocation(t, e.do(http.MethodPost, "/declarant/new-request", "dave", form))
	page := e.do(http.MethodGet, "/operator/requests/"+id2+"/mandate", "oscar", nil)
	if strings.Contains(page.Body.String(), "<b>x</b>") || !strings.Contains(page.Body.String(), "&lt;b&gt;x&lt;/b&gt;") {
		t.Errorf("the reference is not escaped: %s", page.Body.String())
	}
}
