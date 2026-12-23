// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

const formatCharacters = "\u200b\u202e\u2066\ufeff"

// The statement of the power of attorney that the operator reads is written by the server with the
// stored texts of the request. A text stored before such characters were refused is shown with
// each invisible or text-direction character written as its code point, as on the other pages.
func TestMandateStatement_MarksInvisibleCharactersOfStoredTexts(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		w, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		proposed := *w
		proposed.LegalName = "Acme\u202e Bank"
		proposed.LegalRepresentative = &model.LegalRepresentative{Name: "Jane\u200b Doe", Role: "CEO\u2066"}
		now := time.Now().UTC()
		req := &model.Request{
			RequestID: "req-statement", Type: model.ReqTypeCreate, WRPIdentifier: "FR-SIREN-000000999", Status: model.ReqStatusUnderReview,
			SubmittedBy: "alice\u202e", Proposed: proposed, CreatedAt: now, UpdatedAt: now, InitiatorRole: "DECLARANT",
			Evidence: []model.EvidenceEntry{{Kind: "power_of_attorney", Ref: "KBIS\u202e\u200b-1\ufeff"}},
		}
		if err := reg.Repo.SaveRequest(req); err != nil {
			t.Fatal(err)
		}
		rec := reg.Do("operator", http.MethodGet, "/operator/requests/req-statement/mandate", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d", rec.Code)
		}
		page := rec.Body.String()
		if strings.ContainsAny(page, formatCharacters) {
			t.Errorf("the statement holds an invisible or text-direction character as it is")
		}
		for _, want := range []string{"KBIS‹U+202E›‹U+200B›-1‹U+FEFF›", "Acme‹U+202E› Bank", "Jane‹U+200B› Doe", "CEO‹U+2066›", "alice‹U+202E›"} {
			if !strings.Contains(page, want) {
				t.Errorf("the statement does not show %q", want)
			}
		}
	})
}

// A plain-text error that a handler wrote, shown as the themed error page, may carry a text that
// came from a stored value: its characters are marked too.
func TestErrorPage_MarksInvisibleCharacters(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, err := ui.NewUIHandler(repo, "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	handler := h.ThemedErrors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "The organisation Acme\u202e Bank \u200b is not available", http.StatusConflict)
	}))
	req := httptest.NewRequest(http.MethodGet, "/anything", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	page := rec.Body.String()
	if !strings.Contains(page, "Acme‹U+202E› Bank ‹U+200B› is not available") {
		t.Errorf("the error page does not show the marked text: %.400s", page)
	}
	if strings.ContainsAny(page, formatCharacters) {
		t.Errorf("the error page holds an invisible or text-direction character as it is")
	}
}
