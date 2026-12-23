// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// apiDecision posts an acceptance of the held request through the JSON API, as the operator oscar.
func (w *portalWorld) apiDecision(confirm []string) *httptest.ResponseRecorder {
	w.t.Helper()
	req := w.held()
	if req == nil {
		w.t.Fatal("no request is held")
	}
	body := map[string]any{"decision": "ACCEPTED", "reason": "Accepted by the test", "checks": map[string]bool{
		"check_legal_name": true, "check_identifiers": true, "check_url": true, "check_mandate": true,
		"check_entitlements": true, "check_intermediary": true, "check_no_other_registration": true, "check_annex3_status": true,
	}}
	if confirm != nil {
		body["confirmMeasures"] = confirm
	}
	raw, _ := json.Marshal(body)
	hr := httptest.NewRequest(http.MethodPost, "/api/requests/"+req.RequestID+"/decision", bytes.NewReader(raw))
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Authorization", "Bearer "+w.e.token("oscar"))
	rec := httptest.NewRecorder()
	w.e.router.ServeHTTP(rec, hr)
	return rec
}

// On the JSON API, a confirmation proves that the content was read: the refusal puts the content in
// its answer, and the confirmation carries the digest of that content (the digest of the lift page).
// The identifier that the portal's box carries is not a confirmation, and neither is a digest of
// other content.
func TestAPI_ConfirmMeasuresNeedsTheDigestOfTheContentNotAnIdentifierTheRefusalHandedOut(t *testing.T) {
	w := newPortalWorld(t)
	if code := w.e.editFirstUse(w.first); code != http.StatusSeeOther {
		t.Fatalf("edit of the withdrawn use: HTTP %d", code)
	}
	held := w.held()
	if held == nil {
		t.Fatal("the edit must be held for an operator")
	}
	measured, err := w.e.issSvc.UsesUnderMeasure(held)
	if err != nil || len(measured) != 1 {
		t.Fatalf("one use under a measure expected: %v %v", measured, err)
	}
	m := measured[0]

	// Without a confirmation: 409 with the content, and the digest to confirm.
	rec := w.apiDecision(nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("acceptance without confirmation: HTTP %d, want 409: %s", rec.Code, rec.Body.String())
	}
	var answer struct {
		Measures []struct {
			ServiceID     string `json:"serviceId"`
			IntendedUseID string `json:"intendedUseId"`
			ContentDigest string `json:"contentDigest"`
			Content       []struct {
				Field string `json:"field"`
				Value string `json:"value"`
			} `json:"content"`
		} `json:"measures"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || len(answer.Measures) != 1 {
		t.Fatalf("the 409 answers with the uses under a measure and their content, as JSON: %v: %s", err, rec.Body.String())
	}
	got := answer.Measures[0]
	if got.ServiceID != m.ServiceID || got.IntendedUseID != m.IntendedUseID || got.ContentDigest != m.ContentDigest {
		t.Errorf("the answer names the use and the digest of its content: %+v", got)
	}
	shown := false
	for _, f := range got.Content {
		if f.Field == "purpose" && strings.Contains(f.Value, "EDITED WHILE WITHHELD") {
			shown = true
		}
	}
	if !shown {
		t.Errorf("the answer must show the content to be signed (the edited purpose): %+v", got.Content)
	}
	if strings.Contains(rec.Body.String(), m.ID()) {
		t.Error("the answer must not hand out the identifier that the portal's box carries")
	}

	// The identifier is not a confirmation; neither is the digest of other content.
	for name, confirm := range map[string][]string{
		"the identifier of the portal box": {m.ID()},
		"a digest of other content":        {w.earlier},
		"an empty confirmation":            {""},
	} {
		if rec := w.apiDecision(confirm); rec.Code != http.StatusConflict {
			t.Errorf("%s: HTTP %d, want 409", name, rec.Code)
		}
		if r := w.held(); r == nil || r.Status != model.ReqStatusUnderReview {
			t.Fatalf("%s: the request must stay under review", name)
		}
	}

	// The digest of the content that was shown confirms it.
	if rec := w.apiDecision([]string{got.ContentDigest}); rec.Code != http.StatusOK {
		t.Fatalf("acceptance with the digest: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if w.held() != nil {
		t.Error("the accepted request is no longer held")
	}
}
