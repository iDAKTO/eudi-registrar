// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

func decisionTestRequest(id string) *model.Request {
	return &model.Request{
		RequestID:     id,
		Type:          model.ReqTypeCreate,
		WRPIdentifier: "FR-SIREN-000000091",
		Status:        model.ReqStatusUnderReview,
		SubmittedBy:   "declarant_alice",
		CreatedAt:     time.Now().UTC(),
		Proposed:      model.WalletRelyingParty{Identifier: "FR-SIREN-000000091", LegalName: "Decision Test Corp"},
	}
}

// The review page carries three submit buttons, each with its own native action, and nothing that
// can rewrite the action: no hidden action field, no attribute read by a script to set it.
func TestOperatorReviewPage_DecisionButtons(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	if err := repo.SaveRequest(decisionTestRequest("req-decision-page")); err != nil {
		t.Fatal(err)
	}
	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := getSessionAndCSRF(router, opToken)
	r := httptest.NewRequest(http.MethodGet, "/operator/requests/req-decision-page", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("review page: HTTP %d", w.Code)
	}
	body := w.Body.String()

	buttons := regexp.MustCompile(`(?s)<button\b[^>]*\bname="action"[^>]*>`).FindAllString(body, -1)
	got := map[string]string{}
	for _, b := range buttons {
		v := regexp.MustCompile(`\bvalue="([^"]*)"`).FindStringSubmatch(b)
		id := regexp.MustCompile(`\bid="([^"]*)"`).FindStringSubmatch(b)
		if v == nil || id == nil || !strings.Contains(b, `type="submit"`) {
			t.Fatalf("decision button without id, value or submit type: %s", b)
		}
		got[v[1]] = id[1]
	}
	want := map[string]string{"ACCEPT": "btnAccept", "SUPPLEMENT": "btnSupplement", "REFUSE": "btnRefuse"}
	if len(got) != 3 || len(buttons) != 3 {
		t.Fatalf("decision buttons = %v (%d found), want %v", got, len(buttons), want)
	}
	for v, id := range want {
		if got[v] != id {
			t.Errorf("button for %s has id %q, want %q", v, got[v], id)
		}
	}
	// Enabled in the markup so that the page works without scripts: the script disables it while the
	// grid is incomplete, and the server refuses an incomplete acceptance.
	if regexp.MustCompile(`(?s)<button[^>]*id="btnAccept"[^>]*\bdisabled\b`).MatchString(body) {
		t.Error("the accept button must not be disabled in the markup")
	}
	// The two text areas sit in the same form, next to their own button.
	for _, name := range []string{"supplement_message", "refusal_reason"} {
		if !strings.Contains(body, `name="`+name+`"`) {
			t.Errorf("text area %s missing", name)
		}
	}
	if regexp.MustCompile(`<input[^>]*type="hidden"[^>]*name="action"|<input[^>]*name="action"[^>]*type="hidden"`).MatchString(body) {
		t.Error("a hidden action field can be rewritten by a script: the page must not have one")
	}
	if strings.Contains(body, `id="actionField"`) || strings.Contains(body, "data-set-action") {
		t.Error("the page must not carry an element that rewrites the action")
	}
}

// No template and no script may bring back a mechanism that rewrites the decision on a submit
// button (the delegated listeners read data-set-action, and a hidden field named action).
func TestNoScriptRewritesTheDecisionAction(t *testing.T) {
	for _, dir := range []string{"templates", "static"} {
		err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			if !strings.HasSuffix(path, ".html") && !strings.HasSuffix(path, ".js") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			s := string(b)
			for _, banned := range []string{"data-set-action", "actionField", "setAction("} {
				if strings.Contains(s, banned) {
					t.Errorf("%s contains %q", path, banned)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestOperatorDecision_Guard(t *testing.T) {
	router, repo, authSvc, _ := setupFullTestEnvironment(t)
	opToken, _, err := authSvc.Authenticate("operator_bob")
	if err != nil {
		t.Fatal(err)
	}
	cookie, csrf := getSessionAndCSRF(router, opToken)

	post := func(id string, form url.Values) *httptest.ResponseRecorder {
		form.Set("csrf_token", csrf)
		r := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/operator/requests/%s/decision", id), strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	cases := []struct {
		name string
		form url.Values
	}{
		{"no action", url.Values{}},
		{"unknown action", url.Values{"action": {"APPROVE"}}},
		{"acceptance with a refusal reason", url.Values{"action": {"ACCEPT"}, "refusal_reason": {"no"}}},
		{"acceptance with a request for documents", url.Values{"action": {"ACCEPT"}, "supplement_message": {"send the register extract"}}},
	}
	for i, c := range cases {
		id := fmt.Sprintf("req-decision-guard-%d", i)
		if err := repo.SaveRequest(decisionTestRequest(id)); err != nil {
			t.Fatal(err)
		}
		if w := post(id, c.form); w.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d, want 400", c.name, w.Code)
		} else if strings.HasPrefix(c.name, "acceptance") && !strings.Contains(w.Body.String(), "cannot carry") {
			// Refused for the text it carries, not for the review grid it lacks.
			t.Errorf("%s: refused for another reason: %s", c.name, w.Body.String())
		}
		stored, err := repo.GetRequest(id)
		if err != nil || stored == nil {
			t.Fatal(err)
		}
		if stored.Status != model.ReqStatusUnderReview || stored.Decision != nil || len(stored.Comments) != 0 {
			t.Errorf("%s: the request changed (status %s)", c.name, stored.Status)
		}
	}

	// The two other decisions go through with their own text, with no grid.
	if err := repo.SaveRequest(decisionTestRequest("req-decision-supp")); err != nil {
		t.Fatal(err)
	}
	if w := post("req-decision-supp", url.Values{"action": {"SUPPLEMENT"}, "supplement_message": {"send the register extract"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("document request: HTTP %d, want 303", w.Code)
	}
	if s, _ := repo.GetRequest("req-decision-supp"); s == nil || s.Status != model.ReqStatusNeedsSupplement {
		t.Errorf("document request: request not waiting for documents: %+v", s)
	}
	if err := repo.SaveRequest(decisionTestRequest("req-decision-refuse")); err != nil {
		t.Fatal(err)
	}
	if w := post("req-decision-refuse", url.Values{"action": {"REFUSE"}, "refusal_reason": {"the register shows another name"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("refusal: HTTP %d, want 303", w.Code)
	}
	if s, _ := repo.GetRequest("req-decision-refuse"); s == nil || s.Status != model.ReqStatusRefused {
		t.Errorf("refusal: request not refused: %+v", s)
	}
}
