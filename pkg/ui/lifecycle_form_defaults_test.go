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
)

// firstOptionOf returns the first <option> tag of the select with the given id.
func firstOptionOf(t *testing.T, page, selectID string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<select[^>]*id="` + selectID + `"[^>]*>\s*(?:\{\{.*?\}\})?\s*(<option[^>]*>)`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no select %s on the page", selectID)
	}
	return m[1]
}

// The life-cycle form has no default that decides: its two lists open on a blank option (a
// submission without a choice is refused by the server, with no script involved), and the
// server refuses an empty or unknown action or origin without changing anything.
func TestOperatorLifecycleForm_NoDefaultDecides(t *testing.T) {
	e := setupGuardEnv(t, false)
	check := func(label string) {
		page := e.do(http.MethodGet, "/operator/wrp/"+guardWRPA, "oscar", nil).Body.String()
		for _, id := range []string{"lifecycleAction", "lifecycleOrigin"} {
			first := firstOptionOf(t, page, id)
			if !strings.Contains(first, `value=""`) || strings.Contains(first, "selected") {
				t.Errorf("[%s] the first option of %s is %q, want a blank one", label, id, first)
			}
		}
	}
	check("registered")

	base := func() url.Values {
		return url.Values{"action": {"SUSPEND"}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"reason"}}
	}
	for name, mutate := range map[string]func(url.Values){
		"empty action":   func(f url.Values) { f.Set("action", "") },
		"no action":      func(f url.Values) { f.Del("action") },
		"unknown action": func(f url.Values) { f.Set("action", "DELETE") },
		"empty origin":   func(f url.Values) { f.Set("origin", "") },
		"unknown origin": func(f url.Values) { f.Set("origin", "ANYBODY") },
	} {
		f := base()
		mutate(f)
		if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", f); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d, want 400", name, rec.Code)
		}
		if got := e.wrp(guardWRPA).Status; model.CanonicalWRPStatus(got) != model.WRPStatusRegistered {
			t.Fatalf("%s changed the status to %s", name, got)
		}
	}
	// The complete form still works, and the suspended page also opens on blank choices.
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", base()); rec.Code != http.StatusSeeOther {
		t.Fatalf("complete form: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
	}
	check("suspended")
}
