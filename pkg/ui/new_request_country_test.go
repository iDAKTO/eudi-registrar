// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/ui"
)

// The registration form proposes the country of the deployment, and no identifier type until the
// declarant chooses one.
func TestNewRequestForm_DefaultsFollowTheDeployment(t *testing.T) {
	for _, tc := range []struct {
		country  string
		extra    bool // not in the fixed list of the form: offered as an extra option
		selected string
	}{
		{"DE", false, `value="DE" selected`},
		{"EL", false, `value="EL" selected`},
		{"PL", true, `value="PL" selected`},
	} {
		e := setupGuardEnv(t, false, func(h *ui.UIHandler) {
			d := config.DefaultDeployment()
			d.CountryCode = tc.country
			h.SetDeployment(d)
		})
		page := e.get("/declarant/new-request", "carol")
		sel := regexp.MustCompile(`(?s)<select[^>]*id="inp-country".*?</select>`).FindString(page)
		if sel == "" {
			t.Fatal("country list not found")
		}
		if got := len(regexp.MustCompile(`\sselected`).FindAllString(sel, -1)); got != 1 {
			t.Errorf("%s: %d countries selected, want 1", tc.country, got)
		}
		if !strings.Contains(sel, tc.selected) {
			t.Errorf("%s: the country of the deployment is not the selected one: %s", tc.country, sel)
		}
		if tc.extra && strings.Count(sel, `value="PL"`) != 1 {
			t.Errorf("%s: the extra option is missing or doubled", tc.country)
		}
		ids := regexp.MustCompile(`(?s)<select[^>]*id="inp-id-type".*?</select>`).FindString(page)
		if regexp.MustCompile(`value="SIREN"[^>]*selected`).MatchString(ids) {
			t.Errorf("%s: an identifier type is selected by default", tc.country)
		}
		if !regexp.MustCompile(`<option value="" selected disabled>`).MatchString(ids) {
			t.Errorf("%s: no placeholder in the identifier types", tc.country)
		}
	}
}
