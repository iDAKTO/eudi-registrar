// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"strings"
	"testing"
)

// A record may hold its status in another spelling than the one the software writes today (an
// older store, an import): "ACTIVE" or nothing for a registered organisation, lower case. The
// pages read it as the rest of the software does, so the operator keeps the life-cycle actions and
// the declarant is told of a suspension.
func TestPages_ReadTheStoredStatusAsTheRestOfTheSoftwareDoes(t *testing.T) {
	for _, c := range []struct {
		stored, action string
		suspended      bool
	}{
		{"REGISTERED", "SUSPEND", false},
		{"ACTIVE", "SUSPEND", false},
		{"", "SUSPEND", false},
		{" registered ", "SUSPEND", false},
		{"SUSPENDED", "RESUME", true},
		{"suspended", "RESUME", true},
	} {
		t.Run("stored as "+c.stored, func(t *testing.T) {
			e := newLifecycleEnv(t)
			wrp, err := e.repo.GetWRP(guardWRPA)
			if err != nil {
				t.Fatal(err)
			}
			wrp.Status = c.stored
			if err := e.repo.SaveWRP(wrp); err != nil {
				t.Fatal(err)
			}
			page := e.do(http.MethodGet, "/operator/wrp/"+guardWRPA, "oscar", nil).Body.String()
			if !strings.Contains(page, `<form id="lifecycleForm"`) {
				t.Fatal("the organisation page offers no life-cycle action")
			}
			if !strings.Contains(page, `<option value="`+c.action+`"`) {
				t.Errorf("the organisation page does not offer the action %s", c.action)
			}
			if other := map[string]string{"SUSPEND": "RESUME", "RESUME": "SUSPEND"}[c.action]; strings.Contains(page, `<option value="`+other+`"`) {
				t.Errorf("the organisation page offers the action %s", other)
			}
			certs := e.do(http.MethodGet, "/declarant/certificates?wrp="+guardWRPA, "alice", nil).Body.String()
			if got := strings.Contains(certs, "alert--danger") || strings.Contains(certs, "alert-danger"); got != c.suspended {
				t.Errorf("the certificates page of the declarant shows a suspension alert: %v, want %v", got, c.suspended)
			}
		})
	}
}

// The debug page of the administrator reads the stored status as the other pages do: the label is
// the one of the normalised status, a cancelled organisation (final) offers no change, and a value
// that is none of the known statuses is labelled as unknown.
func TestDebugPage_ReadsTheStoredStatusAsTheRestOfTheSoftwareDoes(t *testing.T) {
	for _, c := range []struct {
		stored, badge string
		final         bool
	}{
		{"ACTIVE", "Registered", false},
		{" suspended ", "Suspended", false},
		{"revoked", "Cancelled", true},
		{" CANCELLED ", "Cancelled", true},
		{"Canceled", "Unknown status", false},
	} {
		t.Run("stored as "+c.stored, func(t *testing.T) {
			e := newLifecycleEnv(t)
			wrp, err := e.repo.GetWRP(guardWRPA)
			if err != nil {
				t.Fatal(err)
			}
			wrp.Status = c.stored
			if err := e.repo.SaveWRP(wrp); err != nil {
				t.Fatal(err)
			}
			page := e.do(http.MethodGet, "/admin/debug", "ada", nil).Body.String()
			row := page[strings.Index(page, "<code>"+guardWRPA+"</code>"):]
			row = row[:strings.Index(row, "</tr>")]
			if !strings.Contains(row, ">"+c.badge+"</span>") {
				t.Errorf("the row of the organisation has no badge %q:\n%s", c.badge, row)
			}
			if final := !strings.Contains(row, `id="select-status-`); final != c.final {
				t.Errorf("the row offers no status change: %v, want %v", final, c.final)
			}
		})
	}
}
