// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// With the file repository, which neither chains nor verifies the audit log,
// the banner of /admin/audit must not announce "Audit chain intact and sealed
// (N records verified)".

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/repository"
)

func TestAuditBanner_FileStorage(t *testing.T) {
	router, tok, repo := setupRegressionRouter(t, "idakto")
	regressionFixture(t, repo) // one audit log entry, without hash
	entries, err := repo.ListAudit(repository.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range i18n.Codes() {
		rec := getPage(t, router, "/admin/audit?lang="+lang, tok["admin"], nil)
		if rec.Code != http.StatusOK {
			t.Errorf("[%s] /admin/audit: HTTP %d", lang, rec.Code)
			continue
		}
		page := textOf(rec.Body.String())
		// No announcement of an intact chain, whatever the number shown.
		for n := 0; n <= len(entries)+1; n++ {
			if bad := i18n.N(lang, "admin.audit.chain_valid", n); strings.Contains(page, bad) {
				t.Errorf("[%s] file repository: the banner announces %q", lang, bad)
			}
		}
		if bad := i18n.T(lang, "admin.audit.chain_check_note"); strings.Contains(page, bad) {
			t.Errorf("[%s] file repository: the banner announces a verification %q", lang, bad)
		}
		// Exact message: chain not available with file storage.
		for _, key := range []string{"admin.audit.chain_unavailable", "admin.audit.chain_unavailable_note"} {
			if !i18n.Has(key) {
				t.Errorf("key %s missing from the catalogue", key)
				continue
			}
			if want := i18n.T(lang, key); !strings.Contains(page, want) {
				t.Errorf("[%s] file repository: %q expected in the banner", lang, want)
			}
		}
	}
}

// The verify button is a POST with the CSRF token, for staff only; with file storage
// there is nothing to verify and no button.
func TestAuditVerify_RouteAndButton(t *testing.T) {
	e := setupGuardEnv(t, false)
	if body := e.do(http.MethodGet, "/admin/audit", "ada", nil).Body.String(); strings.Contains(body, "/admin/audit/verify") {
		t.Errorf("file storage: the page offers a verification that cannot run")
	}
	for user, want := range map[string]int{"ada": http.StatusSeeOther, "oscar": http.StatusSeeOther, "alice": http.StatusForbidden} {
		if rec := e.do(http.MethodPost, "/admin/audit/verify", user, nil); rec.Code != want {
			t.Errorf("POST /admin/audit/verify as %s: HTTP %d, want %d", user, rec.Code, want)
		}
	}
	if rec := e.do(http.MethodPost, "/admin/audit/verify", "ada", url.Values{"csrf_token": {""}}); rec.Code != http.StatusForbidden {
		t.Errorf("without the CSRF token: HTTP %d, want 403", rec.Code)
	}
}
