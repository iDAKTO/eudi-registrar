// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/ui"
)

// legalPage serves a public page in a language, in a sign-in mode, from a handler that the test
// sets up (nil keeps the defaults).
func legalPage(t *testing.T, pages personalDataPages, mode, lang, path string, set func(*ui.UIHandler)) string {
	t.Helper()
	uiHandler, err := ui.NewUIHandler(pages.repo, pages.cfg.Server.PublicURL)
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	uiHandler.SetAuthMode(mode)
	uiHandler.SetCALoader(pages.loader)
	uiHandler.SetIssuanceService(pages.issSvc)
	if set != nil {
		set(uiHandler)
	}
	authSvc := auth.NewService(pages.repo, "test-secret-key-32b-at-least-!")
	uiHandler.SetAuthService(authSvc)
	router := api.NewRouter(api.NewAPIHandler(pages.repo, nil, pages.cfg.Server.PublicURL), authSvc, uiHandler)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path+"?lang="+lang, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: HTTP %d", path, rec.Code)
	}
	return rec.Body.String()
}

var legalLangs = []string{"en", "fr", "el"}

// The access-policy page does not promise a sanction that the registrar does not apply by itself:
// it says that a report is assessed and that an operator may decide. Every certificate points to
// this page, so the sentence is checked in the three languages.
func TestAccessPolicyPage_DoesNotPromiseAnImmediateSanction(t *testing.T) {
	pages := newPersonalDataPages(t)
	promises := map[string][]string{
		"en": {"immediate", "punishable"},
		"fr": {"immédiat", "sanctionné par"},
		"el": {"άμεση", "επισύρει"},
	}
	operator := map[string]string{"en": "operator", "fr": "opérateur", "el": "χειριστ"}
	for _, mode := range []string{"mock", "oidc"} {
		for _, lang := range legalLangs {
			t.Run(mode+"/"+lang, func(t *testing.T) {
				text := i18n.T(lang, "legal.access_policy.responsibility_text")
				for _, bad := range promises[lang] {
					if strings.Contains(strings.ToLower(text), bad) {
						t.Errorf("the responsibility text still says %q: %s", bad, text)
					}
				}
				if !strings.Contains(strings.ToLower(text), operator[lang]) {
					t.Errorf("the responsibility text does not say that an operator decides: %s", text)
				}
				page := legalPage(t, pages, mode, lang, "/policies/general-access", nil)
				for _, bad := range promises[lang] {
					if strings.Contains(strings.ToLower(page), bad) {
						t.Errorf("the page says %q", bad)
					}
				}
			})
		}
	}
}

// The page names the channel of the deployment to notify the registrar, and says so when the
// deployment has published none; it never shows an address that nobody configured.
func TestAccessPolicyPage_NamesTheReportContactOfTheDeployment(t *testing.T) {
	pages := newPersonalDataPages(t)
	for _, mode := range []string{"mock", "oidc"} {
		for _, lang := range legalLangs {
			t.Run(mode+"/"+lang, func(t *testing.T) {
				page := legalPage(t, pages, mode, lang, "/policies/general-access", func(h *ui.UIHandler) {
					h.SetDeployment(config.DeploymentConfig{ReportContact: "reports@office.example.net"})
				})
				if !strings.Contains(page, "reports@office.example.net") {
					t.Error("the page does not show the contact that the deployment set")
				}
				if strings.Contains(page, html.EscapeString(i18n.T(lang, "legal.access_policy.reporting_no_contact"))) {
					t.Error("the page says that no contact is published although one is set")
				}
				page = legalPage(t, pages, mode, lang, "/policies/general-access", nil)
				if !strings.Contains(page, html.EscapeString(i18n.T(lang, "legal.access_policy.reporting_no_contact"))) {
					t.Error("without a setting the page does not say that the operator published no contact")
				}
				if strings.Contains(page, "reports@") || strings.Contains(page, "contact@example.org") {
					t.Error("the page shows an address that nobody configured")
				}
			})
		}
	}
}

// The contact for the rights of the persons concerned is a setting, not a text of the template.
func TestPersonalDataPage_RightsContactIsASetting(t *testing.T) {
	pages := newPersonalDataPages(t)
	for _, mode := range []string{"mock", "oidc"} {
		for _, lang := range legalLangs {
			t.Run(mode+"/"+lang, func(t *testing.T) {
				page := legalPage(t, pages, mode, lang, "/personal-data", func(h *ui.UIHandler) {
					h.SetDeployment(config.DeploymentConfig{RightsContact: "privacy@office.example.net"})
				})
				if !strings.Contains(page, "privacy@office.example.net") {
					t.Error("the page does not show the contact that the deployment set")
				}
				if strings.Contains(page, "dpo@example.org") {
					t.Error("the page shows the address of the template")
				}
				page = legalPage(t, pages, mode, lang, "/personal-data", nil)
				if strings.Contains(page, "dpo@example.org") || strings.Contains(page, "privacy@") {
					t.Error("without a setting the page shows an address")
				}
				if !strings.Contains(page, html.EscapeString(i18n.T(lang, "legal.privacy.rights_no_contact"))) {
					t.Error("without a setting the page does not say that the operator published no contact")
				}
			})
		}
	}
}

// The page lists the accounts, the sessions and the uploaded mandates, with the periods that the
// software applies: the session durations come from the settings, and nothing is said to be
// deleted that the software keeps.
func TestPersonalDataPage_ListsAccountsSessionsAndMandates(t *testing.T) {
	pages := newPersonalDataPages(t)
	for _, mode := range []string{"mock", "oidc"} {
		for _, lang := range legalLangs {
			t.Run(mode+"/"+lang, func(t *testing.T) {
				page := legalPage(t, pages, mode, lang, "/personal-data", func(h *ui.UIHandler) {
					h.SetSessionDurations(120, 15)
				})
				for _, key := range []string{"legal.privacy.retention_accounts", "legal.privacy.retention_mandates"} {
					if !strings.Contains(page, i18n.T(lang, key)) {
						t.Errorf("the page does not carry %s", key)
					}
				}
				sessions := i18n.T(lang, "legal.privacy.retention_sessions", ui.DurationLabel(lang, 120), ui.DurationLabel(lang, 15))
				if !strings.Contains(page, sessions) {
					t.Errorf("the page does not carry the sessions line with the configured durations: %s", sessions)
				}
				accounts := strings.ToLower(i18n.T(lang, "legal.privacy.retention_accounts"))
				words := map[string][]string{
					"en": {"name", "e-mail address", "identity provider", "never deletes"},
					"fr": {"nom", "adresse", "fournisseur d'identité", "ne supprime jamais"},
					"el": {"όνομα", "διεύθυνση", "πάροχος ταυτότητας", "δεν διαγράφει ποτέ"},
				}
				for _, w := range words[lang] {
					if !strings.Contains(accounts, w) {
						t.Errorf("the accounts line does not say %q: %s", w, accounts)
					}
				}
			})
		}
	}
}

// The legal notice names the licence of the software as the README does, does not call the
// software open source, and points to the notices that ship with it.
func TestLegalNotice_NamesTheLicenceAndTheThirdPartyNotices(t *testing.T) {
	pages := newPersonalDataPages(t)
	headings := map[string][]string{
		"en": {"open-source", "open source"},
		"fr": {"libres", "open source"},
		"el": {"ανοικτού κώδικα"},
	}
	for _, mode := range []string{"mock", "oidc"} {
		for _, lang := range legalLangs {
			t.Run(mode+"/"+lang, func(t *testing.T) {
				heading := strings.ToLower(i18n.T(lang, "legal.notice.ip_heading"))
				for _, bad := range headings[lang] {
					if strings.Contains(heading, bad) {
						t.Errorf("the heading %q still speaks of open source", heading)
					}
				}
				page := legalPage(t, pages, mode, lang, "/legal-notice", nil)
				for _, want := range []string{"EUFL-1.0-EUPL-1.2", "THIRD-PARTY-NOTICES.md"} {
					if !strings.Contains(page, want) {
						t.Errorf("the page does not name %s", want)
					}
				}
			})
		}
	}
	// The notices that the page points to ship with the software.
	if _, err := os.Stat("../../THIRD-PARTY-NOTICES.md"); err != nil {
		t.Errorf("the file that the legal notice names is not in the repository: %v", err)
	}
	docker, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(docker), "THIRD-PARTY-NOTICES.md") {
		t.Error("the container image does not carry the third-party notices")
	}
}
