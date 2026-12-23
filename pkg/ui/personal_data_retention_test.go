// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// personalDataPages serves the personal-data page, in a language, from a handler whose retention
// periods are set (or left at the defaults when set is nil). The register is seeded once.
type personalDataPages struct {
	repo   *repository.FileRepository
	loader *crypto.CALoader
	issSvc *issuance.Service
	cfg    *config.Config
}

func newPersonalDataPages(t *testing.T) personalDataPages {
	t.Helper()
	repo, loader, issSvc, cfg, _ := seedTempDataDir(t)
	return personalDataPages{repo, loader, issSvc, cfg}
}

func (p personalDataPages) page(t *testing.T, lang string, set func(*ui.UIHandler)) string {
	t.Helper()
	repo, loader, issSvc, cfg := p.repo, p.loader, p.issSvc, p.cfg
	uiHandler, err := ui.NewUIHandler(repo, cfg.Server.PublicURL)
	if err != nil {
		t.Fatalf("NewUIHandler: %v", err)
	}
	uiHandler.SetAuthMode("mock")
	uiHandler.SetCALoader(loader)
	uiHandler.SetIssuanceService(issSvc)
	if set != nil {
		set(uiHandler)
	}
	authSvc := auth.NewService(repo, "test-secret-key-32b-at-least-!")
	uiHandler.SetAuthService(authSvc)
	router := api.NewRouter(api.NewAPIHandler(repo, nil, cfg.Server.PublicURL), authSvc, uiHandler)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/personal-data?lang="+lang, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /personal-data: HTTP %d", rec.Code)
	}
	return rec.Body.String()
}

// The retention lines of the personal-data page give the periods that the software applies, read
// from the same settings: the page cannot say 7 days while the key purge uses another period.
func TestPersonalDataPage_RetentionPeriodsAreTheSettings(t *testing.T) {
	def := config.DefaultConfig()
	pages := newPersonalDataPages(t)
	days := func(lang string, n int) string {
		switch {
		case n <= 0 && lang == "en":
			return "no time limit"
		case n <= 0 && lang == "fr":
			return "sans limite de durée"
		case n <= 0:
			return "χωρίς χρονικό όριο"
		case lang == "en":
			return fmt.Sprintf("%d days", n)
		case lang == "fr":
			return fmt.Sprintf("%d jours", n)
		}
		return fmt.Sprintf("%d ημέρες", n)
	}
	for _, lang := range []string{"en", "fr", "el"} {
		t.Run(lang+"/defaults", func(t *testing.T) {
			page := pages.page(t, lang, nil)
			for _, want := range []string{
				days(lang, def.Security.KeyRetentionDays),
				days(lang, def.SMTP.OutboxRetentionDays),
				days(lang, def.SMTP.OutboxUndeliveredRetentionDays),
			} {
				if !strings.Contains(page, want) {
					t.Errorf("the page does not say %q (the default of the setting)", want)
				}
			}
		})
		t.Run(lang+"/configured", func(t *testing.T) {
			page := pages.page(t, lang, func(h *ui.UIHandler) { h.SetRetention(3, 0, 11) })
			for _, want := range []string{days(lang, 3), days(lang, 0), days(lang, 11)} {
				if !strings.Contains(page, want) {
					t.Errorf("the page does not say %q (the value that was set)", want)
				}
			}
			for _, wrong := range []string{"12 months", "12 mois", "12 μήνες", "7 days", "7 jours", "7 ημέρες"} {
				if strings.Contains(page, wrong) {
					t.Errorf("the page says %q, which is not what the software does with these settings", wrong)
				}
			}
		})
	}
}

// The page says the audit log is never deleted and has no time limit; no part of the code deletes
// from it, so the sentence can be checked: the storage interface offers no way to remove or
// shorten the log, and the table refuses it.
func TestPersonalDataPage_AuditLogIsNeverDeleted(t *testing.T) {
	typ := reflect.TypeOf((*repository.Repository)(nil)).Elem()
	for i := 0; i < typ.NumMethod(); i++ {
		name := strings.ToLower(typ.Method(i).Name)
		if strings.Contains(name, "audit") {
			for _, verb := range []string{"delete", "purge", "prune", "remove", "expire", "truncate", "shorten"} {
				if strings.Contains(name, verb) {
					t.Errorf("the storage offers %s: the audit log is kept without limit", typ.Method(i).Name)
				}
			}
		}
	}
	schema, err := os.ReadFile("../db/migrations/00001_initial_schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(schema), "BEFORE UPDATE OR DELETE ON audit_log") {
		t.Error("the audit table does not refuse an update or a deletion")
	}
	pages := newPersonalDataPages(t)
	for _, lang := range []string{"en", "fr", "el"} {
		page := pages.page(t, lang, nil)
		for _, wrong := range []string{"12 months", "12 mois", "12 μήνες"} {
			if strings.Contains(page, wrong) {
				t.Errorf("[%s] the page gives a period for the audit log (%q), which the software does not apply", lang, wrong)
			}
		}
	}
}

// The server hands the page the periods of its configuration: the three settings that the key
// purge and the notice queue read.
func TestServerGivesThePersonalDataPageItsRetentionSettings(t *testing.T) {
	src, err := os.ReadFile("../../cmd/server/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "uiHandler.SetRetention(cfg.Security.KeyRetentionDays, cfg.SMTP.OutboxRetentionDays, cfg.SMTP.OutboxUndeliveredRetentionDays)") {
		t.Error("cmd/server/main.go does not give the UI handler the retention settings")
	}
}
