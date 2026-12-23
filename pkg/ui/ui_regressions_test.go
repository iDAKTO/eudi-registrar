// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// Regression tests for defects of the UI: audit page with the file
// repository, expired certificates, cookies page, account status, separators
// per language, serial number wrapping and administrator access to the themes.

import (
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// setupRegressionRouter builds a test registrar (with the given theme) and its file repository.
func setupRegressionRouter(t *testing.T, theme string, opts ...func(*ui.UIHandler)) (http.Handler, map[string]string, *repository.FileRepository) {
	t.Helper()
	router, tokens, _, repo := setupI18nRouterWithRepo(t, theme, opts...)
	return router, tokens, repo
}

// Demonstration data (tests and screenshots): an audit log entry (without
// hash, file repository) and an expired, never revoked WRPAC of alice's
// organisation.
const (
	regressionWRP         = "FR-SIREN-000000018"
	expiredSerial         = "0e74e7a1e0a1b2c3d4e5f60718293a4b"
	regressionAuditAction = "TEST_AUDIT_EVENT"
)

func regressionFixture(t *testing.T, repo *repository.FileRepository) {
	t.Helper()
	now := time.Now().UTC()
	if err := repo.LogAudit(&model.AuditEntry{
		Timestamp: now, Actor: "admin", ActorRole: model.RoleAdmin,
		Action: regressionAuditAction, TargetType: "USER", TargetID: "alice", Result: "SUCCESS",
	}); err != nil {
		t.Fatal(err)
	}
	wrp, err := repo.GetWRP(regressionWRP)
	if err != nil {
		t.Fatal(err)
	}
	wrp.Certificates = append(wrp.Certificates, model.CertificateHistoryEntry{
		ID: expiredSerial, Type: "WRPAC", SerialHex: expiredSerial,
		IssuedAt: now.AddDate(-2, 0, 0), ExpiresAt: now.AddDate(-1, 0, 0), Status: "EXPIRED",
	})
	if err := repo.SaveWRP(wrp); err != nil {
		t.Fatal(err)
	}
}

// textOf returns the displayed text (tags removed, entities decoded, spaces collapsed).
var tagStrip = regexp.MustCompile(`<[^>]*>`)

func textOf(s string) string {
	return strings.Join(strings.Fields(html.UnescapeString(tagStrip.ReplaceAllString(s, " "))), " ")
}

// rowWith returns the <tr> row of the table that contains needle.
func rowWith(t *testing.T, body, needle string) string {
	t.Helper()
	i := strings.Index(body, needle)
	if i < 0 {
		t.Fatalf("%q missing from the page", needle)
	}
	start := strings.LastIndex(body[:i], "<tr")
	end := strings.Index(body[i:], "</tr>")
	if start < 0 || end < 0 {
		t.Fatalf("table row not found around %q", needle)
	}
	return body[start : i+end]
}

// 1. /admin/audit with the file repository: an entry without hash (empty
// PrevHash and CurrHash) must not make the template fail (slice out of range),
// which would give a 500.
func TestRegression_FileStorageAuditWithEntry(t *testing.T) {
	router, tok, repo := setupRegressionRouter(t, "idakto")
	regressionFixture(t, repo)
	for _, lang := range i18n.Codes() {
		rec := getPage(t, router, "/admin/audit?lang="+lang, tok["admin"], nil)
		if rec.Code != http.StatusOK {
			t.Errorf("[%s] /admin/audit: HTTP %d", lang, rec.Code)
			continue
		}
		row := rowWith(t, rec.Body.String(), regressionAuditAction)
		if want := i18n.T(lang, "admin.audit.hash_none"); !strings.Contains(textOf(row), want) {
			t.Errorf("[%s] entry without hash: %q expected in %q", lang, want, textOf(row))
		}
	}
}

// 2. WRP page of the operator: an expired certificate without a revocation
// date must not be shown as "Revoked".
func TestRegression_ExpiredCertificateShownAsExpired(t *testing.T) {
	router, tok, repo := setupRegressionRouter(t, "idakto")
	regressionFixture(t, repo)
	for _, lang := range i18n.Codes() {
		rec := getPage(t, router, "/operator/wrp/"+regressionWRP+"?lang="+lang, tok["claire"], nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("[%s] HTTP %d", lang, rec.Code)
		}
		row := textOf(rowWith(t, rec.Body.String(), expiredSerial))
		if want := i18n.T(lang, "common.cert_status_expired"); !strings.Contains(row, want) {
			t.Errorf("[%s] expired certificate: %q expected in %q", lang, want, row)
		}
		if bad := i18n.T(lang, "common.cert_status_revoked"); strings.Contains(row, bad) {
			t.Errorf("[%s] expired certificate shown as %q: %q", lang, bad, row)
		}
	}
}

// 3. Cookies page: 24 h session (not 8 h), one-hour CSRF cookie, cookies of the
// OIDC sign-in (durations from the configuration).
func TestRegression_CookiesPage(t *testing.T) {
	router, _, _ := setupRegressionRouter(t, "idakto")
	want := map[string][]string{
		"en": {"session_token", "24 hours", "csrf_token", "1 hour", "eudi_registrar_session", "8 hours at most; the session ends after 30 minutes of inactivity", "oidc_flow_", "10 minutes"},
		"fr": {"24 heures", "1 heure", "eudi_registrar_session", "8 heures au maximum ; la session prend fin après 30 minutes d'inactivité", "oidc_flow_"},
		"el": {"24 ώρες", "1 ώρα", "eudi_registrar_session", "Έως 8 ώρες· η συνεδρία λήγει μετά από 30 λεπτά αδράνειας", "oidc_flow_"},
	}
	for lang, ws := range want {
		rec := getPage(t, router, "/cookies?lang="+lang, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("[%s] HTTP %d", lang, rec.Code)
		}
		body := textOf(rec.Body.String())
		for _, w := range ws {
			if !strings.Contains(body, w) {
				t.Errorf("[%s] %q missing from the cookies page", lang, w)
			}
		}
		for _, bad := range []string{"8 hours)", "8 heures au maximum)", "έως 8 ώρες)"} {
			if strings.Contains(body, bad) {
				t.Errorf("[%s] old duration %q still shown", lang, bad)
			}
		}
	}
	// Durations set by the deployment (session.ttlMinutes, idleTimeoutMinutes).
	router, _, _ = setupRegressionRouter(t, "idakto", func(h *ui.UIHandler) { h.SetSessionDurations(90, 60) })
	body := textOf(getPage(t, router, "/cookies?lang=en", "", nil).Body.String())
	if w := "90 minutes at most; the session ends after 1 hour of inactivity"; !strings.Contains(body, w) {
		t.Errorf("configured durations: %q missing", w)
	}
}

// 4. Administration accounts: the label and the button follow the actual state
// of the account (active, invited, disabled; an empty status means active, as for
// authentication), in each language.
func TestRegression_AccountsShowActualStatus(t *testing.T) {
	router, tok, repo := setupRegressionRouter(t, "idakto")
	for _, u := range []*model.User{
		{ID: "usr-status-active", Username: "status-active", Email: "status-active@example.test", Role: model.RoleDeclarant, Status: model.UserStatusActive},
		{ID: "usr-status-invited", Username: "status-invited", Email: "status-invited@example.test", Role: model.RoleDeclarant, Status: model.UserStatusInvited},
		{ID: "usr-status-disabled", Username: "status-disabled", Email: "status-disabled@example.test", Role: model.RoleDeclarant, Status: model.UserStatusDisabled},
		{ID: "usr-status-empty", Username: "status-empty", Email: "status-empty@example.test", Role: model.RoleDeclarant},
	} {
		if err := repo.SaveUser(u); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct{ user, status, button string }{
		{"status-active@example.test", "active", "admin.accounts.deactivate_button"},
		{"status-invited@example.test", "invited", "admin.accounts.deactivate_button"},
		{"status-disabled@example.test", "disabled", "admin.accounts.reactivate_button"},
		{"status-empty@example.test", "active", "admin.accounts.deactivate_button"},
	}
	for _, lang := range i18n.Codes() {
		rec := getPage(t, router, "/admin/accounts?lang="+lang, tok["admin"], nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("[%s] HTTP %d", lang, rec.Code)
		}
		for _, c := range cases {
			row := textOf(rowWith(t, rec.Body.String(), c.user))
			if want := i18n.T(lang, "common.user_status."+c.status); !strings.Contains(row, want) {
				t.Errorf("[%s] %s: status %q expected in %q", lang, c.user, want, row)
			}
			for _, other := range []string{"active", "invited", "disabled"} {
				if other != c.status && strings.Contains(row, i18n.T(lang, "common.user_status."+other)) {
					t.Errorf("[%s] %s: status %q shown wrongly", lang, c.user, other)
				}
			}
			if want := i18n.T(lang, c.button); !strings.Contains(row, want) {
				t.Errorf("[%s] %s: button %q expected in %q", lang, c.user, want, row)
			}
		}
	}
}

// 5. Colon separators: no hard-coded French-style space; each language has its
// own typography (catalogue).
func TestRegression_SeparatorsByLanguage(t *testing.T) {
	router, tok, _ := setupRegressionRouter(t, "idakto")
	pages := []struct {
		path, token string
		want        map[string][]string
	}{
		{"/declarant", tok["alice"], map[string][]string{
			"en": {"URI: FR-SIREN-", "WRPAC: ", "WRPRC: "},
			"fr": {"URI : FR-SIREN-", "WRPAC : ", "WRPRC : "},
			"el": {"URI: FR-SIREN-", "WRPAC: ", "WRPRC: "},
		}},
		{"/declarant/new-request", tok["alice"], map[string][]string{
			"en": {"Step 1 of 5: "},
			"fr": {"Étape 1 sur 5 : "},
			"el": {"Βήμα 1 από 5: "},
		}},
		{"/wrp/FR-SIREN-000000018", "", map[string][]string{
			"en": {"SIREN: 000000018", "VAT: FR000000018"},
			"fr": {"SIREN : 000000018", "VAT : FR000000018"},
			"el": {"SIREN: 000000018", "VAT: FR000000018"},
		}},
	}
	frenchColon := regexp.MustCompile(`(URI|WRPAC|WRPRC|SIREN|VAT|ID|\d) :`)
	for _, p := range pages {
		for lang, ws := range p.want {
			rec := getPage(t, router, p.path+"?lang="+lang, p.token, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("[%s] %s: HTTP %d", lang, p.path, rec.Code)
			}
			body := textOf(scriptRe.ReplaceAllString(rec.Body.String(), ""))
			for _, w := range ws {
				if !strings.Contains(body, w) {
					t.Errorf("[%s] %s: %q missing", lang, p.path, w)
				}
			}
			if lang != "fr" {
				if m := frenchColon.FindAllString(body, 3); len(m) > 0 {
					t.Errorf("[%s] %s: French-style colon %v", lang, p.path, m)
				}
			}
		}
	}
}

// 6. Certificates page of the declarant: the serial number (hexadecimal, no
// space) can wrap instead of overflowing into the dates column.
func TestRegression_SerialNumberWraps(t *testing.T) {
	router, tok, repo := setupRegressionRouter(t, "idakto")
	wrp, err := repo.GetWRP("FR-SIREN-000000018")
	if err != nil {
		t.Fatal(err)
	}
	serial := ""
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" && c.SerialHex != "" {
			serial = c.SerialHex
		}
	}
	if serial == "" {
		t.Fatal("no valid WRPAC in the demonstration data")
	}
	body := getPage(t, router, "/declarant/certificates?wrp=FR-SIREN-000000018&lang=en", tok["alice"], nil).Body.String()
	re := regexp.MustCompile(`<code[^>]*>` + regexp.QuoteMeta(serial) + `</code>`)
	m := re.FindString(body)
	if m == "" {
		t.Fatalf("serial number %s missing from the page", serial)
	}
	if !strings.Contains(m, "overflow-wrap:anywhere") || !strings.Contains(m, "word-break:break-all") {
		t.Errorf("the serial number cannot wrap: %s", m)
	}
}

// 7. The public pages must not fail with a 500 for a signed-in administrator
// (view data without DebugEnabled, which the theme header reads for an
// administrator), and the declarant's domain-names page, which staff do not
// use, answers a 403 error page in every shipped theme, never a 500.
func TestRegression_AdminPagesInEveryTheme(t *testing.T) {
	pages := map[string]int{
		"/declarant/domains?wrp=FR-SIREN-000000018":                                http.StatusForbidden,
		"/declarant/domains?wrp=FR-SIREN-000000018&service_id=srv-acme-onboarding": http.StatusForbidden,
		"/services": http.StatusOK, "/services/FR-SIREN-000000018/srv-acme-onboarding": http.StatusOK,
		"/wrp/FR-SIREN-000000018": http.StatusOK,
		"/login":                  http.StatusOK,
	}
	for _, theme := range shippedThemes() {
		router, tok, _ := setupRegressionRouter(t, theme)
		for p, want := range pages {
			rec := getPage(t, router, p, tok["admin"], nil)
			if rec.Code != want {
				t.Errorf("[%s] %s (administrator): HTTP %d, want %d", theme, p, rec.Code, want)
			}
		}
	}
}
