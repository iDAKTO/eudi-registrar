// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// Translation guards:
//   - the catalogue is complete in each language, with the same parameters and
//     tags as English and the maximum lengths respected;
//   - no visible text is hard-coded in the templates or in the handler
//     messages (apart from justified exceptions, pkg/i18n/lint/exceptions);
//   - every key cited by a template, a script or the Go code exists;
//   - language choice (?lang=, cookie, Accept-Language, English by default)
//     and selector; no raw key in the English, French and Greek pages.

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"eudi-registrar/pkg/api"
	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/i18n/lint"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// setupI18nRouter builds a test registrar (with demonstration data) and the
// session tokens of the accounts alice (declarant), claire (operator) and admin.
func setupI18nRouter(t *testing.T, theme string, opts ...func(*ui.UIHandler)) (http.Handler, map[string]string, string) {
	t.Helper()
	router, tokens, reqID, _ := setupI18nRouterWithRepo(t, theme, opts...)
	return router, tokens, reqID
}

// setupI18nRouterWithRepo is like setupI18nRouter, and also returns the (file)
// repository of the demonstration data, so that tests can complete it.
func setupI18nRouterWithRepo(t *testing.T, theme string, opts ...func(*ui.UIHandler)) (http.Handler, map[string]string, string, *repository.FileRepository) {
	t.Helper()
	repo, loader, issSvc, cfg, _ := seedTempDataDir(t)
	h, err := ui.NewUIHandler(repo, cfg.Server.PublicURL, theme)
	if err != nil {
		t.Fatal(err)
	}
	h.SetCALoader(loader)
	h.SetIssuanceService(issSvc)
	authSvc := auth.NewService(repo, "test-secret-key-32b-at-least-!")
	h.SetAuthService(authSvc)
	h.SetDebug(true, "test")
	for _, o := range opts {
		o(h)
	}
	tokens := map[string]string{}
	for _, u := range []string{"alice", "claire", "admin"} {
		tok, _, err := authSvc.Authenticate(u)
		if err != nil {
			t.Fatalf("session %s: %v", u, err)
		}
		tokens[u] = tok
	}
	reqID := ""
	if reqs, _, err := repo.ListRequests(repository.RequestFilter{Limit: 1}); err == nil && len(reqs) > 0 {
		reqID = reqs[0].RequestID
	}
	return api.NewRouter(api.NewAPIHandler(repo, nil, "http://localhost:8080"), authSvc, h), tokens, reqID, repo
}

func TestI18n_CatalogueComplete(t *testing.T) {
	probs := i18n.Default().Validate()
	for i, p := range probs {
		if i == 60 {
			t.Errorf("... and %d more problems", len(probs)-60)
			break
		}
		t.Error(p)
	}
	for _, l := range i18n.Codes() {
		if len(i18n.Default().Files(l)) == 0 {
			t.Errorf("language %s: no catalogue file", l)
		}
	}
}

// templateFiles returns the templates of pkg/ui/templates, as relative paths.
func templateFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir("templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".html") {
			rel, _ := filepath.Rel("templates", p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func handlerFiles(t *testing.T) []string {
	t.Helper()
	m, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range m {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

func TestI18n_NoHardCodedText(t *testing.T) {
	exc, err := lint.Exceptions()
	if err != nil {
		t.Fatal(err)
	}
	var all []lint.Finding
	names := ui.TemplateFuncNames()
	for _, f := range templateFiles(t) {
		src, err := os.ReadFile(filepath.Join("templates", f))
		if err != nil {
			t.Fatal(err)
		}
		found, err := lint.Template(f, string(src), names)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		all = append(all, found...)
	}
	for _, f := range handlerFiles(t) {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found, err := lint.GoFile("pkg/ui/"+f, src)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		all = append(all, found...)
	}
	kept, unused := lint.Filter(all, exc)
	for _, k := range kept {
		t.Errorf("hard-coded visible text: %s", k)
	}
	for _, u := range unused {
		t.Errorf("unused exception (remove it from pkg/i18n/lint/exceptions): %s %q", u.File, u.Text)
	}
	t.Logf("%d templates and %d Go files analysed, %d justified exceptions", len(templateFiles(t)), len(handlerFiles(t)), len(exc))
}

func TestI18n_KnownKeys(t *testing.T) {
	var uses []lint.KeyUse
	names := ui.TemplateFuncNames()
	for _, f := range templateFiles(t) {
		src, err := os.ReadFile(filepath.Join("templates", f))
		if err != nil {
			t.Fatal(err)
		}
		k, err := lint.TemplateKeys(f, string(src), names)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		uses = append(uses, k...)
	}
	goDirs := []string{".", "../notify"}
	for _, d := range goDirs {
		m, _ := filepath.Glob(filepath.Join(d, "*.go"))
		for _, f := range m {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			k, err := lint.GoKeys(f, src)
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			uses = append(uses, k...)
		}
	}
	for _, f := range []string{"static/idakto/app.js"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		uses = append(uses, lint.JSKeys(f, string(src))...)
	}
	if len(uses) == 0 {
		t.Fatal("no key found: the analysis is broken")
	}
	for _, u := range uses {
		if !i18n.Has(u.Key) {
			t.Errorf("%s:%d: key missing from the catalogue: %s", u.File, u.Line, u.Key)
		}
	}
	t.Logf("%d key citations checked", len(uses))
}

var (
	htmlLangRe = regexp.MustCompile(`<html lang="([a-z]+)"`)
	scriptRe   = regexp.MustCompile(`(?s)<script\b.*?</script>`)
	rawKeyRe   = regexp.MustCompile(`\b(common|theme|public|legal|declarant|newreq|operator|admin|server|notify)\.[a-z0-9_]+\.[A-Za-z0-9_.]+`)
)

func getPage(t *testing.T, router http.Handler, path, token string, header map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept", "text/html")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: "session_token", Value: token})
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func htmlLang(body string) string {
	if m := htmlLangRe.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

func TestI18n_LanguageChoice(t *testing.T) {
	router, _, _ := setupI18nRouter(t, "idakto")

	// English by default.
	if got := htmlLang(getPage(t, router, "/", "", nil).Body.String()); got != "en" {
		t.Errorf("default language: %q", got)
	}
	// ?lang=: page language and cookie set.
	rec := getPage(t, router, "/?lang=el", "", nil)
	if got := htmlLang(rec.Body.String()); got != "el" {
		t.Errorf("?lang=el: %q", got)
	}
	var cookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == ui.LangCookie {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value != "el" || cookie.Path != "/" || !cookie.HttpOnly {
		t.Fatalf("language cookie: %+v", cookie)
	}
	// The cookie keeps the language, without a parameter.
	if got := htmlLang(getPage(t, router, "/services", "", nil, &http.Cookie{Name: ui.LangCookie, Value: "fr"}).Body.String()); got != "fr" {
		t.Errorf("cookie fr: %q", got)
	}
	// The parameter wins over the cookie.
	if got := htmlLang(getPage(t, router, "/trust?lang=en", "", nil, &http.Cookie{Name: ui.LangCookie, Value: "fr"}).Body.String()); got != "en" {
		t.Errorf("?lang=en with fr cookie: %q", got)
	}
	// Accept-Language, without parameter or cookie.
	if got := htmlLang(getPage(t, router, "/", "", map[string]string{"Accept-Language": "de-DE,el;q=0.9,fr;q=0.8"}).Body.String()); got != "el" {
		t.Errorf("Accept-Language el: %q", got)
	}
	// Unknown language: English.
	if got := htmlLang(getPage(t, router, "/?lang=xx", "", map[string]string{"Accept-Language": "de"}).Body.String()); got != "en" {
		t.Errorf("unknown language: %q", got)
	}
	// EN / FR / ΕΛ selector, which keeps the other parameters of the page.
	body := getPage(t, router, "/services?q=acme&lang=fr", "", nil).Body.String()
	for _, want := range []string{`class="lang-switch"`, `>EN</a>`, `>ΕΛ</a>`, `aria-current="true">FR</span>`, `href="?q=acme&amp;lang=el"`} {
		if !strings.Contains(body, want) {
			t.Errorf("selector: %q missing", want)
		}
	}
	// The texts change with the language.
	en := getPage(t, router, "/?lang=en", "", nil).Body.String()
	fr := getPage(t, router, "/?lang=fr", "", nil).Body.String()
	el := getPage(t, router, "/?lang=el", "", nil).Body.String()
	for lang, b := range map[string]string{"en": en, "fr": fr, "el": el} {
		if !strings.Contains(b, i18n.T(lang, "theme.footer.legal_notice")) {
			t.Errorf("%s: footer not translated", lang)
		}
	}
}

// The main pages of the four areas render in the three languages without raw
// keys or errors.
func TestI18n_PagesWithoutRawKeys(t *testing.T) {
	router, tok, reqID := setupI18nRouter(t, "idakto")
	declarant, operator, admin := tok["alice"], tok["claire"], tok["admin"]
	pages := []struct{ path, token string }{
		{"/", ""}, {"/services", ""}, {"/services/FR-SIREN-000000018/srv-acme-onboarding", ""},
		{"/wrp/FR-SIREN-000000018", ""}, {"/trust", ""}, {"/registration-policy", ""}, {"/policies/general-access", ""},
		{"/login", ""}, {"/accessibility", ""}, {"/legal-notice", ""}, {"/personal-data", ""}, {"/cookies", ""},
		{"/declarant", declarant}, {"/declarant/new-request", declarant}, {"/declarant/certificates", declarant},
		{"/operator", operator}, {"/operator/surveillance", operator}, {"/operator/wrp/FR-SIREN-000000018", operator},
		{"/admin/accounts", admin}, {"/admin/oidc", admin}, {"/admin/audit", admin}, {"/admin/debug", admin},
	}
	if reqID != "" {
		pages = append(pages, struct{ path, token string }{"/declarant/requests/" + reqID, declarant},
			struct{ path, token string }{"/operator/requests/" + reqID, operator})
	}
	for _, lang := range i18n.Codes() {
		for _, p := range pages {
			sep := "?"
			if strings.Contains(p.path, "?") {
				sep = "&"
			}
			rec := getPage(t, router, p.path+sep+"lang="+lang, p.token, nil)
			if rec.Code != http.StatusOK {
				t.Errorf("[%s] %s: HTTP %d", lang, p.path, rec.Code)
				continue
			}
			body := rec.Body.String()
			if got := htmlLang(body); got != lang {
				t.Errorf("[%s] %s: lang attribute %q", lang, p.path, got)
			}
			if m := rawKeyRe.FindAllString(scriptRe.ReplaceAllString(body, ""), 5); len(m) > 0 {
				t.Errorf("[%s] %s: raw keys shown %v", lang, p.path, m)
			}
		}
	}
}
