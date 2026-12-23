// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
)

// What a browser shows is checked in a browser (see the scripts of the lot); what can be seen in
// the markup, the style sheet and the scripts is checked here.

// ---------------------------------------------------------------------------
// A form that changes something is sent once
// ---------------------------------------------------------------------------

// singleSubmitExceptions lists the POST forms of the templates that do not carry data-single-submit,
// by a fragment of their opening tag, with the reason. Every other form that is sent with POST must
// carry it: a double click would send it twice, and the second answer is an error page.
var singleSubmitExceptions = map[string]string{
	`action="/login`:                  "sign-in choice: nothing is changed, the answer is a redirect",
	`action="/logout`:                 "sign-out: sending it twice ends nothing more",
	`action="/admin/audit/export"`:    "answers with a file: the page stays, so the button must not stay disabled",
	`action="/admin/audit/verify"`:    "read-only check of the audit chain",
	`action="/declarant/new-request"`: "registration form: has its own handling of the submit button (script, upload limits)",
	`download-key`:                    "answers with a file: has its own script, which disables the button for a while",
}

func TestStateChangingForms_CarryTheSingleSubmitGuard(t *testing.T) {
	formTag := regexp.MustCompile(`(?is)<form\b[^>]*>`)
	post := regexp.MustCompile(`(?i)method="post"`)
	checked := 0
	err := filepath.Walk("templates", func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		for _, tag := range formTag.FindAllString(string(b), -1) {
			if !post.MatchString(tag) {
				continue
			}
			excused := false
			for fragment := range singleSubmitExceptions {
				if strings.Contains(tag, fragment) {
					excused = true
				}
			}
			if excused {
				continue
			}
			checked++
			if !strings.Contains(tag, "data-single-submit") {
				t.Errorf("%s: a form that changes something has no data-single-submit: %s", path, tag)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 15 {
		t.Fatalf("only %d forms were looked at: the templates were not read", checked)
	}
}

// The script that applies the guard ignores a submission that another handler refused (a form
// that fails its own check must not stay locked).
func TestSingleSubmitScript_IgnoresARefusedSubmission(t *testing.T) {
	js := readStatic(t, "idakto/app.js")
	i := strings.Index(js, "form.hasAttribute('data-single-submit')")
	if i < 0 {
		t.Fatal("app.js does not apply data-single-submit")
	}
	if !strings.Contains(js[i:i+200], "defaultPrevented") {
		t.Error("app.js locks a form whose submission another handler already refused")
	}
}

// An action that is refused on an organisation leads back to the organisation, not only to the
// portal: the second answer of a double click is such a refusal.
func TestRefusedOrganisationAction_LeadsBackToTheOrganisation(t *testing.T) {
	e := newLifecycleEnv(t)
	if rec := e.operatorLifecycle(guardWRPA, "SUSPEND"); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspend: HTTP %d", rec.Code)
	}
	rec := e.doAccept(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", lifecycleForm("SUSPEND"), browserAccept)
	if rec.Code != http.StatusConflict {
		t.Fatalf("second suspension: HTTP %d, want 409", rec.Code)
	}
	back := regexp.MustCompile(`<a id="error-back-request" href="([^"]*)"`).FindStringSubmatch(rec.Body.String())
	if back == nil || !strings.HasPrefix(back[1], "/operator/wrp/"+guardWRPA) {
		t.Errorf("the error page of a refused life-cycle action has no way back to the organisation: %.600s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), i18n.T("en", "public.error.back_to_organisation")) {
		t.Error("the way back is not named as the organisation")
	}
	// The same for the certificate forms of the page.
	rec = e.doAccept(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "oscar", url.Values{"cert_id": {"no-such"}, "reason": {"x"}}, browserAccept)
	if rec.Code < 400 || !strings.Contains(rec.Body.String(), `id="error-back-request" href="/operator/wrp/`+guardWRPA) {
		t.Errorf("a refused lift (HTTP %d) does not lead back to the organisation", rec.Code)
	}
	// A declarant's own refused action leads back to the page of the organisation of the declarant.
	rec = e.doAccept(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "alice", nil, browserAccept)
	if rec.Code == http.StatusSeeOther {
		rec = e.doAccept(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "alice", nil, browserAccept)
	}
	if rec.Code >= 400 && !strings.Contains(rec.Body.String(), `id="error-back-request" href="/declarant/certificates?wrp=`+guardWRPA) {
		t.Errorf("a refused declarant action (HTTP %d) does not lead back to the organisation: %.400s", rec.Code, rec.Body.String())
	}
}

// ---------------------------------------------------------------------------
// Pages without scripts
// ---------------------------------------------------------------------------

// Without scripts the operator can accept: the button is enabled in the markup (the script
// disables it while the grid is incomplete), and the server refuses an incomplete acceptance.
func TestReviewPage_AcceptButtonIsEnabledInTheMarkup(t *testing.T) {
	e := setupGuardEnv(t, false)
	req := e.seedRequest("req-noscript-1", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	page := e.do(http.MethodGet, "/operator/requests/"+req.RequestID, "oscar", nil).Body.String()
	accept := regexpFirst(t, `<button type="submit" id="btnAccept"[^>]*>`, page)
	if regexp.MustCompile(`\sdisabled[\s>]`).MatchString(accept) {
		t.Errorf("the accept button is disabled in the markup: an operator without scripts cannot decide: %s", accept)
	}
	js := readStatic(t, "js/operator-review.js")
	if !strings.Contains(js, "btnAccept.disabled = true") || strings.Contains(js, "does not depend on this script") {
		t.Error("operator-review.js must disable the button itself, and must not say that nothing depends on it")
	}
	// The incomplete acceptance is refused by the server, whatever the page did.
	rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/decision", "oscar", url.Values{"action": {"ACCEPT"}})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("an acceptance with no box ticked: HTTP %d, want 400", rec.Code)
	}
	if got := e.storedRequest(req.RequestID); got.Status != model.ReqStatusUnderReview {
		t.Errorf("the refused acceptance changed the request: %s", got.Status)
	}
}

// The registration form shows its first step only without scripts: it says that scripts are
// needed, in the three languages.
func TestRegistrationForm_SaysThatScriptsAreNeeded(t *testing.T) {
	e := setupGuardEnv(t, false)
	seen := map[string]bool{}
	for _, lang := range []string{"en", "fr", "el"} {
		page := e.do(http.MethodGet, "/declarant/new-request?lang="+lang, "carol", nil).Body.String()
		want := i18n.T(lang, "newreq.noscript")
		if want == "" || want == "newreq.noscript" {
			t.Errorf("%s: no catalogue text newreq.noscript", lang)
			continue
		}
		block := regexp.MustCompile(`(?s)<noscript>(.*?)</noscript>`).FindAllStringSubmatch(page, -1)
		found := false
		for _, b := range block {
			if strings.Contains(b[1], html.EscapeString(want)) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: the registration form has no <noscript> message %q", lang, want)
		}
		seen[want] = true
	}
	if len(seen) != 3 {
		t.Errorf("the message is not translated: %v", seen)
	}
}

// ---------------------------------------------------------------------------
// Style sheet
// ---------------------------------------------------------------------------

// Declared and typed text (a purpose, a reason, a name) wraps wherever it must instead of widening
// the page: one rule on the content container, inherited by every card, table and list.
func TestStyleSheet_LongTextWraps(t *testing.T) {
	css := readStatic(t, "idakto/idakto.css")
	rule := regexp.MustCompile(`(?s)(?:^|\})\s*([^{}]*\bmain\b[^{}]*)\{([^}]*)\}`)
	ok := false
	for _, m := range rule.FindAllStringSubmatch(css, -1) {
		if regexp.MustCompile(`overflow-wrap:\s*(anywhere|break-word)`).MatchString(m[2]) {
			ok = true
		}
	}
	if !ok {
		t.Error("no rule of the style sheet on the content container (main) breaks long words")
	}
}

// A header cell keeps its words whole. With "overflow-wrap: anywhere" a cell may shrink below its
// longest word, and next to a long value the label column of a two-column table was squeezed to a
// few characters, each label cut in the middle of its words.
func TestStyleSheet_HeaderCellsKeepTheirWordsWhole(t *testing.T) {
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(readStatic(t, "idakto/idakto.css"), "")
	rule := regexp.MustCompile(`(?s)(?:^|\})\s*([^{}]+)\{([^}]*)\}`)
	header := regexp.MustCompile(`(^|[\s>+~])th\b`)
	for _, m := range rule.FindAllStringSubmatch(css, -1) {
		if !regexp.MustCompile(`overflow-wrap:\s*anywhere|word-break:\s*break-all`).MatchString(m[2]) {
			continue
		}
		for _, sel := range strings.Split(m[1], ",") {
			if sel = strings.TrimSpace(sel); header.MatchString(sel) {
				t.Errorf("the rule %q lets a header cell be cut inside a word", sel)
			}
		}
	}
}

// On a narrow screen the columns of a page stack: two columns of a phone are 150 pixels each.
func TestStyleSheet_ColumnsStackOnNarrowScreens(t *testing.T) {
	css := readStatic(t, "idakto/idakto.css")
	i := strings.Index(css, "@media (max-width:")
	found := false
	for i >= 0 && i < len(css) {
		end := strings.Index(css[i:], "\n}\n")
		if end < 0 {
			break
		}
		block := css[i : i+end]
		if strings.Contains(block, ".col-md-6") && strings.Contains(block, "width: 100%") {
			found = true
		}
		next := strings.Index(css[i+end:], "@media (max-width:")
		if next < 0 {
			break
		}
		i += end + next
	}
	if !found {
		t.Error("no media rule makes the .col-md-* columns full width on a narrow screen")
	}
}

// A box of the content never keeps a long unbroken word at its full length: a fieldset and the text
// next to a checkbox (a flex item) have a minimum width that is the width of their longest word
// unless the style sheet says otherwise, and one such box made a page thousands of pixels wide.
func TestStyleSheet_BoxesOfTheContentMayShrink(t *testing.T) {
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(readStatic(t, "idakto/idakto.css"), "")
	rule := regexp.MustCompile(`(?s)([^{}]+)\{([^}]*)\}`)
	shrinks := func(selector string) bool {
		for _, m := range rule.FindAllStringSubmatch(css, -1) {
			if !regexp.MustCompile(`min-(width|inline-size):\s*0\s*(;|$)`).MatchString(m[2]) {
				continue
			}
			// The whole selector list first (a :is(a, b) holds commas), then each selector.
			sels := append([]string{strings.TrimSpace(m[1])}, strings.Split(m[1], ",")...)
			for _, sel := range sels {
				if regexp.MustCompile(selector).MatchString(strings.TrimSpace(sel)) {
					return true
				}
			}
		}
		return false
	}
	// Every fieldset of the content (the selector must not be tied to a class or an identifier).
	if !shrinks(`^(main\s+)?fieldset$`) {
		t.Error("no rule of the style sheet gives every fieldset a minimum width of 0")
	}
	// The blocks of text of a row laid out with display:flex (a domain next to its status, a title next
	// to a button; not a badge, which keeps its words whole): the rule is on the attribute of the inline
	// style, for every such row of the content.
	if !shrinks(`display:\s?flex"\]\s*>\s*:is\(div,\s*p\)`) {
		t.Error("no rule of the style sheet lets the blocks of text of a display:flex row shrink")
	}
	// The text of a label that holds a checkbox.
	if !shrinks(`^(main\s+)?label\s*>\s*span$`) {
		t.Error("no rule of the style sheet lets the text of a label shrink (min-width: 0 on label > span)")
	}
	// The path of a claim of the registration form wraps inside its column.
	js := readStatic(t, "js/new-request.js")
	if !strings.Contains(js, "claim-text") {
		t.Fatal("the claims list of new-request.js does not give the text of a claim its class")
	}
	// The header of an attestation card (title and remove button) wraps on a narrow screen.
	if !strings.Contains(js, "header.style.flexWrap = 'wrap'") {
		t.Error("the header of an attestation card of new-request.js does not wrap: its remove button leaves a 320 pixel screen")
	}
	if !shrinks(`^(main\s+)?\.claim-text$`) {
		t.Error("the text of a claim (.claim-text) may not shrink below the width of its path")
	}
	wraps := false
	for _, m := range rule.FindAllStringSubmatch(css, -1) {
		if strings.Contains(m[1], ".claim-text") && regexp.MustCompile(`overflow-wrap:\s*anywhere`).MatchString(m[2]) {
			wraps = true
		}
	}
	if !wraps {
		t.Error("the path of a claim (.claim-text) does not wrap anywhere")
	}
}

// A legal name with an unbroken word of thirty characters or more must not widen the page: the
// items of the breadcrumb and a heading next to a badge may shrink below the width of their longest
// word and break it, and a cell of a table is capped so that one long value does not take the width
// of the others.
func TestStyleSheet_LongNameInBreadcrumbHeadingAndTableCell(t *testing.T) {
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(readStatic(t, "idakto/idakto.css"), "")
	rule := regexp.MustCompile(`(?s)([^{}]+)\{([^}]*)\}`)
	has := func(selector, property string) bool {
		for _, m := range rule.FindAllStringSubmatch(css, -1) {
			if !regexp.MustCompile(property).MatchString(m[2]) {
				continue
			}
			for _, sel := range strings.Split(m[1], ",") {
				if regexp.MustCompile(selector).MatchString(strings.TrimSpace(sel)) {
					return true
				}
			}
		}
		return false
	}
	if !has(`^\.breadcrumb\s+li$`, `min-width:\s*0\s*(;|$)`) || !has(`^\.breadcrumb\s+li$`, `overflow-wrap:\s*anywhere`) {
		t.Error("the items of the breadcrumb (.breadcrumb li) may not shrink and break a long word")
	}
	if !has(`h3\s*$`, `min-width:\s*0\s*(;|$)`) {
		t.Error("a heading in a row laid out with display:flex (a name next to its badge) may not shrink below its longest word")
	}
	if !has(`\.table\s+td$`, `max-width:\s*\d+(\.\d+)?(em|ch|rem)`) {
		t.Error("a cell of a table has no maximum width: one long name takes the width of the other columns")
	}
}

// The text of the dialogs ends a name with the punctuation of the name: a name that ends with a
// full stop (a company form) is not followed by a second one.
func TestDialogs_NameEndingWithAFullStopIsNotDoubled(t *testing.T) {
	for _, lang := range []string{"en", "fr", "el"} {
		for _, key := range []string{"operator.wrp.confirm_target", "operator.wrp.confirm_cert_target"} {
			var text string
			if key == "operator.wrp.confirm_target" {
				text = i18n.T(lang, key, "Acme Bank & Trust S.A.")
			} else {
				text = i18n.T(lang, key, "Acme Bank & Trust S.A.", "WRPRC", "ouverture-compte.")
			}
			if strings.Contains(text, "..") || strings.Contains(text, ". .") {
				t.Errorf("%s (%s) doubles the full stop of a name: %q", key, lang, text)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Dialogs name their target
// ---------------------------------------------------------------------------

func TestOrganisationPage_DialogsNameTheirTarget(t *testing.T) {
	e := newLifecycleEnv(t)
	first, withdrawn := e.withdrawFirstUse()
	name := e.wrp(guardWRPA).LegalName
	page := e.do(http.MethodGet, "/operator/wrp/"+guardWRPA, "oscar", nil).Body.String()

	confirms := func(expr string) []string {
		var out []string
		for _, m := range regexp.MustCompile(expr).FindAllStringSubmatch(page, -1) {
			out = append(out, html.UnescapeString(m[1]))
		}
		return out
	}
	// Suspension and cancellation: the form and each option.
	life := confirms(`<(?:form id="lifecycleForm"|option value="(?:SUSPEND|CANCEL|RESUME)")[^>]*data-confirm="([^"]*)"`)
	if len(life) < 3 {
		t.Fatalf("found %d life-cycle dialogs, want the form and its options", len(life))
	}
	for _, c := range life {
		if !strings.Contains(c, name) {
			t.Errorf("a life-cycle dialog does not name the organisation %q: %q", name, c)
		}
	}
	// Revocation and lift: the organisation and the certificate (type, use).
	revokes := confirms(`<form action="/operator/wrp/[^"]*/revoke-cert"[^>]*data-confirm="([^"]*)"`)
	lifts := confirms(`<form action="/operator/wrp/[^"]*/lift-hold"[^>]*data-confirm="([^"]*)"`)
	if len(revokes) == 0 || len(lifts) == 0 {
		t.Fatalf("found %d revocation and %d lift dialogs", len(revokes), len(lifts))
	}
	for _, c := range append(revokes, lifts...) {
		if !strings.Contains(c, name) {
			t.Errorf("a certificate dialog does not name the organisation %q: %q", name, c)
		}
	}
	liftDialog := lifts[0]
	if !strings.Contains(liftDialog, "WRPRC") || !strings.Contains(liftDialog, first.IntendedUseID) {
		t.Errorf("the lift dialog does not name the certificate (type and use %q): %q", first.IntendedUseID, liftDialog)
	}
	foundType := false
	for _, c := range revokes {
		if strings.Contains(c, "WRPAC") || strings.Contains(c, "WRPRC") {
			foundType = true
		}
	}
	if !foundType {
		t.Errorf("no revocation dialog names the type of its certificate: %q", revokes)
	}
	_ = withdrawn
}

// ---------------------------------------------------------------------------
// The life-cycle form set back to blank
// ---------------------------------------------------------------------------

// The impact text and the confirmation of the form follow the action selected; with the blank
// choice the impact box is empty and there is no confirmation, not those of the previous action. The
// script is run on a minimal page model (skipped when node is not installed).
func TestLifecycleScript_BlankChoiceClearsThePreviousAction(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	script := `
const fs = require('fs');
const src = fs.readFileSync(process.argv[1], 'utf8');
const attrs = {'data-confirm': 'previous'};
const el = (extra) => Object.assign({style: {}, value: '', required: false, innerText: '', getAttribute(n){return this.attrs && n in this.attrs ? this.attrs[n] : null}, attrs: {}, setAttribute(n,v){this.attrs[n]=v}, removeAttribute(n){delete this.attrs[n]}, addEventListener(){}}, extra);
const form = el({attrs});
const impact = el({innerText: 'default text'});
const select = el({value: '', options: [{getAttribute: () => null}, {getAttribute: () => 'cancel text'}], selectedIndex: 0,
  attrs: {'data-active-wrpacs': '1', 'data-active-wrprcs': '1'}});
const byId = {lifecycleForm: form, impactText: impact, lifecycleAction: select, lifecycleOrigin: el({value: ''}), propBox: el(), controlBodyBox: el(), requestRefBox: el(), 'inp-request-ref': el()};
global.document = {getElementById: (id) => byId[id] || null};
global.I18N = {t: (k) => 'text of ' + k};
eval(src + '; global.updateImpactSummary = updateImpactSummary;');
select.value = 'CANCEL'; select.selectedIndex = 1; updateImpactSummary();
if (form.getAttribute('data-confirm') !== 'cancel text') { console.log('CANCEL: confirmation ' + form.getAttribute('data-confirm')); process.exit(2); }
select.value = ''; select.selectedIndex = 0; updateImpactSummary();
const c = form.getAttribute('data-confirm');
if (c) { console.log('blank choice keeps the confirmation: ' + c); process.exit(3); }
if (impact.innerText !== '') { console.log('blank choice keeps the impact text: ' + impact.innerText); process.exit(4); }
`
	out, err := exec.Command(node, "-e", script, filepath.Join("static", "js", "operator-wrp.js")).CombinedOutput()
	if err != nil {
		t.Errorf("%v: %s", err, out)
	}
}

// ---------------------------------------------------------------------------
// Mobile menu, skip link, navigation
// ---------------------------------------------------------------------------

func TestMobileMenu_EscapeClosesIt(t *testing.T) {
	js := readStatic(t, "idakto/app.js")
	i := strings.Index(js, "'Escape'")
	if i < 0 {
		t.Fatal("app.js has no handler for the Escape key")
	}
	if !strings.Contains(js[i:min(len(js), i+600)], "idk-mobile-menu") {
		t.Error("the Escape handler of app.js does not close the mobile menu")
	}
}

func TestPages_OfferASkipLinkToTheContent(t *testing.T) {
	e := setupGuardEnv(t, false)
	for _, c := range []struct{ name, path, user string }{
		{"public", "/", ""},
		{"declarant", "/declarant", "alice"},
		{"operator", "/operator", "oscar"},
	} {
		page := e.do(http.MethodGet, c.path, c.user, nil).Body.String()
		link := regexp.MustCompile(`<a[^>]*class="idk-skip-link"[^>]*href="#contenu"|<a[^>]*href="#contenu"[^>]*class="idk-skip-link"`)
		if !link.MatchString(page) {
			t.Errorf("%s: no skip link to the content", c.name)
		}
		if !strings.Contains(page, `id="contenu"`) {
			t.Errorf("%s: the target of the skip link does not exist", c.name)
		}
	}
	// It is the first thing a keyboard reaches.
	page := e.do(http.MethodGet, "/", "", nil).Body.String()
	body := page[strings.Index(page, "<body"):]
	if i, j := strings.Index(body, "idk-skip-link"), strings.Index(body, "<a "); i < 0 || j < 0 || i > j+200 {
		t.Error("the skip link is not the first link of the page")
	}
	if !strings.Contains(readStatic(t, "idakto/idakto.css"), ".idk-skip-link") {
		t.Error("the style sheet does not style the skip link")
	}
}

func TestSidebar_HighlightsTheAuditTrailOnItsPage(t *testing.T) {
	e := setupGuardEnv(t, false)
	page := e.do(http.MethodGet, "/admin/audit", "ada", nil).Body.String()
	sidebar := regexpFirst(t, `(?s)<nav class="idk-sidebar__nav">.*?</nav>`, page)
	for _, l := range regexp.MustCompile(`<a class="idk-sidebar__link ?(active)?" href="([^"?]*)`).FindAllStringSubmatch(sidebar, -1) {
		if l[1] == "active" && l[2] != "/admin/audit" {
			t.Errorf("on the audit page the sidebar highlights %s", l[2])
		}
		if l[2] == "/admin/audit" && l[1] != "active" {
			t.Error("on the audit page the sidebar does not highlight the audit trail")
		}
	}
}

// ---------------------------------------------------------------------------
// Audit export
// ---------------------------------------------------------------------------

func TestAuditExport_EmptyJSONIsAnEmptyList(t *testing.T) {
	e := setupGuardEnv(t, false)
	rec := e.do(http.MethodPost, "/admin/audit/export", "ada", url.Values{"format": {"json"}, "action": {"NO_SUCH_ACTION"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d", rec.Code)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != "[]" {
		t.Errorf("an export with no row is %q, want []", got)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Errorf("the file is not a JSON list: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Sign-in lands on the portal of the role
// ---------------------------------------------------------------------------

func TestMockSignIn_StaffLandOnTheirOwnPortal(t *testing.T) {
	e := setupGuardEnv(t, false)
	for user, want := range map[string]string{"alice": "/declarant", "oscar": "/operator", "ada": "/admin/accounts"} {
		page := e.do(http.MethodGet, "/login", "", nil)
		var csrfCookie *http.Cookie
		for _, c := range page.Result().Cookies() {
			if c.Name == "csrf_token" {
				csrfCookie = c
			}
		}
		if csrfCookie == nil {
			t.Fatal("no CSRF cookie on the sign-in page")
		}
		form := url.Values{"username": {user}, "csrf_token": {csrfCookie.Value}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		e.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), want) {
			t.Errorf("%s: sign-in answers %d to %q, want a redirect to %s", user, rec.Code, rec.Header().Get("Location"), want)
		}
	}
}

// ---------------------------------------------------------------------------
// Titles of the automatic checks
// ---------------------------------------------------------------------------

// The title of every automatic check that the validator records under a fixed identifier is in the
// catalogue, in the three languages (the detail of a check stays in English: it is recorded with
// the request).
func TestCheckTitles_AreInTheCatalogue(t *testing.T) {
	ids := []string{"certified_values_valid", "service_identifiers_unique", "identifiers_unique", "intended_uses_entitlement",
		"identifier_ascii", "claim_path_unique", "declaration_size"}
	for _, id := range ids {
		key := "operator.check." + id
		en := i18n.T("en", key)
		if en == "" || en == key {
			t.Errorf("%s: no English title", key)
			continue
		}
		for _, lang := range []string{"fr", "el"} {
			if got := i18n.T(lang, key); got == "" || got == key || got == en {
				t.Errorf("%s: the %s title is %q (English: %q)", key, lang, got, en)
			}
		}
	}
}
