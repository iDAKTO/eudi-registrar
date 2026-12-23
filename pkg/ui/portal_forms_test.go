// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/ui"
)

// doAccept sends a request as a browser would (an Accept header), with the CSRF token of the session.
func (e *guardEnv) doAccept(method, path, username string, form url.Values, accept string) *httptest.ResponseRecorder {
	e.t.Helper()
	tok := e.token(username)
	var req *http.Request
	if method == http.MethodPost {
		if form == nil {
			form = url.Values{}
		}
		if _, set := form["csrf_token"]; !set && tok != "" {
			form.Set("csrf_token", e.authSvc.GenerateCSRFToken(tok))
		}
		req = httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if tok != "" {
		req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

const browserAccept = "text/html,application/xhtml+xml,*/*;q=0.8"

// ---------------------------------------------------------------------------
// Review page: an implicit submission (Enter in a field) carries no decision
// ---------------------------------------------------------------------------

func TestReviewPage_ImplicitSubmissionDecidesNothing(t *testing.T) {
	e := setupGuardEnv(t, false)
	req := e.seedRequest("req-implicit-1", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	page := e.do(http.MethodGet, "/operator/requests/"+req.RequestID, "oscar", nil).Body.String()

	form := regexpFirst(t, `(?s)<form id="decisionForm".*?</form>`, page)
	// The first submit control of the form is the one an implicit submission presses: it has no
	// name, so it sends no action.
	first := regexpFirst(t, `<button type="submit"[^>]*>`, form)
	if strings.Contains(first, "name=") {
		t.Errorf("the first submit button of the decision form carries a field: %s", first)
	}
	// The three decisions stay native buttons with their own action.
	for _, action := range []string{"ACCEPT", "SUPPLEMENT", "REFUSE"} {
		if !regexp.MustCompile(`<button type="submit"[^>]*name="action" value="` + action + `"`).MatchString(form) {
			t.Errorf("no native submit button for %s", action)
		}
	}
	// The acceptance asks for a confirmation that says that certificates are issued where the change calls for it.
	accept := regexpFirst(t, `<button type="submit" id="btnAccept"[^>]*>`, form)
	confirm := regexp.MustCompile(`data-confirm="([^"]*)"`).FindStringSubmatch(accept)
	if confirm == nil || !strings.Contains(confirm[1], "calls for it") {
		t.Errorf("the accept button has no confirmation about the issuance: %s", accept)
	}

	// What the first button sends: every box ticked and no action. The server decides nothing.
	ticked := url.Values{
		"check_legal_name": {"on"}, "check_identifiers": {"on"}, "check_url": {"on"}, "check_mandate": {"on"},
		"check_entitlements": {"on"}, "check_intermediary": {"on"}, "check_no_other_registration": {"on"},
		"supplement_message": {""}, "refusal_reason": {""},
	}
	rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/decision", "oscar", ticked)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a decision form without an action: HTTP %d, want 400", rec.Code)
	}
	if got := e.storedRequest(req.RequestID); got.Status != model.ReqStatusUnderReview || got.Decision != nil {
		t.Errorf("an implicit submission changed the request: %s", got.Status)
	}
	// The script also keeps Enter in a box from sending anything.
	js := readStatic(t, "js/operator-review.js")
	if !strings.Contains(js, "'Enter'") {
		t.Error("operator-review.js does not stop Enter in the boxes of the grid")
	}
}

func readStatic(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("static", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ---------------------------------------------------------------------------
// Organisation page: the life-cycle form asks for a confirmation that names the action
// ---------------------------------------------------------------------------

func TestOrganisationPage_LifecycleConfirmation(t *testing.T) {
	e := newLifecycleEnv(t)
	page := e.do(http.MethodGet, "/operator/wrp/"+guardWRPA, "oscar", nil).Body.String()
	form := regexpFirst(t, `<form id="lifecycleForm"[^>]*>`, page)
	if m := regexp.MustCompile(`data-confirm="([^"]*)"`).FindStringSubmatch(form); m == nil || !strings.Contains(m[1], "Suspend") {
		t.Errorf("the form opens on the suspension but its confirmation does not say so: %s", form)
	}
	activeImpact := regexpFirst(t, `(?s)<p class="text-xs mb-0" id="impactText"[^>]*>.*?</p>`, page)
	if strings.TrimSpace(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(activeImpact, "")) != "" {
		t.Errorf("active organisation: the impact box says something while no action is chosen: %s", activeImpact)
	}
	opts := regexp.MustCompile(`<option value="(SUSPEND|CANCEL)" data-confirm="([^"]*)"`).FindAllStringSubmatch(page, -1)
	texts := map[string]string{}
	for _, m := range opts {
		texts[m[1]] = m[2]
	}
	if !strings.Contains(texts["SUSPEND"], "revoked") || !strings.Contains(texts["CANCEL"], "final") || !strings.Contains(texts["CANCEL"], "every certificate") {
		t.Errorf("confirmation texts of the options: %v", texts)
	}

	// A suspended organisation opens on "lift the suspension": the confirmation and the text of the
	// impact are those of that action, not of a suspension.
	if rec := e.operatorLifecycle(guardWRPA, "SUSPEND"); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspend: HTTP %d", rec.Code)
	}
	page = e.do(http.MethodGet, "/operator/wrp/"+guardWRPA, "oscar", nil).Body.String()
	form = regexpFirst(t, `<form id="lifecycleForm"[^>]*>`, page)
	if m := regexp.MustCompile(`data-confirm="([^"]*)"`).FindStringSubmatch(form); m == nil || !strings.Contains(m[1], "Lift the suspension") {
		t.Errorf("suspended organisation: confirmation of the form: %s", form)
	}
	impact := regexpFirst(t, `(?s)<p class="text-xs mb-0" id="impactText"[^>]*>.*?</p>`, page)
	// No action is chosen when the page opens: the box says nothing yet (the script fills it with
	// the effect of the action chosen).
	if strings.TrimSpace(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(impact, "")) != "" {
		t.Errorf("suspended organisation: the impact box says something while no action is chosen: %s", impact)
	}
	js := readStatic(t, "js/operator-wrp.js")
	if !strings.Contains(js, "'Enter'") || !strings.Contains(js, "setAttribute('data-confirm'") {
		t.Error("operator-wrp.js neither stops Enter in a text field nor updates the confirmation")
	}
}

// ---------------------------------------------------------------------------
// Identifier type of the registration form
// ---------------------------------------------------------------------------

func TestNormalizeIdentifier_TypeIsRequiredAndKnown(t *testing.T) {
	if _, _, err := ui.NormalizeIdentifier("DE", "", "000000224"); err == nil {
		t.Error("a missing identifier type must be refused, not turned into SIREN")
	}
	if _, _, err := ui.NormalizeIdentifier("FR", "FOO", "000000224"); err == nil {
		t.Error("an unknown identifier type must be refused")
	}
	for _, typ := range ui.IdentifierTypes {
		if _, id, err := ui.NormalizeIdentifier("DE", strings.ToLower(typ), "ABC123"); err != nil || id != "DE-"+typ+"-ABC123" {
			t.Errorf("type %s: %q, %v", typ, id, err)
		}
	}
}

func TestRegistrationForm_IdentifierTypeListIsShared(t *testing.T) {
	e := setupGuardEnv(t, false)
	page := e.do(http.MethodGet, "/declarant/new-request", "carol", nil).Body.String()
	sel := regexpFirst(t, `(?s)<select class="select" name="id_type".*?</select>`, page)
	for _, typ := range ui.IdentifierTypes {
		if !strings.Contains(sel, `<option value="`+typ+`"`) {
			t.Errorf("the page does not offer the type %s", typ)
		}
	}
	if n := strings.Count(sel, "<option"); n != len(ui.IdentifierTypes)+1 {
		t.Errorf("the page offers %d entries, want the shared list (%d) and the disabled first one", n, len(ui.IdentifierTypes))
	}

	// The server refuses a missing and an unknown type and keeps what was typed.
	for _, typ := range []string{"", "FOO"} {
		form := newOrgForm("typecheck", "Type Check")
		form.Set("id_type", typ)
		form.Set("id_value", "000000224")
		form.Set("country", "DE")
		rec := e.doAccept(http.MethodPost, "/declarant/new-request", "carol", form, browserAccept)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("id_type %q: HTTP %d, want 400", typ, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "Type Check") {
			t.Errorf("id_type %q: the form does not come back with what was typed", typ)
		}
	}
}

// newOrgForm is a complete registration form for a new organisation.
func newOrgForm(slug, name string) url.Values {
	return url.Values{
		"legal_name": {name}, "trade_name": {name}, "country": {"FR"}, "id_type": {"SIREN"}, "id_value": {"000000174"},
		"url": {"https://www." + slug + ".example"}, "rep_name": {"Alex Martin"}, "rep_role": {"CEO"},
		"rep_email": {"rep@" + slug + ".example"}, "rep_phone": {"+33 1 99 00 00 00"}, "mandate_ref": {"Mandate 2026"},
		"no_other_registration": {"on"}, "service_name": {name + " Onboarding"}, "entitlements": {"Service_Provider"},
		"purpose": {"Online account opening"}, "policy_url": {"https://www." + slug + ".example/privacy"},
		"claims": {"family_name,given_name"}, "cred_format": {"dc+sd-jwt"}, "cred_type": {"urn:eudi:pid:1"},
		"confirm_accuracy": {"true"},
	}
}

// A refused submission (a file of the wrong type) shows the form again with what was typed and
// the reason, and never sends the file back.
func TestRegistrationForm_RefusalKeepsWhatWasTyped(t *testing.T) {
	e := setupGuardEnv(t, false)
	tok := e.token("carol")
	var body strings.Builder
	mw := multipart.NewWriter(&body)
	form := newOrgForm("keep", "Keep Typed SAS")
	form.Set("csrf_token", e.authSvc.GenerateCSRFToken(tok))
	form.Set("credentials_json", `[{"format":"dc+sd-jwt","type":"urn:eudi:pid:1","claims":[{"path":["family_name"]}]}]`)
	form["dns_names[]"] = []string{"app.keep.example", "api.keep.example"}
	for k, vs := range form {
		for _, v := range vs {
			_ = mw.WriteField(k, v)
		}
	}
	fw, _ := mw.CreateFormFile("mandate_file", "mandate.exe")
	_, _ = fw.Write([]byte("MZ-executable-content-SECRETFILE"))
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", strings.NewReader(body.String()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Accept", browserAccept)
	req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("HTTP %d, want 400", rec.Code)
	}
	page := rec.Body.String()
	for _, want := range []string{"Keep Typed SAS", "app.keep.example", "api.keep.example", `id="retained-form-data"`, "urn:eudi:pid:1"} {
		if !strings.Contains(page, want) {
			t.Errorf("the form shown again lacks %q", want)
		}
	}
	if !strings.Contains(page, `role="alert"`) {
		t.Error("the reason of the refusal is not shown")
	}
	if strings.Contains(page, "SECRETFILE") || strings.Contains(page, "mandate.exe") {
		t.Error("the uploaded file comes back in the page")
	}
}

// ---------------------------------------------------------------------------
// Change request: a new service of its own, a change that changes nothing
// ---------------------------------------------------------------------------

func TestChangeRequest_NewServiceGetsItsOwnUse(t *testing.T) {
	e := setupGuardEnv(t, false)
	w := e.wrp(guardWRPA)
	oldService, oldUse := w.Services[0].ServiceIdentifier, w.Services[0].IntendedUses[0].IntendedUseID
	page := e.do(http.MethodGet, "/declarant/new-request?from_wrp="+guardWRPA, "alice", nil).Body.String()
	// Each option of the list of services carries its own use, so the page can follow the choice.
	if !strings.Contains(page, `data-use="`+oldUse+`"`) {
		t.Errorf("the option of the existing service does not carry its intended use")
	}
	js := readStatic(t, "js/new-request.js")
	if !strings.Contains(js, `hiddenFieldOf(selectEl.form, 'intended_use_id')`) || !strings.Contains(js, "useIdInp.value = ''") {
		t.Error("choosing a new service does not clear the intended use of the old one")
	}

	// What the page sends for a new service: no service and no use identifier.
	form := usageForm(e, guardWRPA, "")
	form.Set("service_id", "")
	form.Set("service_name", "Brand New Service")
	form.Set("purpose", "A purpose of its own")
	rec := e.do(http.MethodPost, "/declarant/new-request", "alice", form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	id := strings.TrimPrefix(strings.SplitN(rec.Header().Get("Location"), "?", 2)[0], "/declarant/requests/")
	got := e.storedRequest(id)
	if got.Status == model.ReqStatusAutoRejected {
		t.Fatalf("the request for a new service ended automatically rejected: %+v", got.Checks)
	}
	var found *model.WalletRelyingPartyService
	for i, s := range got.Proposed.Services {
		if s.ServiceTradeName == "Brand New Service" {
			found = &got.Proposed.Services[i]
		}
	}
	if found == nil || found.ServiceIdentifier == oldService || len(found.IntendedUses) != 1 || found.IntendedUses[0].IntendedUseID == oldUse {
		t.Fatalf("the new service does not have its own identifier and use: %+v", found)
	}
}

func TestChangeRequest_NothingToChangeIsSaid(t *testing.T) {
	e := setupGuardEnv(t, false)
	w := e.wrp(guardWRPA)
	srv := w.Services[0]
	use := srv.IntendedUses[0]
	// The form of the page, filled with what is registered.
	form := usageForm(e, guardWRPA, use.IntendedUseID)
	form.Set("purpose", ui.PickLang("en", use.Purpose))
	form["dns_names[]"] = srv.DNSNames
	// The first submission changes the registered content (the fixture is not what the form
	// writes); the same form sent again changes nothing.
	first := e.do(http.MethodPost, "/declarant/new-request", "alice", form)
	if first.Code != http.StatusSeeOther {
		t.Fatalf("first submission: HTTP %d: %.300s", first.Code, first.Body.String())
	}
	rec := e.do(http.MethodPost, "/declarant/new-request", "alice", form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d: %.300s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/declarant/new-request?") || !strings.Contains(loc, "nochange=1") {
		t.Fatalf("redirect to %q, want the form with the notice", loc)
	}
	body := e.do(http.MethodGet, loc, "alice", nil).Body.String()
	if !strings.Contains(body, "Nothing to change") {
		t.Errorf("the form does not say that there is nothing to change")
	}
}

// ---------------------------------------------------------------------------
// The pattern of an input is a valid regular expression for a browser
// ---------------------------------------------------------------------------

var rePatternAttr = regexp.MustCompile(`pattern="([^"]*)"`)

// patternsOf returns every pattern attribute written in the templates and the scripts. In a script
// the text is a template literal, where a backslash is doubled.
func patternsOf(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, dir := range []string{"templates", "static/js", "static/idakto"} {
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !(strings.HasSuffix(path, ".html") || strings.HasSuffix(path, ".js")) {
				return nil
			}
			b, _ := os.ReadFile(path)
			for _, m := range rePatternAttr.FindAllStringSubmatch(string(b), -1) {
				p := m[1]
				if strings.HasSuffix(path, ".js") {
					p = strings.ReplaceAll(p, `\\`, `\`)
				}
				out[path+": "+m[1]] = p
			}
			return nil
		})
	}
	return out
}

// A browser compiles a pattern with the v flag: inside a class, a hyphen that is not part of a
// range must be escaped.
func TestPatternAttributesAreValidWithTheVFlag(t *testing.T) {
	patterns := patternsOf(t)
	if len(patterns) < 4 {
		t.Fatalf("found %d pattern attributes, expected the domain inputs of the templates and the scripts", len(patterns))
	}
	for where, p := range patterns {
		for _, class := range regexp.MustCompile(`(?:^|[^\\])\[((?:\\.|[^\]\\])*)\]`).FindAllStringSubmatch(p, -1) {
			c := class[1]
			for i := 0; i < len(c); i++ {
				switch {
				case c[i] == '\\':
					i++
				case c[i] == '-':
					// A range: a character before and after, neither being a range end already.
					if i == 0 || i == len(c)-1 || c[i-1] == '-' || c[i+1] == '-' {
						t.Errorf("%s: unescaped hyphen in the class [%s]: invalid with the v flag", where, c)
					}
				}
			}
		}
	}
	// With node at hand, compile them the way a browser does.
	if node, err := exec.LookPath("node"); err == nil {
		for where, p := range patterns {
			out, err := exec.Command(node, "-e", `new RegExp(process.argv[1], "v")`, p).CombinedOutput()
			if err != nil {
				t.Errorf("%s: does not compile with the v flag: %s", where, out)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Error pages for a browser, plain text for the others
// ---------------------------------------------------------------------------

func TestErrorPages_ThemedForBrowsers_PlainForApiCallers(t *testing.T) {
	e := setupGuardEnv(t, false)
	cases := []struct {
		name, method, path, user string
		form                     url.Values
		want                     int
	}{
		{"unknown address", http.MethodGet, "/no-such-page", "alice", nil, http.StatusNotFound},
		{"wrong method", http.MethodGet, "/declarant/certificates/download-key", "alice", nil, http.StatusMethodNotAllowed},
		{"role", http.MethodGet, "/operator", "alice", nil, http.StatusForbidden},
		{"token", http.MethodPost, "/declarant/new-request", "alice", url.Values{"csrf_token": {"wrong"}}, http.StatusForbidden},
	}
	for _, c := range cases {
		html := e.doAccept(c.method, c.path, c.user, c.form, browserAccept)
		if html.Code != c.want {
			t.Errorf("%s: HTTP %d, want %d", c.name, html.Code, c.want)
			continue
		}
		if ct := html.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") || !strings.Contains(html.Body.String(), `class="card p-4 error-alert"`) {
			t.Errorf("%s: a browser did not get the themed page (%s)", c.name, ct)
		}
		plain := e.doAccept(c.method, c.path, c.user, c.form, "application/json")
		if ct := plain.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") || plain.Code != c.want {
			t.Errorf("%s: an API caller must keep the plain text (HTTP %d, %s)", c.name, plain.Code, ct)
		}
	}
	// The default text of the router is translated.
	fr := e.doAccept(http.MethodGet, "/no-such-page?lang=fr", "alice", nil, browserAccept)
	if !strings.Contains(fr.Body.String(), "Page introuvable") {
		t.Errorf("the 404 page is not translated: %s", fr.Body.String())
	}
	// The API stays as it is, even for a caller that accepts HTML.
	if rec := e.doAccept(http.MethodGet, "/api/requests/none", "", nil, browserAccept); strings.Contains(rec.Body.String(), "error-alert") {
		t.Error("an API route answered with the portal's error page")
	}
}

// A second download of a key that was delivered shows the page that explains it.
func TestKeyDownload_SecondClickShowsThemedPage(t *testing.T) {
	e := setupGuardEnv(t, false)
	cert := e.activeCert(guardWRPA, "WRPAC")
	if rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", keyDownloadForm(guardWRPA, cert.SerialHex)); rec.Code != http.StatusOK {
		t.Fatalf("first download: HTTP %d", rec.Code)
	}
	rec := e.doAccept(http.MethodPost, "/declarant/certificates/download-key", "alice", keyDownloadForm(guardWRPA, cert.SerialHex), browserAccept)
	if rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), "Private key already delivered") || !strings.Contains(rec.Body.String(), "error-alert") {
		t.Errorf("second download: HTTP %d, body %.200s", rec.Code, rec.Body.String())
	}
	js := readStatic(t, "js/certificates.js")
	if !strings.Contains(js, "download-key") || !strings.Contains(js, "disabled = true") {
		t.Error("certificates.js does not disable the download button after the first submission")
	}
}

// ---------------------------------------------------------------------------
// Fields that a form does not send must not mean something harmful
// ---------------------------------------------------------------------------

func TestOperatorDomainEdit_AbsentListDoesNotEmptyTheDomains(t *testing.T) {
	e := setupGuardEnv(t, false)
	id := "req-domains-1"
	req := e.seedRequest(id, guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	req.Proposed.Services = []model.WalletRelyingPartyService{{ServiceIdentifier: "srv-acme", DNSNames: []string{"app.acme.example"}}}
	if err := e.fileRepo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}
	rec := e.do(http.MethodPost, "/operator/requests/"+id+"/domains", "oscar", url.Values{"service_id": {"srv-acme"}, "comment": {"x"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a form without the list of domains: HTTP %d, want 400", rec.Code)
	}
	if got := e.storedRequest(id).Proposed.Services[0].DNSNames; len(got) != 1 || got[0] != "app.acme.example" {
		t.Errorf("the domains were changed: %v", got)
	}
	// The same form with the field present (and empty) is the plain way to clear a list.
	rec = e.do(http.MethodPost, "/operator/requests/"+id+"/domains", "oscar", url.Values{"service_id": {"srv-acme"}, "comment": {"x"}, "dns_names": {""}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("an explicit empty list: HTTP %d", rec.Code)
	}
}

func TestOperatorComment_AbsentFlagIsInternal(t *testing.T) {
	e := setupGuardEnv(t, false)
	id := "req-comment-1"
	e.seedRequest(id, guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	post := func(extra url.Values) {
		form := url.Values{"comment_message": {"note"}}
		for k, v := range extra {
			form[k] = v
		}
		if rec := e.do(http.MethodPost, "/operator/requests/"+id+"/comment", "oscar", form); rec.Code != http.StatusSeeOther {
			t.Fatalf("comment: HTTP %d", rec.Code)
		}
	}
	post(nil)                                          // no field: private
	post(url.Values{"is_internal": {"false", "true"}}) // what the page sends with the box ticked
	post(url.Values{"is_internal": {"false"}})         // what the page sends with the box cleared: public
	comments := e.storedRequest(id).Comments
	if len(comments) != 3 || !comments[0].IsInternal || !comments[1].IsInternal || comments[2].IsInternal {
		t.Errorf("internal flags: %+v", comments)
	}
	page := e.do(http.MethodGet, "/operator/requests/"+id, "oscar", nil).Body.String()
	if !strings.Contains(page, `<input type="hidden" name="is_internal" value="false">`) {
		t.Error("the comment form does not send an explicit public flag when the box is cleared")
	}
}

// ---------------------------------------------------------------------------
// The page of an applied change says what was issued
// ---------------------------------------------------------------------------

func TestAppliedChangePage_TextFollowsWhatWasIssued(t *testing.T) {
	e := setupGuardEnv(t, false)
	form := usageForm(e, guardWRPA, "")
	form.Set("purpose", "A second purpose")
	rec := e.do(http.MethodPost, "/declarant/new-request", "alice", form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	got := e.storedRequest(strings.TrimPrefix(strings.SplitN(loc, "?", 2)[0], "/declarant/requests/"))
	if got.Status != model.ReqStatusApplied {
		t.Skipf("the change was not applied at once here: %s", got.Status)
	}
	page := e.do(http.MethodGet, loc, "alice", nil).Body.String()
	// A new use issues a registration certificate and leaves the access certificate as it is.
	if strings.Contains(page, "have been issued. You can now download your single-use private key") {
		t.Errorf("the page promises an access certificate and a key that this change did not issue")
	}
	if !strings.Contains(page, "registration certificates (WRPRC) have been issued") {
		t.Errorf("the page does not say that registration certificates were issued: %.0s", page)
	}
}
