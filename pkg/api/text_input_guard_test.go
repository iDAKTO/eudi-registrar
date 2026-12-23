// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/repository"
)

// The check of text input is one rule, whatever the encoding of the request: a NUL character is
// refused in every field of a form sent by a signed-in caller (URL-encoded or multipart), in the
// path, in the query string and in the declaration of the JSON creation route, with a 400 and
// before anything is stored. These tests walk the route table, so that a route that is added is
// covered without anyone adding a case.

// formRoleOf is the caller used for a row of the table: the first signed-in role that the row lets
// through, or an administrator for a route that nobody reaches (the guard is in front of the
// routes: it answers before the 404 of a switched-off route).
func formRoleOf(mode string, row routeRow) string {
	for _, role := range signedInPeople {
		if row.allowed(mode, role) {
			return role
		}
	}
	return "admin"
}

// multipartFormRequest is the request of a row with the form sent as multipart/form-data. The CSRF
// token is the first field, as in the registration form, so that the upload gate finds it before
// anything else.
func multipartFormRequest(reg *signInRegister, row routeRow, role string, extra [][2]string) *http.Request {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if csrf := reg.Role(role).csrf; csrf != "" {
		_ = mw.WriteField("csrf_token", csrf)
	}
	for name, values := range row.form {
		for _, v := range values {
			_ = mw.WriteField(name, reg.fill(v))
		}
	}
	for _, f := range extra {
		_ = mw.WriteField(f[0], f[1])
	}
	_ = mw.Close()
	req := reg.NewRequest(role, http.MethodPost, reg.concretePath(row), nil)
	req.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
	req.ContentLength = int64(body.Len())
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

func urlEncodedFormRequest(reg *signInRegister, row routeRow, role string, extra [][2]string) *http.Request {
	form := url.Values{}
	for name, values := range row.form {
		for _, v := range values {
			form.Add(name, reg.fill(v))
		}
	}
	for _, f := range extra {
		form.Add(f[0], f[1])
	}
	return reg.NewRequest(role, http.MethodPost, reg.concretePath(row), form)
}

func refusedForControlCharacter(code int, body string) bool {
	return code == http.StatusBadRequest && strings.Contains(body, "control character")
}

// Every route of the table that takes a form refuses a NUL character in a field, URL-encoded and as
// multipart/form-data, in both sign-in modes. The routes are those of the table with a form body:
// nothing is described by hand, except that the routes with a JSON body (the creation route, the
// decision and the catalogue check) are covered by the other tests of this file.
func TestTextInput_EveryFormRouteRefusesANULInBothEncodings(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		checked := 0
		for _, row := range routeTable {
			if !row.isPost() || row.body != "form" {
				continue
			}
			role := formRoleOf(reg.Mode, row)
			for _, enc := range []struct {
				name  string
				build func(*signInRegister, routeRow, string, [][2]string) *http.Request
			}{{"URL-encoded", urlEncodedFormRequest}, {"multipart", multipartFormRequest}} {
				for _, field := range [][][2]string{
					{{"free_text", "a\x00b"}},
					// A field that carries a file name or a value after good fields.
					{{"reason", "fine"}, {"other_text", "x\x00"}},
				} {
					checked++
					rec := reg.Serve(enc.build(reg, row, role, field))
					if !refusedForControlCharacter(rec.Code, rec.Body.String()) {
						t.Errorf("%s as %s, %s form with a NUL in %q: HTTP %d %q, want 400 naming the control character", row.pattern, role, enc.name, field[len(field)-1][0], rec.Code, firstLine(rec.Body.String()))
					}
				}
			}
		}
		if checked < 100 {
			t.Errorf("only %d form requests were built from the route table: the walk is broken", checked)
		}
		for id, was := range reg.baseline {
			if now := reg.snapshot()[id]; now != was {
				t.Errorf("organisation %s changed: was %s, now %s", id, was, now)
			}
		}
	})
}

// rawMultipartRequest sends a multipart body written by hand: Go's own writer escapes what the
// parser would refuse, while the header parameter of RFC 2231 (name*=UTF-8”...) carries any
// character through the parser.
func rawMultipartRequest(reg *signInRegister, role, path string, parts ...string) *http.Request {
	var body bytes.Buffer
	for _, p := range parts {
		body.WriteString("--RAWBOUNDARY\r\n" + p + "\r\n")
	}
	body.WriteString("--RAWBOUNDARY--\r\n")
	req := reg.NewRequest(role, http.MethodPost, path, nil)
	req.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
	req.ContentLength = int64(body.Len())
	req.Header.Set("Content-Type", "multipart/form-data; boundary=RAWBOUNDARY")
	return req
}

func csrfPart(reg *signInRegister, role string) string {
	return "Content-Disposition: form-data; name=\"csrf_token\"\r\n\r\n" + reg.Role(role).csrf
}

// The name of a field of a URL-encoded form, and the name of a file sent to a route that takes none,
// are checked too. (The multipart parser of the standard library does not keep a field whose name
// it cannot read, so a NUL cannot reach a handler as the name of a multipart field.)
func TestTextInput_ANULInTheNameOfAFieldOrOfAFileIsRefused(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		row := routeRow{pattern: "POST /admin/accounts/invite", path: "/admin/accounts/invite", body: "form"}
		rec := reg.Serve(urlEncodedFormRequest(reg, row, "admin", [][2]string{{"field\x00name", "value"}}))
		if !refusedForControlCharacter(rec.Code, rec.Body.String()) {
			t.Errorf("URL-encoded: HTTP %d %q, want 400 naming the control character", rec.Code, firstLine(rec.Body.String()))
		}
		// The name of a file in a form that takes none.
		rec = reg.Serve(rawMultipartRequest(reg, "admin", "/admin/accounts/invite", csrfPart(reg, "admin"),
			"Content-Disposition: form-data; name=\"upload\"; filename*=UTF-8''a%00b.pdf\r\n\r\ndata"))
		if !refusedForControlCharacter(rec.Code, rec.Body.String()) {
			t.Errorf("multipart file name: HTTP %d %q, want 400 naming the control character", rec.Code, firstLine(rec.Body.String()))
		}
	})
}

// A multipart form from a signed-in caller that holds no NUL reaches its handler with the same
// fields as the URL-encoded one: the guard that parses it does not change what the handler sees,
// and line breaks stay accepted in a free text.
func TestTextInput_AMultipartFormWithoutANULReachesItsHandlerUnchanged(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		row := routeRow{pattern: "POST /operator/requests/{id}/comment", path: "/operator/requests/{own-request}/comment", body: "form"}
		rec := reg.Serve(multipartFormRequest(reg, row, "operator", [][2]string{{"comment_message", "first line\r\nsecond line"}, {"is_internal", "on"}}))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("a comment sent as multipart: HTTP %d %q, want 303", rec.Code, firstLine(rec.Body.String()))
		}
		req, err := reg.Repo.GetRequest(reg.IDs.OwnRequest)
		if err != nil || req == nil {
			t.Fatalf("reading the request: %v", err)
		}
		found := false
		for _, c := range req.Comments {
			if strings.Contains(c.Message, "first line") && strings.Contains(c.Message, "second line") {
				found = true
			}
		}
		if !found {
			t.Errorf("the comment sent as multipart was not stored: the handler did not see the form (%d comments)", len(req.Comments))
		}

		// A handler that reads the form without parsing it itself.
		lifecycle := routeRow{pattern: "POST /operator/wrp/{id}/lifecycle", path: "/operator/wrp/{own-wrp}/lifecycle", body: "form"}
		rec = reg.Serve(multipartFormRequest(reg, lifecycle, "operator", [][2]string{{"action", "NOT_AN_ACTION"}}))
		if rec.Code != http.StatusBadRequest || refusedForControlCharacter(rec.Code, rec.Body.String()) {
			t.Errorf("an action that does not exist, sent as multipart: HTTP %d %q, want the 400 of the handler for the action", rec.Code, firstLine(rec.Body.String()))
		}
		if !strings.Contains(strings.ToLower(rec.Body.String()), "action") {
			t.Errorf("the handler did not see the field action of the multipart form: %q", firstLine(rec.Body.String()))
		}
	})
}

// A multipart body of a signed-in caller on a route that takes no file is parsed within the body
// limit of the route: a body of 11 MB is not read to its end.
func TestTextInput_AMultipartBodyOnARouteWithoutAFileIsBounded(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		const size = 11 << 20
		body := newMultipartBody(size)
		req := multipartRequest(http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/comment", body, size)
		req.ContentLength = -1
		req.RemoteAddr = freshRemote()
		role := reg.Role("operator")
		req.AddCookie(role.cookie)
		reg.Serve(req)
		if got := body.read.Load(); got > 2<<20 {
			t.Errorf("the server read %d bytes of a multipart body on a route that takes no file, want the body limit of 1 MB", got)
		}
	})
}

// postRegistrationWithFileName sends the registration form with a mandate file whose name is given
// as the filename* parameter of RFC 2231, which Go's multipart parser decodes without refusing a
// control character.
func postRegistrationWithFileName(reg *signInRegister, fields [][2]string, encodedName, content string) (int, string) {
	parts := []string{csrfPart(reg, "declarant")}
	for _, f := range fields {
		parts = append(parts, "Content-Disposition: form-data; name=\""+f[0]+"\"\r\n\r\n"+f[1])
	}
	parts = append(parts, "Content-Disposition: form-data; name=\"mandate_file\"; filename*=UTF-8''"+encodedName+"\r\nContent-Type: application/pdf\r\n\r\n"+content)
	req := rawMultipartRequest(reg, "declarant", "/declarant/new-request", parts...)
	req.Header.Set("Accept", "text/html")
	rec := reg.Serve(req)
	return rec.Code, rec.Body.String()
}

// The registration form is the one route that takes a file: its upload gate still reads the CSRF
// token first and the file is still accepted, in both modes. The name of the file is refused when
// it holds a control character, an invisible or bidirectional formatting character or a line break.
func TestTextInput_RegistrationFormWithAFileStillWorksAndRefusesAControlInItsName(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		pdf := "%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
		good := replaced(validRegistration(), "id_value", "000000174")
		bad := replaced(validRegistration(), "id_value", "000000182")
		for name, encoded := range map[string]string{
			"a NUL": "a%00b.pdf", "U+0001": "a%01b.pdf", "a delete character": "a%7Fb.pdf", "U+0085": "a%C2%85b.pdf",
			"a tab": "a%09b.pdf", "a line break": "a%0Ab.pdf", "U+202E": "a%E2%80%AEb.pdf",
		} {
			code, page := postRegistrationWithFileName(reg, bad, encoded, pdf)
			if code != http.StatusBadRequest {
				t.Errorf("a mandate file named with %s: HTTP %d, want 400: %.200s", name, code, page)
			}
		}
		all, _, err := reg.Repo.ListRequests(repository.RequestFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			if strings.HasSuffix(r.WRPIdentifier, "000000182") {
				t.Errorf("request %s was stored for a mandate file with a control character in its name", r.RequestID)
			}
		}
		// A file with an ordinary name, sent either way, is accepted.
		code, page := postRegistration(t, reg, good, "mandate.pdf", pdf)
		if code != http.StatusSeeOther {
			t.Fatalf("a registration with a mandate file: HTTP %d, want 303: %.300s", code, page)
		}
		code, page = postRegistrationWithFileName(reg, replaced(validRegistration(), "id_value", "000000190"), "mandat%C3%A9-%CE%B1.pdf", pdf)
		if code != http.StatusSeeOther {
			t.Errorf("a mandate file with accents and Greek letters in its name: HTTP %d, want 303: %.300s", code, page)
		}
	})
}

// A NUL character in the path is refused, on the public routes and on the routes of the signed-in
// areas, for every route of the table that has a wildcard in its path.
func TestTextInput_ANULInThePathIsRefusedOnEveryRouteWithAWildcard(t *testing.T) {
	wildcard := regexp.MustCompile(`\{[^}]*\}`)
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		checked := 0
		for _, row := range routeTable {
			if row.special || !strings.Contains(row.pattern, "{") || strings.Contains(row.pattern, "{$}") {
				continue
			}
			pathPart, query, _ := strings.Cut(row.path, "?")
			target := wildcard.ReplaceAllString(pathPart, "a%00b")
			if query != "" {
				target += "?" + reg.fill(query)
			}
			role := "anonymous"
			if row.allowed(reg.Mode, "anonymous") == false {
				role = formRoleOf(reg.Mode, row)
			}
			var form url.Values
			if row.isPost() {
				form = url.Values{}
			}
			rec := reg.Do(role, row.method(), target, form)
			checked++
			if !refusedForControlCharacter(rec.Code, rec.Body.String()) {
				t.Errorf("%s as %s with a NUL in the path (%s): HTTP %d %q, want 400 naming the control character", row.pattern, role, target, rec.Code, firstLine(rec.Body.String()))
			}
		}
		if checked < 25 {
			t.Errorf("only %d routes with a wildcard were walked: the walk is broken", checked)
		}
		// Every router path that carries a NUL, not only those with a wildcard.
		for _, target := range []string{"/wrp/a%00b", "/wrp/a%00b/services/x", "/services/a%00b/x", "/a%00b", "/static/a%00b.css"} {
			rec := reg.Do("anonymous", http.MethodGet, target, nil)
			if !refusedForControlCharacter(rec.Code, rec.Body.String()) {
				t.Errorf("GET %s: HTTP %d %q, want 400 naming the control character", target, rec.Code, firstLine(rec.Body.String()))
			}
		}
		// A path without one is not concerned: an unknown organisation is a 404.
		if rec := reg.Do("anonymous", http.MethodGet, "/wrp/does-not-exist", nil); rec.Code != http.StatusNotFound {
			t.Errorf("GET /wrp/does-not-exist: HTTP %d, want 404", rec.Code)
		}
	})
}

// seedDeclaration is a complete declaration, as the JSON creation route takes it, as a generic
// JSON document so that every string of it can be changed in turn.
func seedDeclaration(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../data/seed/wrp/FR-SIREN-000000018.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

type stringLeaf struct {
	path string
	set  func(string)
}

// stringLeaves lists every string of a JSON document, with a function that replaces it.
func stringLeaves(v any, path string, out *[]stringLeaf) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			k, child := k, child
			if s, ok := child.(string); ok {
				_ = s
				*out = append(*out, stringLeaf{path + "." + k, func(n string) { x[k] = n }})
				continue
			}
			stringLeaves(child, path+"."+k, out)
		}
	case []any:
		for i, child := range x {
			i, child := i, child
			if _, ok := child.(string); ok {
				*out = append(*out, stringLeaf{fmt.Sprintf("%s[%d]", path, i), func(n string) { x[i] = n }})
				continue
			}
			stringLeaves(child, fmt.Sprintf("%s[%d]", path, i), out)
		}
	}
}

func postDeclaration(reg *signInRegister, doc map[string]any, role string) (int, string) {
	raw, _ := json.Marshal(doc)
	req := reg.NewRequest(role, http.MethodPost, "/wrp?mandateRef=KBIS-1", nil)
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.ContentLength = int64(len(raw))
	req.Header.Set("Content-Type", "application/json")
	if csrf := reg.Role(role).csrf; csrf != "" && reg.Role(role).cookie != nil {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := reg.Serve(req)
	return rec.Code, rec.Body.String()
}

// The JSON creation route refuses a NUL character, and any other control character, in any string
// of the declaration with a 400 before the declaration is saved, so that neither storage ever
// holds one (PostgreSQL cannot store a NUL: the save would end in an internal error, and the file
// storage would keep it). The walk goes over every string of a full declaration. A router limits
// the filings of an account to ten a minute, so the walk builds a new one every few requests.
func TestTextInput_JSONCreationRouteRefusesAControlCharacterInAnyString(t *testing.T) {
	var leaves []stringLeaf
	stringLeaves(seedDeclaration(t), "", &leaves)
	if len(leaves) < 40 {
		t.Fatalf("only %d strings in the declaration: the walk is broken", len(leaves))
	}
	var env *hardeningEnv
	var token string
	sent := 0
	var envs []*hardeningEnv
	failures := 0
	for i, leaf := range leaves {
		for _, bad := range []string{"a\x00b", "a\x01b"} {
			if env == nil || sent >= 8 {
				env = newHardeningEnv(t, false)
				token = env.bearer(t, "alice")
				envs = append(envs, env)
				sent = 0
			}
			sent++
			doc := seedDeclaration(t)
			var again []stringLeaf
			stringLeaves(doc, "", &again)
			for _, l := range again {
				if l.path == leaf.path {
					l.set(bad)
				}
			}
			// A new identifier each time, so that a request saved by an earlier case does not
			// stand in the way of the next one.
			if leaf.path != ".identifier" {
				doc["identifier"] = fmt.Sprintf("FR-SIREN-8%08d", i)
			}
			req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", doc)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := env.do(req)
			if rec.Code != http.StatusBadRequest {
				failures++
				if failures <= 8 {
					t.Errorf("a declaration with %q in %s: HTTP %d %.100q, want 400", bad, leaf.path, rec.Code, rec.Body.String())
				}
			}
		}
	}
	if failures > 8 {
		t.Errorf("... and %d more strings of the declaration that accept a control character", failures-8)
	}
	// Nothing with a control character was stored, whatever the answer.
	for _, e := range envs {
		all, _, err := e.repo.ListRequests(repository.RequestFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			raw, _ := json.Marshal(r)
			if bytes.Contains(raw, []byte(`\u0000`)) || bytes.Contains(raw, []byte(`\u0001`)) {
				t.Errorf("request %s was stored with a control character", r.RequestID)
			}
		}
	}
}

// The same refusal, in both sign-in modes and for the callers of each: a session cookie with its
// CSRF header, and an API key or bearer token. The declaration without the character is processed
// as before, and a line break in a free text is not taken for a control character.
func TestTextInput_JSONCreationRouteInBothSignInModes(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		for _, path := range []string{".identifier", ".legalName", ".services[0].dnsNames[0]", ".contact.email"} {
			for _, bad := range []string{"a\x00b", "a\x01b"} {
				doc := seedDeclaration(t)
				doc["identifier"] = "FR-SIREN-000000182"
				var leaves []stringLeaf
				stringLeaves(doc, "", &leaves)
				found := false
				for _, l := range leaves {
					if l.path == path {
						l.set(bad)
						found = true
					}
				}
				if !found {
					t.Fatalf("no string at %s in the declaration", path)
				}
				if code, body := postDeclaration(reg, doc, "declarant"); code != http.StatusBadRequest {
					t.Errorf("%q in %s: HTTP %d %.120q, want 400", bad, path, code, body)
				}
			}
		}
		all, _, err := reg.Repo.ListRequests(repository.RequestFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			if r.WRPIdentifier == "FR-SIREN-000000182" {
				t.Errorf("request %s was stored for a declaration with a control character", r.RequestID)
			}
		}
		doc := seedDeclaration(t)
		doc["identifier"] = "FR-SIREN-000000174"
		if code, body := postDeclaration(reg, doc, "declarant"); code == http.StatusBadRequest || code >= 500 {
			t.Errorf("a clean declaration: HTTP %d %.200s, want it processed (202 or 422)", code, body)
		}
		doc = seedDeclaration(t)
		doc["identifier"] = "FR-SIREN-000000190"
		doc["legalName"] = "Line one\nline two"
		if code, body := postDeclaration(reg, doc, "declarant"); code == http.StatusBadRequest && strings.Contains(body, "control") {
			t.Errorf("a line break was refused as a control character: %.200s", body)
		}
	})
}

// The operator's texts. Single-line fields (an input of one line in the page: the reasons of a
// withdrawal, of a lift, of the closing of a request and of a notice, the references of the
// life-cycle form) refuse every control character, line breaks included, and invisible or
// bidirectional formatting characters. Free texts (a text area: the reason and the proportionality
// assessment of the life-cycle form) refuse the control characters other than a line break and a
// tab, and keep accepting a text on several lines.
func TestTextInput_OperatorTextsRefuseControlAndInvisibleCharacters(t *testing.T) {
	type field struct {
		name, role, path string
		base             url.Values
		field            string
		singleLine       bool
		flash            string // the answer is a redirect that carries this banner key, not a 400
	}
	lifecycleBase := func(extra url.Values) url.Values {
		v := url.Values{"action": {"SUSPEND"}, "origin": {"WRP_SELF"}, "organisation_request_ref": {"ref-1"}, "lifecycle_reason": {"The organisation asked for it"}}
		for k, vs := range extra {
			v[k] = vs
		}
		return v
	}
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		own := reg.IDs.OwnWRP
		fields := []field{
			{"reason of a withdrawal", "operator", "/operator/wrp/" + own + "/revoke-cert",
				url.Values{"cert_id": {reg.IDs.WRPRCID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"ok"}}, "reason_text", true, ""},
			{"reason of a lift", "operator", "/operator/wrp/" + own + "/lift-hold",
				url.Values{"cert_id": {reg.IDs.WRPRCID}, "reason": {"ok"}, "content_digest": {"x"}}, "reason", true, ""},
			{"reason of the closing of a request", "operator", "/operator/requests/" + reg.IDs.OwnRequest + "/delete",
				url.Values{"reason": {"ok"}}, "reason", true, ""},
			{"reference of a supervisory body", "operator", "/operator/wrp/" + own + "/lifecycle",
				lifecycleBase(url.Values{"origin": {"CONTROL_BODY"}, "control_ref": {"ok"}}), "control_ref", true, ""},
			{"reference of the request of the organisation", "operator", "/operator/wrp/" + own + "/lifecycle",
				lifecycleBase(nil), "organisation_request_ref", true, ""},
			{"reason of the life-cycle form", "operator", "/operator/wrp/" + own + "/lifecycle",
				lifecycleBase(nil), "lifecycle_reason", false, ""},
			{"impact of the proportionality assessment", "operator", "/operator/wrp/" + own + "/lifecycle",
				lifecycleBase(url.Values{"origin": {"OPERATOR_INITIATIVE"}, "prop_impact": {"ok"}, "prop_severity": {"ok"}, "prop_costs": {"ok"}}), "prop_impact", false, ""},
			{"e-mail address of an invitation", "admin", "/admin/accounts/invite",
				url.Values{"email": {"new.person@example.org"}, "role": {"declarant"}, "providers": {"mock"}}, "email", true, "account.error.invalid_characters"},
			{"identifiers of the organisations of an invitation", "admin", "/admin/accounts/invite",
				url.Values{"email": {"new.person@example.org"}, "role": {"declarant"}, "providers": {"mock"}}, "wrp_identifiers", true, "account.error.invalid_characters"},
		}
		bad := []struct {
			name, value string
			lineBreak   bool // a line break: refused in a single-line field only
		}{
			{"U+0001", "a\x01b", false},
			{"a delete character", "a\x7fb", false},
			{"U+0085", "a\u0085b", false},
			{"U+202E (right-to-left override)", "a\u202eb", true},
			{"U+200B (zero-width space)", "a\u200bb", true},
			{"a line break", "line one\r\nline two", true},
		}
		for _, f := range fields {
			for _, b := range bad {
				if !f.singleLine && b.lineBreak {
					continue // free text: a line break is fine, invisible formatting is handled with the comments
				}
				form := url.Values{}
				for k, v := range f.base {
					form[k] = v
				}
				form.Set(f.field, b.value)
				rec := reg.Do(f.role, http.MethodPost, f.path, form)
				if f.flash != "" {
					if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || !strings.Contains(loc, url.QueryEscape(f.flash)) {
						t.Errorf("%s with %s: HTTP %d, Location %q, want a redirect with the banner %s", f.name, b.name, rec.Code, loc, f.flash)
					}
					continue
				}
				if rec.Code != http.StatusBadRequest {
					t.Errorf("%s with %s: HTTP %d %q, want 400", f.name, b.name, rec.Code, firstLine(rec.Body.String()))
					continue
				}
				if text := rec.Body.String(); !strings.Contains(text, "control character") && !strings.Contains(text, "invisible") {
					t.Errorf("%s with %s: 400 %q does not say why", f.name, b.name, firstLine(text))
				}
			}
		}
		// Nothing was recorded.
		if users, err := reg.Repo.ListUsers(); err != nil || len(users) != 4 {
			t.Errorf("%d accounts (%v), want the 4 of the seed: an invitation with a control character created one", len(users), err)
		}
		for id, was := range reg.baseline {
			if now := reg.snapshot()[id]; now != was {
				t.Errorf("organisation %s changed: was %s, now %s", id, was, now)
			}
		}

		// What legitimate users type is accepted: accents, Greek, a text on several lines in a
		// free text. Last, because it changes the register.
		rec := reg.Do("operator", http.MethodPost, "/operator/wrp/"+own+"/revoke-cert",
			url.Values{"cert_id": {reg.IDs.WRPRCID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"Compromission de la clé — vérifié ✓ / Ανάκληση"}})
		if rec.Code != http.StatusSeeOther {
			t.Errorf("a reason with accents and Greek letters: HTTP %d %q, want 303", rec.Code, firstLine(rec.Body.String()))
		}
		rec = reg.Do("operator", http.MethodPost, "/operator/wrp/"+own+"/lifecycle", lifecycleBase(url.Values{"lifecycle_reason": {"First line\r\nsecond line\tindented"}}))
		if rec.Code != http.StatusSeeOther {
			t.Errorf("a life-cycle reason on two lines: HTTP %d %q, want 303", rec.Code, firstLine(rec.Body.String()))
		}
	})
}

// The test API takes the same declaration as the JSON creation route: a control character in it is
// refused with a 400 and nothing is created.
func TestTextInput_TestAPIRefusesAControlCharacterInTheEntity(t *testing.T) {
	env := newTestAPIEnv(t, true)
	key, _, err := auth.CreateAPIKey(env.repo, "admin", "control", "test", 1)
	if err != nil {
		t.Fatal(err)
	}
	id := freshSIRENID(t, env.repo)
	for _, bad := range []string{"a\x00b", "a\x01b"} {
		entity := testEntity(id)
		entity.LegalName = bad
		entity.Services[0].DNSNames = []string{"www.example.org", bad}
		rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": entity})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("an entity with %q: HTTP %d %.120s, want 400", bad, rec.Code, rec.Body.String())
		}
	}
	if wrp, _ := env.repo.GetWRP(id); wrp != nil {
		t.Errorf("an entity with a control character was created")
	}
	if rec := env.do(t, http.MethodPost, "/api/v1/test/entities", key, map[string]any{"wrp": testEntity(id)}); rec.Code != http.StatusCreated {
		t.Errorf("the entity without a control character: HTTP %d %.120s, want 201", rec.Code, rec.Body.String())
	}
}
