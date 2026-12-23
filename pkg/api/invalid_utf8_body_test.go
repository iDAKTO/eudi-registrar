// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"eudi-registrar/pkg/repository"
)

// Bytes that are not valid UTF-8 are refused in the body of a request as they are in its address:
// PostgreSQL cannot store them, the file storage would, and a JSON decoder would silently replace
// them. Every route of the table that takes a form refuses them in a field, URL-encoded and as
// multipart/form-data, in both sign-in modes, with a 400 that names the encoding.
func TestTextInput_EveryFormRouteRefusesInvalidUTF8InBothEncodings(t *testing.T) {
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
					{{"free_text", "a\xffb"}},
					{{"reason", "fine"}, {"other_text", "caf\xe9"}}, // Latin-1, not UTF-8
					{{"bad\xc0name", "value"}},
				} {
					checked++
					rec := reg.Serve(enc.build(reg, row, role, field))
					if !refusedForEncoding(rec.Code, rec.Body.String()) {
						t.Errorf("%s as %s, %s form with bytes that are not UTF-8 in %q: HTTP %d %q, want 400 naming UTF-8", row.pattern, role, enc.name, field[len(field)-1][0], rec.Code, firstLine(rec.Body.String()))
					}
				}
			}
		}
		if checked < 150 {
			t.Errorf("only %d form requests were built from the route table: the walk is broken", checked)
		}
		for id, was := range reg.baseline {
			if now := reg.snapshot()[id]; now != was {
				t.Errorf("organisation %s changed: was %s, now %s", id, was, now)
			}
		}
	})
}

// A form whose text is valid UTF-8 is not concerned: accents, Greek and Korean letters reach the
// handler.
func TestTextInput_AFormWithAccentsIsNotRefusedForItsEncoding(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		row := routeRow{pattern: "POST /admin/accounts/invite", path: "/admin/accounts/invite", body: "form"}
		for _, build := range []func(*signInRegister, routeRow, string, [][2]string) *http.Request{urlEncodedFormRequest, multipartFormRequest} {
			rec := reg.Serve(build(reg, row, "admin", [][2]string{{"note", "Société Générale, Ελληνική Τράπεζα, 한국은행"}}))
			if refusedForEncoding(rec.Code, rec.Body.String()) {
				t.Errorf("a form with accented text was refused for its encoding: HTTP %d %q", rec.Code, firstLine(rec.Body.String()))
			}
		}
	})
}

// The JSON creation route refuses a declaration whose body holds bytes that are not valid UTF-8,
// before it is decoded: the decoder would replace them and the registrar would store a text that
// the declarant did not send.
func TestTextInput_JSONCreationRouteRefusesInvalidUTF8(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		doc := seedDeclaration(t)
		doc["identifier"] = "FR-SIREN-000000182"
		doc["legalName"] = "PLACEHOLDER-NAME"
		good, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(good, []byte("PLACEHOLDER-NAME")) {
			t.Fatal("the declaration does not carry the name: update this test")
		}
		for name, bad := range map[string]string{"a lone byte": "Acme \xff Bank", "Latin-1": "Soci\xe9t\xe9", "an overlong form": "Acme\xc0\xafBank"} {
			raw := bytes.Replace(good, []byte("PLACEHOLDER-NAME"), []byte(bad), 1)
			req := reg.NewRequest("declarant", http.MethodPost, "/wrp?mandateRef=KBIS-1", nil)
			req.Body = io.NopCloser(bytes.NewReader(raw))
			req.ContentLength = int64(len(raw))
			req.Header.Set("Content-Type", "application/json")
			if csrf := reg.Role("declarant").csrf; csrf != "" && reg.Role("declarant").cookie != nil {
				req.Header.Set("X-CSRF-Token", csrf)
			}
			rec := reg.Serve(req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "UTF-8") {
				t.Errorf("%s in the name: HTTP %d %.160q, want 400 naming UTF-8", name, rec.Code, rec.Body.String())
			}
		}
		all, _, err := reg.Repo.ListRequests(repository.RequestFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range all {
			if r.WRPIdentifier == "FR-SIREN-000000182" {
				t.Errorf("request %s was stored for the refused declaration", r.RequestID)
			}
		}
	})
}
