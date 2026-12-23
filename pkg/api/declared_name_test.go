// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"strings"
	"testing"

	"eudi-registrar/pkg/repository"
)

// A declared name is written on one line: the JSON route refuses a name that holds a line break or
// another control character, or a character that looks empty, before anything is stored, as the
// rule of names does for the portal. Nothing is stored and no notice is queued.
func TestAPI_POST_WRP_RefusesANameThatBreaksItsLine(t *testing.T) {
	names := map[string]string{
		"line feed":            "Fresh SAS\nStatus: REGISTERED",
		"carriage return":      "Fresh SAS\r\nStatus: REGISTERED",
		"next line":            "Fresh SAS\u0085Status: REGISTERED",
		"line separator":       "Fresh SAS\u2028Status: REGISTERED",
		"braille blank":        "\u2800\u2800\u2800",
		"hangul filler":        "Fresh\u3164SAS",
		"only a hangul filler": "\u3164",
	}
	fields := map[string]func(m map[string]any, name string){
		"legalName": func(m map[string]any, name string) { m["legalName"] = name },
		"tradeName": func(m map[string]any, name string) { m["tradeName"] = name },
		"legalRepresentative.name": func(m map[string]any, name string) {
			m["legalRepresentative"] = map[string]any{"name": name, "role": "CEO"}
		},
		"serviceTradeName": func(m map[string]any, name string) {
			m["services"].([]map[string]any)[0]["serviceTradeName"] = name
		},
	}
	// The router limits the filings of an account to ten a minute: one register for each field.
	for field, set := range fields {
		t.Run(field, func(t *testing.T) {
			forEachMode(t, func(t *testing.T, reg *signInRegister) {
				for label, name := range names {
					body := freshOrganisationBody("FR-SIREN-000000125")
					set(body, name)
					code, answer := postDeclaration(reg, body, "declarant")
					if code != http.StatusBadRequest {
						t.Errorf("%s: HTTP %d, want 400: %.200s", label, code, answer)
						continue
					}
					if !strings.Contains(answer, field) {
						t.Errorf("%s: the refusal does not name the field: %q", label, answer)
					}
				}
				reqs, _, _ := reg.Repo.ListRequests(repository.RequestFilter{WRPIdentifier: "FR-SIREN-000000125"})
				if len(reqs) != 0 {
					t.Errorf("%d requests stored for refused declarations", len(reqs))
				}
				if n := len(reg.Notifier.GetMessages()); n != 0 {
					t.Errorf("%d notices queued for refused declarations", n)
				}
			})
		})
	}
}

// A name on one line is still accepted.
func TestAPI_POST_WRP_AcceptsANameOnOneLine(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		if code, answer := postDeclaration(reg, freshOrganisationBody("FR-SIREN-000000125"), "declarant"); code != http.StatusAccepted {
			t.Fatalf("HTTP %d, want 202: %s", code, answer)
		}
	})
}
