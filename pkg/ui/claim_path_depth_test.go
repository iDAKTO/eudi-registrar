// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// A claim path typed into the registration form is read as JSON when it looks like JSON. One that
// nests arrays far deeper than any path does is not kept as a nested value: the declaration would
// be stored in a form that cannot be read again.
func TestCredentialsFromFormDoesNotKeepADeeplyNestedClaimPath(t *testing.T) {
	deep := "[" + strings.Repeat("[", 9990) + `"x"` + strings.Repeat("]", 9990) + "]"
	for name, form := range map[string]url.Values{
		"custom claim line":    {"catalog_attestation": {"__custom__"}, "custom_claims_lines": {deep}},
		"selected claim":       {"claims": {deep}},
		"credentials document": {"credentials_json": {`[{"format":"dc+sd-jwt","type":"urn:test:1","claims":[{"path":` + deep + `}]}]`}},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/declarant/new-request", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			creds := credentialsFromForm(req)
			raw, err := json.Marshal(creds)
			if err != nil {
				t.Fatal(err)
			}
			if err := model.CheckJSONDepth(raw, model.MaxDeclarationJSONDepth); err != nil {
				t.Errorf("the credentials read from the form are nested too deeply: %v", err)
			}
			var back []model.Credential
			if err := json.Unmarshal(raw, &back); err != nil {
				t.Errorf("the credentials read from the form cannot be read back: %v", err)
			}
		})
	}

	// A path written as JSON keeps being read as a path.
	req := httptest.NewRequest("POST", "/declarant/new-request", strings.NewReader(url.Values{
		"catalog_attestation": {"__custom__"}, "custom_claims_lines": {`["org.example.1","family_name"]`},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	creds := credentialsFromForm(req)
	if len(creds) != 1 || len(creds[0].Claims) != 1 || len(creds[0].Claims[0].Path) != 2 {
		t.Errorf("a claim path written as JSON: %+v, want one claim with two path elements", creds)
	}
}
