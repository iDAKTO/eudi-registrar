// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

func TestClaim_UnmarshalJSON_Tolerant(t *testing.T) {
	// 1. Single string (legacy format) migrated to [string] without splitting on '.' or '~'
	rawLegacy := `{"path":"eu.europa.ec.eudi.pid.1.family_name","displayName":[{"lang":"fr","value":"Nom"}]}`
	var clLegacy model.Claim
	if err := json.Unmarshal([]byte(rawLegacy), &clLegacy); err != nil {
		t.Fatalf("unexpected unmarshal error for single string: %v", err)
	}
	expectedLegacy := []any{"eu.europa.ec.eudi.pid.1.family_name"}
	if !reflect.DeepEqual(clLegacy.Path, expectedLegacy) {
		t.Errorf("expected %v, got %v", expectedLegacy, clLegacy.Path)
	}

	// Single string with tilde should not split
	rawTilde := `{"path":"eu.europa.ec.eudi.pid.1~birth_date"}`
	var clTilde model.Claim
	if err := json.Unmarshal([]byte(rawTilde), &clTilde); err != nil {
		t.Fatalf("unexpected unmarshal error: %v", err)
	}
	if len(clTilde.Path) != 1 || clTilde.Path[0] != "eu.europa.ec.eudi.pid.1~birth_date" {
		t.Errorf("tilde string was split incorrectly: %v", clTilde.Path)
	}

	// 2. Array format with multiple segments
	rawArray := `{"path":["eu.europa.ec.eudi.pid.1","family_name"]}`
	var clArray model.Claim
	if err := json.Unmarshal([]byte(rawArray), &clArray); err != nil {
		t.Fatalf("unexpected unmarshal error for array: %v", err)
	}
	expectedArray := []any{"eu.europa.ec.eudi.pid.1", "family_name"}
	if !reflect.DeepEqual(clArray.Path, expectedArray) {
		t.Errorf("expected %v, got %v", expectedArray, clArray.Path)
	}

	// 3. Array format with null and integer indices (DCQL compliance)
	rawDCQL := `{"path":["address",0,"locality",null]}`
	var clDCQL model.Claim
	if err := json.Unmarshal([]byte(rawDCQL), &clDCQL); err != nil {
		t.Fatalf("unexpected unmarshal error for DCQL array: %v", err)
	}
	if len(clDCQL.Path) != 4 {
		t.Fatalf("expected 4 elements, got %d", len(clDCQL.Path))
	}
	if clDCQL.Path[0] != "address" || clDCQL.Path[1] != float64(0) || clDCQL.Path[2] != "locality" || clDCQL.Path[3] != nil {
		t.Errorf("unexpected DCQL path: %v", clDCQL.Path)
	}
}

func TestPublicClaim_UnmarshalJSON_Tolerant(t *testing.T) {
	rawString := `{"path":"family_name"}`
	var pc model.PublicClaim
	if err := json.Unmarshal([]byte(rawString), &pc); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(pc.Path, []any{"family_name"}) {
		t.Errorf("expected [family_name], got %v", pc.Path)
	}

	rawArr := `{"path":["eu.europa.ec.eudi.pid.1","family_name"]}`
	if err := json.Unmarshal([]byte(rawArr), &pc); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(pc.Path, []any{"eu.europa.ec.eudi.pid.1", "family_name"}) {
		t.Errorf("expected array, got %v", pc.Path)
	}
}

func TestClaim_MarshalJSON_NonNil(t *testing.T) {
	cl := model.Claim{}
	b, err := json.Marshal(cl)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	if string(b) != `{"path":[]}` {
		t.Errorf("expected path to be empty array, got %s", string(b))
	}
}

func TestValidateClaimPath(t *testing.T) {
	tests := []struct {
		name    string
		path    []any
		wantErr bool
	}{
		{"empty array", []any{}, true},
		{"valid single string", []any{"family_name"}, false},
		{"valid mdoc path", []any{"eu.europa.ec.eudi.pid.1", "family_name"}, false},
		{"valid nested with int and null", []any{"address", 0, "street", nil}, false},
		{"empty string in path", []any{"address", ""}, true},
		{"negative integer", []any{"items", -1}, true},
		{"negative float", []any{"items", float64(-2)}, true},
		{"non-integer float", []any{"items", 3.14}, true},
		{"unsupported bool", []any{"items", true}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := model.ValidateClaimPath(tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateClaimPath() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateClaimPathForFormat(t *testing.T) {
	tests := []struct {
		name    string
		format  string
		path    []any
		wantErr bool
	}{
		{"mso_mdoc valid 2 elements", "mso_mdoc", []any{"eu.europa.ec.eudi.pid.1", "place_of_birth"}, false},
		{"mso_mdoc uppercase format", "MSO_MDOC", []any{"eu.europa.ec.eudi.pid.1", "family_name"}, false},
		{"mso_mdoc 1 element", "mso_mdoc", []any{"place_of_birth"}, true},
		{"mso_mdoc 3 elements", "mso_mdoc", []any{"eu.europa.ec.eudi.pid.1", "place_of_birth", "country"}, true},
		{"mso_mdoc non-string namespace", "mso_mdoc", []any{123, "family_name"}, true},
		{"mso_mdoc non-string element", "mso_mdoc", []any{"eu.europa.ec.eudi.pid.1", 456}, true},
		{"dc+sd-jwt 1 element", "dc+sd-jwt", []any{"family_name"}, false},
		{"dc+sd-jwt 2 elements nested", "dc+sd-jwt", []any{"place_of_birth", "country"}, false},
		{"dc+sd-jwt 3 elements nested", "dc+sd-jwt", []any{"address", "street", "name"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := model.ValidateClaimPathForFormat(tt.format, tt.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateClaimPathForFormat(%s, %v) error = %v, wantErr %v", tt.format, tt.path, err, tt.wantErr)
			}
		})
	}
}

func TestFormatClaimPath_And_MatchesPath(t *testing.T) {
	cl := model.Claim{
		Path: []any{"eu.europa.ec.eudi.pid.1", "birth_date"},
	}

	formatted := cl.DisplayPath()
	expected := "eu.europa.ec.eudi.pid.1 › birth_date"
	if formatted != expected {
		t.Errorf("expected %q, got %q", expected, formatted)
	}

	// Matching tests
	if !cl.MatchesPath("birth_date") {
		t.Error("expected match for leaf 'birth_date'")
	}
	if !cl.MatchesPath("eu.europa.ec.eudi.pid.1") {
		t.Error("expected match for namespace 'eu.europa.ec.eudi.pid.1'")
	}
	if !cl.MatchesPath("eu.europa.ec.eudi.pid.1 › birth_date") {
		t.Error("expected match for formatted path")
	}
	if cl.MatchesPath("given_name") {
		t.Error("should not match 'given_name'")
	}
}

func TestToDCQLCredentials(t *testing.T) {
	// 1. mdoc credential conversion
	cMdoc := model.Credential{
		Format: "mso_mdoc",
		Type:   "eu.europa.ec.eudi.pid.1",
		Claims: []model.Claim{
			{
				Path: []any{"eu.europa.ec.eudi.pid.1", "age_over_18"},
				DisplayName: []model.LanguageString{
					{Lang: "fr", Value: "Majeur"},
				},
			},
		},
	}
	dcqlMdoc := model.ToDCQLCredential(cMdoc)
	if dcqlMdoc.Format != "mso_mdoc" {
		t.Errorf("expected format mso_mdoc, got %s", dcqlMdoc.Format)
	}
	if dcqlMdoc.Meta.DoctypeValue != "eu.europa.ec.eudi.pid.1" {
		t.Errorf("expected doctype_value eu.europa.ec.eudi.pid.1, got %s", dcqlMdoc.Meta.DoctypeValue)
	}
	if len(dcqlMdoc.Meta.VctValues) != 0 {
		t.Errorf("expected empty vct_values, got %v", dcqlMdoc.Meta.VctValues)
	}
	if len(dcqlMdoc.Claims) != 1 || len(dcqlMdoc.Claims[0].Path) != 2 {
		t.Fatalf("unexpected claims: %+v", dcqlMdoc.Claims)
	}

	// 2. sd-jwt credential conversion
	cSdJwt := model.Credential{
		Format: "dc+sd-jwt",
		Type:   "urn:eudi:pid:1",
		Claims: []model.Claim{
			{
				Path: []any{"place_of_birth", "country"},
				DisplayName: []model.LanguageString{
					{Lang: "fr", Value: "Pays de naissance"},
				},
			},
			{
				Path: []any{"nationalities", nil},
				DisplayName: []model.LanguageString{
					{Lang: "fr", Value: "Nationalités"},
				},
			},
		},
	}
	dcqlSdJwt := model.ToDCQLCredential(cSdJwt)
	if dcqlSdJwt.Format != "dc+sd-jwt" {
		t.Errorf("expected format dc+sd-jwt, got %s", dcqlSdJwt.Format)
	}
	if len(dcqlSdJwt.Meta.VctValues) != 1 || dcqlSdJwt.Meta.VctValues[0] != "urn:eudi:pid:1" {
		t.Errorf("expected vct_values ['urn:eudi:pid:1'], got %v", dcqlSdJwt.Meta.VctValues)
	}
	if dcqlSdJwt.Meta.DoctypeValue != "" {
		t.Errorf("expected empty doctype_value, got %s", dcqlSdJwt.Meta.DoctypeValue)
	}
	if len(dcqlSdJwt.Claims) != 2 {
		t.Fatalf("expected 2 claims, got %d", len(dcqlSdJwt.Claims))
	}

	// 3. Verify JSON output strictly omits displayName and contains only format, meta, claims
	creds := model.ToDCQLCredentials([]model.Credential{cSdJwt, cMdoc})
	data, err := json.Marshal(creds)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	jsonStr := string(data)
	if strings.Contains(jsonStr, "displayName") {
		t.Errorf("JSON output must NOT contain displayName: %s", jsonStr)
	}
	if !strings.Contains(jsonStr, `"vct_values":["urn:eudi:pid:1"]`) {
		t.Errorf("expected vct_values in JSON: %s", jsonStr)
	}
	if !strings.Contains(jsonStr, `"doctype_value":"eu.europa.ec.eudi.pid.1"`) {
		t.Errorf("expected doctype_value in JSON: %s", jsonStr)
	}
}

func TestNormalizeFreeText(t *testing.T) {
	cases := map[string]string{
		"single line":                 "single line",
		"first line\nsecond line":     "first line second line",
		"first\r\n\r\n  second  \r\n": "first second",
		"a\u2028b\u2029c\u0085d":      "a b c d",
		"  keeps its outer spaces  ":  "  keeps its outer spaces  ", // no line break: unchanged
	}
	for in, want := range cases {
		if got := model.NormalizeFreeText(in); got != want {
			t.Errorf("model.NormalizeFreeText(%q) = %q, want %q", in, got, want)
		}
		if strings.ContainsAny(model.NormalizeFreeText(in), "\r\n") {
			t.Errorf("a line break survived in %q", in)
		}
	}
	if err := model.CheckFreeText(model.NormalizeFreeText("Open an account\nand verify the holder")); err != nil {
		t.Errorf("a text typed on two lines must be accepted once normalised: %v", err)
	}
	if err := model.CheckFreeText("two\nlines"); err == nil {
		t.Error("a line break that reaches the check must still be refused")
	}
}
