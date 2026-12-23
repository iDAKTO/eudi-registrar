// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// nestedDeclaration is a declaration whose claim path is nested depth arrays deep.
func nestedDeclaration(depth int) string {
	return `{"services":[{"credentials":[{"claims":[{"path":` +
		strings.Repeat("[", depth) + `"x"` + strings.Repeat("]", depth) + `}]}]}]}`
}

func TestCheckJSONDepth(t *testing.T) {
	const max = 5
	for name, tc := range map[string]struct {
		raw  string
		deep bool
	}{
		"scalar":                   {`"x"`, false},
		"empty object":             {`{}`, false},
		"exactly the limit":        {`[[[[[1]]]]]`, false},
		"one beyond the limit":     {`[[[[[[1]]]]]]`, true},
		"objects count too":        {`{"a":{"b":{"c":{"d":{"e":{"f":1}}}}}}`, true},
		"brackets inside a string": {`["[[[[[[[[[[[[", "]]]]]", "\"[[[[[[[["]`, false},
		"escaped quote in string":  {`["a\"[[[[[[[[[[[[", {"k":1}]`, false},
		"unbalanced input":         {`[[[[[[[[`, true},
	} {
		t.Run(name, func(t *testing.T) {
			err := model.CheckJSONDepth([]byte(tc.raw), max)
			if tc.deep != errors.Is(err, model.ErrJSONTooDeep) {
				t.Errorf("CheckJSONDepth(%q, %d) = %v, want too deep: %v", tc.raw, max, err, tc.deep)
			}
		})
	}
}

// The bound sits far below the decoder's own (10,000) and well above the deepest declaration of
// the seed data.
func TestMaxDeclarationJSONDepth(t *testing.T) {
	if model.MaxDeclarationJSONDepth > 100 {
		t.Errorf("MaxDeclarationJSONDepth = %d: not far below the decoder's limit", model.MaxDeclarationJSONDepth)
	}
	deepest := 0
	for _, f := range []string{"FR-SIREN-000000018", "FR-SIREN-000000034", "FR-SIREN-000000059"} {
		raw, err := os.ReadFile("../../data/seed/wrp/" + f + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		if d := jsonDepth(v); d > deepest {
			deepest = d
		}
		if err := model.CheckJSONDepth(raw, model.MaxDeclarationJSONDepth); err != nil {
			t.Errorf("seed %s: %v", f, err)
		}
	}
	if model.MaxDeclarationJSONDepth < 2*deepest {
		t.Errorf("MaxDeclarationJSONDepth = %d leaves less than a factor of two above the seed's %d", model.MaxDeclarationJSONDepth, deepest)
	}
	if err := model.CheckJSONDepth([]byte(nestedDeclaration(9991)), model.MaxDeclarationJSONDepth); !errors.Is(err, model.ErrJSONTooDeep) {
		t.Errorf("a claim path nested 9,991 deep: %v, want ErrJSONTooDeep", err)
	}
}

func jsonDepth(v any) int {
	d := 0
	switch x := v.(type) {
	case map[string]any:
		for _, c := range x {
			if n := jsonDepth(c); n > d {
				d = n
			}
		}
		return d + 1
	case []any:
		for _, c := range x {
			if n := jsonDepth(c); n > d {
				d = n
			}
		}
		return d + 1
	}
	return 0
}
