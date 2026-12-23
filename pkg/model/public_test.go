// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestProjectToPublic_WhitelistAndSchemaConformity(t *testing.T) {
	// 1. Compile TS5 JSON Schema
	schemaPath, err := filepath.Abs("../../spec/ts5/data-model.schema.json")
	if err != nil {
		t.Fatalf("resolving schema path: %v", err)
	}
	rawSchema, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("reading schema file: %v", err)
	}
	var schemaMap map[string]any
	if err := json.Unmarshal(rawSchema, &schemaMap); err != nil {
		t.Fatalf("unmarshalling schema: %v", err)
	}
	// Upstream spec/ts5/data-model.schema.json has an erratum where path is typed as "string"
	// but described as "A non-empty array of strings, nulls and non-negative integers" (TS5 Table 2.4.2).
	// Adjust in-memory Claim.properties.path.type to allow array without touching spec/ files on disk.
	if defs, ok := schemaMap["definitions"].(map[string]any); ok {
		if claim, ok := defs["Claim"].(map[string]any); ok {
			if props, ok := claim["properties"].(map[string]any); ok {
				if pathProp, ok := props["path"].(map[string]any); ok {
					pathProp["type"] = []any{"string", "array"}
				}
			}
		}
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("file:///ts5/data-model.schema.json", schemaMap); err != nil {
		t.Fatalf("adding in-memory schema: %v", err)
	}
	sch, err := c.Compile("file:///ts5/data-model.schema.json")
	if err != nil {
		t.Fatalf("compiling TS5 schema: %v", err)
	}

	// 2. Load all seed WRP files strictly from data/seed/wrp/
	seedDir, err := filepath.Abs("../../data/seed/wrp")
	if err != nil {
		t.Fatalf("resolving seed dir: %v", err)
	}
	entries, err := os.ReadDir(seedDir)
	if err != nil {
		t.Fatalf("reading seed dir: %v", err)
	}

	forbiddenKeys := []string{
		`"postalAddress"`,
		`"streetAddress"`,
		`"postalCode"`,
		`"locality"`,
		`"legalRepresentative"`,
		`"noOtherNationalRegistration"`,
		`"evidence"`,
		`"statusHistory"`,
		`"proportionalityAssessment"`,
		`"notifiedWrpAt"`,
		`"notifiedProvidersAt"`,
		`"displayName"`, // Internal claim display names stripped from public TS5 JSON
	}

	seedCount := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		seedCount++
		filePath := filepath.Join(seedDir, entry.Name())
		raw, err := os.ReadFile(filePath)
		if err != nil {
			t.Fatalf("reading %s: %v", entry.Name(), err)
		}

		var wrp model.WalletRelyingParty
		if err := json.Unmarshal(raw, &wrp); err != nil {
			t.Fatalf("unmarshalling %s: %v", entry.Name(), err)
		}

		// Perform explicit whitelist projection
		pub := model.ProjectToPublic(&wrp)
		if pub == nil {
			t.Fatalf("ProjectToPublic returned nil for %s", entry.Name())
		}

		pubJSON, err := json.MarshalIndent(pub, "", "  ")
		if err != nil {
			t.Fatalf("marshalling public WRP for %s: %v", entry.Name(), err)
		}
		jsonStr := string(pubJSON)

		// A. Check that none of the forbidden keys appear anywhere in the serialized JSON
		for _, key := range forbiddenKeys {
			if strings.Contains(jsonStr, key) {
				t.Errorf("forbidden key %s found in public projection of %s:\n%s", key, entry.Name(), jsonStr)
			}
		}

		// B. Validate public projection against spec/ts5/data-model.schema.json
		var vData any
		if err := json.Unmarshal(pubJSON, &vData); err != nil {
			t.Fatalf("unmarshalling for schema check: %v", err)
		}
		if err := sch.Validate(vData); err != nil {
			t.Errorf("public projection of %s failed TS5 schema validation: %v\nJSON:\n%s", entry.Name(), err, jsonStr)
		}
	}

	if seedCount < 4 {
		t.Errorf("expected at least 4 seed files tested, tested %d", seedCount)
	}
}
