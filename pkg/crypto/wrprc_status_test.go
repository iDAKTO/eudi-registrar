// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package crypto

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

func TestBuildWRPRCStatusClaim_Formats(t *testing.T) {
	statusURL := "https://registrar.example.org/status/wrprc.jwt"

	// 1. Flat format
	claimFlat, err := BuildWRPRCStatusClaim(4, statusURL, "flat")
	if err != nil {
		t.Fatalf("unexpected error for flat: %v", err)
	}
	if claimFlat.Idx != "4" {
		t.Errorf("expected idx '4', got %q", claimFlat.Idx)
	}
	if claimFlat.URI != statusURL {
		t.Errorf("expected uri %q, got %q", statusURL, claimFlat.URI)
	}
	if claimFlat.StatusList != nil {
		t.Errorf("expected nil StatusList in flat format, got %+v", claimFlat.StatusList)
	}
	flatBytes, _ := json.Marshal(claimFlat)
	var flatMap map[string]any
	_ = json.Unmarshal(flatBytes, &flatMap)
	if _, ok := flatMap["status_list"]; ok {
		t.Errorf("flat JSON must not contain status_list, got: %s", string(flatBytes))
	}
	if flatMap["idx"] != "4" {
		t.Errorf("expected JSON idx '4', got %v", flatMap["idx"])
	}

	// 2. TSL format
	claimTSL, err := BuildWRPRCStatusClaim(7, statusURL, "tsl")
	if err != nil {
		t.Fatalf("unexpected error for tsl: %v", err)
	}
	if claimTSL.Idx != "" || claimTSL.URI != "" {
		t.Errorf("expected empty flat fields in TSL format, got idx=%q, uri=%q", claimTSL.Idx, claimTSL.URI)
	}
	if claimTSL.StatusList == nil {
		t.Fatalf("expected non-nil StatusList in TSL format")
	}
	if claimTSL.StatusList.Idx != 7 || claimTSL.StatusList.URI != statusURL {
		t.Errorf("expected status_list {idx: 7, uri: %q}, got %+v", statusURL, claimTSL.StatusList)
	}
	tslBytes, _ := json.Marshal(claimTSL)
	var tslMap map[string]any
	_ = json.Unmarshal(tslBytes, &tslMap)
	if _, ok := tslMap["idx"]; ok {
		t.Errorf("TSL JSON must not contain flat idx, got: %s", string(tslBytes))
	}

	// 3. Both format
	claimBoth, err := BuildWRPRCStatusClaim(9, statusURL, "both")
	if err != nil {
		t.Fatalf("unexpected error for both: %v", err)
	}
	if claimBoth.Idx != "9" || claimBoth.URI != statusURL {
		t.Errorf("expected flat idx '9' and uri, got %+v", claimBoth)
	}
	if claimBoth.StatusList == nil || claimBoth.StatusList.Idx != 9 || claimBoth.StatusList.URI != statusURL {
		t.Errorf("expected status_list matching flat, got %+v", claimBoth.StatusList)
	}

	// 4. Invalid format
	if _, err := BuildWRPRCStatusClaim(1, statusURL, "invalid"); err == nil {
		t.Error("expected error for invalid format, got nil")
	}
}

func TestParseWRPRCStatus_Table(t *testing.T) {
	tests := []struct {
		name        string
		input       any
		expectedIdx int
		expectedURI string
		expectErr   bool
		errContains string
	}{
		{
			name: "valid flat",
			input: map[string]any{
				"idx": "4",
				"uri": "https://registrar.example.org/status/wrprc.jwt",
			},
			expectedIdx: 4,
			expectedURI: "https://registrar.example.org/status/wrprc.jwt",
			expectErr:   false,
		},
		{
			name: "valid flat index 0",
			input: map[string]any{
				"idx": "0",
				"uri": "https://registrar.example.org/status/wrprc.jwt",
			},
			expectedIdx: 0,
			expectedURI: "https://registrar.example.org/status/wrprc.jwt",
			expectErr:   false,
		},
		{
			name: "valid TSL",
			input: map[string]any{
				"status_list": map[string]any{
					"idx": float64(12),
					"uri": "https://registrar.example.org/status/wrprc.jwt",
				},
			},
			expectedIdx: 12,
			expectedURI: "https://registrar.example.org/status/wrprc.jwt",
			expectErr:   false,
		},
		{
			name: "double coherent",
			input: map[string]any{
				"idx": "8",
				"uri": "https://registrar.example.org/status/wrprc.jwt",
				"status_list": map[string]any{
					"idx": float64(8),
					"uri": "https://registrar.example.org/status/wrprc.jwt",
				},
			},
			expectedIdx: 8,
			expectedURI: "https://registrar.example.org/status/wrprc.jwt",
			expectErr:   false,
		},
		{
			name: "double incoherent idx",
			input: map[string]any{
				"idx": "8",
				"uri": "https://registrar.example.org/status/wrprc.jwt",
				"status_list": map[string]any{
					"idx": float64(9),
					"uri": "https://registrar.example.org/status/wrprc.jwt",
				},
			},
			expectErr:   true,
			errContains: "status: flat and status_list disagree",
		},
		{
			name: "double incoherent uri",
			input: map[string]any{
				"idx": "8",
				"uri": "https://registrar.example.org/status/wrprc.jwt",
				"status_list": map[string]any{
					"idx": float64(8),
					"uri": "https://other.example.org/status/wrprc.jwt",
				},
			},
			expectErr:   true,
			errContains: "status: flat and status_list disagree",
		},
		{
			name: "idx entier a plat rejete",
			input: map[string]any{
				"idx": float64(4),
				"uri": "https://registrar.example.org/status/wrprc.jwt",
			},
			expectErr:   true,
			errContains: "flat idx must be a numeric string",
		},
		{
			name: "idx 04 a plat rejete",
			input: map[string]any{
				"idx": "04",
				"uri": "https://registrar.example.org/status/wrprc.jwt",
			},
			expectErr:   true,
			errContains: "^(0|[1-9][0-9]*)$",
		},
		{
			name: "idx negatif a plat rejete",
			input: map[string]any{
				"idx": "-1",
				"uri": "https://registrar.example.org/status/wrprc.jwt",
			},
			expectErr:   true,
			errContains: "^(0|[1-9][0-9]*)$",
		},
		{
			name: "uri http rejetee",
			input: map[string]any{
				"idx": "4",
				"uri": "http://registrar.example.org/status/wrprc.jwt",
			},
			expectErr:   true,
			errContains: "valid https URL",
		},
		{
			name:        "status absent / nil",
			input:       nil,
			expectErr:   true,
			errContains: "status claim is nil",
		},
		{
			name:        "empty status",
			input:       map[string]any{},
			expectErr:   true,
			errContains: "neither flat ('idx', 'uri') nor 'status_list' found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idx, uri, err := ParseWRPRCStatus(tt.input)
			if tt.expectErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.errContains)
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("expected error containing %q, got %q", tt.errContains, err.Error())
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if idx != tt.expectedIdx {
					t.Errorf("expected idx %d, got %d", tt.expectedIdx, idx)
				}
				if uri != tt.expectedURI {
					t.Errorf("expected uri %q, got %q", tt.expectedURI, uri)
				}
			}
		})
	}
}

func TestBuildWRPRCPayload_StatusFormats(t *testing.T) {
	wrp := &model.WalletRelyingParty{
		Identifier: "FR-SIREN-000000018",
		LegalName:  "Acme Bank",
		Country:    "FR",
	}
	service := &model.WalletRelyingPartyService{
		ServiceIdentifier: "srv-01",
		Entitlements:      []string{"Service_Provider"},
	}
	intendedUse := &model.IntendedUse{
		IntendedUseID: "use-01",
	}
	now := time.Now().UTC()
	publicURL := "https://registrar.example.org"

	// 1. Default (flat)
	payloadFlat, err := BuildWRPRCPayload(wrp, service, intendedUse, 3, publicURL, "", nil, "wrprc-01", now)
	if err != nil {
		t.Fatalf("BuildWRPRCPayload default failed: %v", err)
	}
	flatJSON, _ := json.Marshal(payloadFlat)
	var mFlat map[string]any
	_ = json.Unmarshal(flatJSON, &mFlat)
	stFlat := mFlat["status"].(map[string]any)
	if stFlat["idx"] != "3" {
		t.Errorf("expected status.idx = '3', got %v", stFlat["idx"])
	}
	if _, ok := stFlat["status_list"]; ok {
		t.Errorf("expected no status_list in flat payload, got %v", stFlat["status_list"])
	}

	// 2. Explicit "tsl"
	payloadTSL, err := BuildWRPRCPayload(wrp, service, intendedUse, 5, publicURL, "", nil, "wrprc-02", now, "tsl")
	if err != nil {
		t.Fatalf("BuildWRPRCPayload tsl failed: %v", err)
	}
	tslJSON, _ := json.Marshal(payloadTSL)
	var mTSL map[string]any
	_ = json.Unmarshal(tslJSON, &mTSL)
	stTSL := mTSL["status"].(map[string]any)
	slObj, ok := stTSL["status_list"].(map[string]any)
	if !ok {
		t.Fatalf("expected status_list object in TSL payload, got %+v", stTSL)
	}
	if slObj["idx"] != float64(5) {
		t.Errorf("expected status_list.idx = 5, got %v", slObj["idx"])
	}
	if _, ok := stTSL["idx"]; ok {
		t.Errorf("expected no flat idx in TSL payload, got %v", stTSL["idx"])
	}

	// 3. Explicit "both"
	payloadBoth, err := BuildWRPRCPayload(wrp, service, intendedUse, 7, publicURL, "", nil, "wrprc-03", now, "both")
	if err != nil {
		t.Fatalf("BuildWRPRCPayload both failed: %v", err)
	}
	bothJSON, _ := json.Marshal(payloadBoth)
	var mBoth map[string]any
	_ = json.Unmarshal(bothJSON, &mBoth)
	stBoth := mBoth["status"].(map[string]any)
	if stBoth["idx"] != "7" {
		t.Errorf("expected flat idx '7', got %v", stBoth["idx"])
	}
	slBoth, ok := stBoth["status_list"].(map[string]any)
	if !ok || slBoth["idx"] != float64(7) {
		t.Errorf("expected status_list.idx = 7, got %v", slBoth)
	}

	// 4. Test status parsing logic for both old TSL token and new flat token
	// Old TSL token simulation
	oldTSLPayload := `{"sub":"FR-SIREN-000000018","status":{"status_list":{"idx":42,"uri":"https://registrar.example.org/status/wrprc.jwt"}}}`
	oldB64 := base64.RawURLEncoding.EncodeToString([]byte(oldTSLPayload))
	oldJWT := "eyJhbGciOiJFUzI1NiJ9." + oldB64 + ".sig"

	partsOld := strings.Split(oldJWT, ".")
	bytesOld, _ := base64.RawURLEncoding.DecodeString(partsOld[1])
	var docOld map[string]any
	_ = json.Unmarshal(bytesOld, &docOld)
	idxOld, _, err := ParseWRPRCStatus(docOld["status"])
	if err != nil {
		t.Fatalf("failed to parse old TSL token status: %v", err)
	}
	if idxOld != 42 {
		t.Errorf("expected statusIndex 42 for old TSL token, got %d", idxOld)
	}

	// New flat token simulation
	newFlatPayload := `{"sub":"FR-SIREN-000000018","status":{"idx":"42","uri":"https://registrar.example.org/status/wrprc.jwt"}}`
	newB64 := base64.RawURLEncoding.EncodeToString([]byte(newFlatPayload))
	newJWT := "eyJhbGciOiJFUzI1NiJ9." + newB64 + ".sig"

	partsNew := strings.Split(newJWT, ".")
	bytesNew, _ := base64.RawURLEncoding.DecodeString(partsNew[1])
	var docNew map[string]any
	_ = json.Unmarshal(bytesNew, &docNew)
	idxNew, _, err := ParseWRPRCStatus(docNew["status"])
	if err != nil {
		t.Fatalf("failed to parse new flat token status: %v", err)
	}
	if idxNew != 42 {
		t.Errorf("expected statusIndex 42 for new flat token, got %d", idxNew)
	}
}
