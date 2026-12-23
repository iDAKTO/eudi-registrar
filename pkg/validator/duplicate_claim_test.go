// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator_test

import (
	"testing"

	"eudi-registrar/pkg/model"
)

// The same attribute path twice in one credential of a use is refused; the same path in two
// credentials, or two different paths, is not.
func TestClaimPaths_TheSamePathTwiceInACredentialIsRefused(t *testing.T) {
	cases := []struct {
		name   string
		claims []model.Claim
		fail   bool
	}{
		{"distinct", []model.Claim{{Path: []any{"given_name"}}, {Path: []any{"family_name"}}}, false},
		{"twice", []model.Claim{{Path: []any{"birthdate"}}, {Path: []any{"given_name"}}, {Path: []any{"birthdate"}}}, true},
		{"nested twice", []model.Claim{{Path: []any{"address", "street"}}, {Path: []any{"address", "street"}}}, true},
		{"prefix is another path", []model.Claim{{Path: []any{"address"}}, {Path: []any{"address", "street"}}}, false},
		{"null element", []model.Claim{{Path: []any{"nationalities", nil}}, {Path: []any{"nationalities", nil}}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wrp := fieldFormatWRP()
			wrp.Services[0].IntendedUses[0].Credentials[0].Claims = tc.claims
			failed := false
			for _, c := range defaultValidator(t).ValidateWRP(wrp) {
				if c.ID == "claim_path_unique" && c.Result == "FAIL" && c.Blocking {
					failed = true
				}
			}
			if failed != tc.fail {
				t.Errorf("refused = %v, want %v", failed, tc.fail)
			}
		})
	}
	// The same path in two credentials of the use is fine.
	wrp := fieldFormatWRP()
	first := wrp.Services[0].IntendedUses[0].Credentials[0]
	second := first
	second.Type = first.Type + ".other"
	wrp.Services[0].IntendedUses[0].Credentials = []model.Credential{first, second}
	for _, c := range defaultValidator(t).ValidateWRP(wrp) {
		if c.ID == "claim_path_unique" && c.Result == "FAIL" {
			t.Errorf("the same path in two credentials must not be refused: %s", c.Detail)
		}
	}
}
