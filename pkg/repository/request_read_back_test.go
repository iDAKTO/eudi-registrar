// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"errors"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// nestedPath returns a claim path whose only element is an array nested depth levels deep.
func nestedPath(depth int) []any {
	var v any = "x"
	for i := 0; i < depth; i++ {
		v = []any{v}
	}
	return []any{v}
}

func requestWithClaimPath(id string, path []any) *model.Request {
	req := openIdentityRequest(id, "FR-SIREN-READBACK", "filer@example.org", "")
	req.Proposed.Services = []model.WalletRelyingPartyService{{
		ServiceIdentifier: "svc-1",
		IntendedUses: []model.IntendedUse{{
			Credentials: []model.Credential{{Format: "dc+sd-jwt", Type: "urn:test:1", Claims: []model.Claim{{Path: path}}}},
		}},
	}}
	return req
}

// A request is written only if it can be read back: a record that the decoder refuses (here a
// claim path nested so deeply that the stored form is one level beyond the decoder's limit) is
// refused, in both stores, and nothing is stored. A request of the deepest ordinary shape is stored.
func TestSaveRequestRefusesARecordThatCannotBeReadBack(t *testing.T) {
	for _, fix := range getRepoFixtures(t) {
		t.Run(fix.Name, func(t *testing.T) {
			repo, cleanup := fix.Setup(t)
			defer cleanup()

			// The decoder accepts 10,000 levels; the request adds its own around the path.
			err := repo.SaveRequest(requestWithClaimPath("req-deep", nestedPath(9991)))
			if !errors.Is(err, repository.ErrUnreadableRecord) {
				t.Fatalf("SaveRequest of a record that cannot be read back: %v, want ErrUnreadableRecord", err)
			}
			if got, _ := repo.GetRequest("req-deep"); got != nil {
				t.Errorf("the refused request was stored: %+v", got)
			}
			// Nothing is left that a listing would trip on.
			if _, _, err := repo.ListRequests(repository.RequestFilter{}); err != nil {
				t.Errorf("ListRequests after the refusal: %v", err)
			}

			if err := repo.SaveRequest(requestWithClaimPath("req-ok", nestedPath(5))); err != nil {
				t.Fatalf("SaveRequest of an ordinary record: %v", err)
			}
			if got, err := repo.GetRequest("req-ok"); err != nil || got == nil {
				t.Errorf("GetRequest of the stored request: %v, %v", got, err)
			}
		})
	}
}
