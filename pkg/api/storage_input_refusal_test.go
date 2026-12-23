// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// refusingSaveRepo makes the write of a request fail with a given error, also inside a
// transaction.
type refusingSaveRepo struct {
	repository.Repository
	err error
}

func (r refusingSaveRepo) SaveRequest(*model.Request) error { return r.err }

func (r refusingSaveRepo) WithTx(ctx context.Context, fn func(tx repository.Repository) error) error {
	return r.Repository.WithTx(ctx, func(tx repository.Repository) error {
		return fn(refusingSaveRepo{Repository: tx, err: r.err})
	})
}

// A storage that refuses a text (a NUL character) or a record that cannot be read back is
// refusing the input: the callers answer 400, never 500, on the JSON route and on the form of the
// portal, in both sign-in modes.
func TestStorageRefusalOfTheInputIsAnswered400(t *testing.T) {
	for name, cause := range map[string]error{
		"a NUL character":                   repository.ErrNULCharacter,
		"a record that cannot be read back": repository.ErrUnreadableRecord,
	} {
		t.Run(name, func(t *testing.T) {
			wrap := func(r repository.Repository) repository.Repository {
				return refusingSaveRepo{Repository: r, err: cause}
			}
			for _, mode := range signInModes {
				t.Run(mode, func(t *testing.T) {
					reg := newSignInRegisterServedBy(t, mode, wrap)
					doc := seedDeclaration(t)
					doc["identifier"] = "FR-SIREN-000000182"
					raw, _ := json.Marshal(doc)
					if code, body := postRaw(reg, "declarant", raw); code != http.StatusBadRequest {
						t.Errorf("JSON creation route: HTTP %d %.160q, want 400", code, body)
					}
					code, page := postRegistration(t, reg, replaced(validRegistration(), "id_value", "000000174"), "", "")
					if code != http.StatusBadRequest {
						t.Errorf("registration form: HTTP %d %.200q, want 400", code, page)
					}
				})
			}
		})
	}
}
