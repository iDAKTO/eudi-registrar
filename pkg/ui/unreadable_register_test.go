// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"errors"
	"net/http"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// brokenRegisterRepo answers the listing of organisations with the error of a storage that holds a
// row it cannot read.
type brokenRegisterRepo struct{ repository.Repository }

func (brokenRegisterRepo) ListWRPs(repository.WRPFilter) ([]*model.WalletRelyingParty, string, error) {
	return nil, "", errors.New("the register holds an organisation row that cannot be read")
}

// The portal pages that list the organisations of the account say that the register cannot be
// read; an empty list would tell the declarant that the organisation does not exist.
func TestPortalPagesFailWhenTheRegisterCannotBeRead(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, func(r repository.Repository) repository.Repository { return brokenRegisterRepo{r} }, nil, nil)
	for _, target := range []string{"/declarant", "/declarant/certificates"} {
		if rec := e.do(http.MethodGet, target, "alice", nil); rec.Code != http.StatusInternalServerError {
			t.Errorf("GET %s: HTTP %d, want 500", target, rec.Code)
		}
	}
}
