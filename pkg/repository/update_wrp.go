// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"errors"
	"fmt"

	"eudi-registrar/pkg/model"
)

// updateAttempts is how many times UpdateWRP reads the record again after a write conflict.
const updateAttempts = 4

// UpdateWRP changes one organisation in place under the optimistic lock of SaveWRP: it reads the
// record, applies mutate and saves it. When another write got there first (ErrConflict) it reads
// the record again and applies mutate to the newer one, so a write of something the registrar
// records about the record (a key delivery, the date a notice was delivered) neither overwrites a
// concurrent change nor is lost. mutate reports whether it changed anything; nothing is saved
// otherwise. A record that does not exist is ErrNotFound.
//
// Such a write raises the stored version but not the registered content: a request is current as
// long as the content is the one it was prepared on (model.WalletRelyingParty.ContentDigest).
func UpdateWRP(repo Repository, identifier string, mutate func(*model.WalletRelyingParty) bool) error {
	var err error
	for attempt := 0; attempt < updateAttempts; attempt++ {
		var wrp *model.WalletRelyingParty
		wrp, err = repo.GetWRP(identifier)
		if err != nil {
			return err
		}
		if wrp == nil {
			return ErrNotFound
		}
		if !mutate(wrp) {
			return nil
		}
		err = repo.SaveWRP(wrp)
		if !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return fmt.Errorf("saving %s after %d attempts: %w", identifier, updateAttempts, err)
}
