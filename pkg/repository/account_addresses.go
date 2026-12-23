// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"fmt"
	"log"
	"sort"
)

// NonASCIIAccountEmails returns the stored e-mail addresses of the accounts that hold a
// character other than ASCII. Addresses are ASCII only since accounts are matched by their
// normalised address; an account stored before that rule may be impossible to find by the
// address its user signs in with (or an Entra user whose address is not ASCII cannot be invited).
func NonASCIIAccountEmails(repo Repository) ([]string, error) {
	users, err := repo.ListUsers()
	if err != nil {
		return nil, fmt.Errorf("listing the accounts: %w", err)
	}
	var found []string
	for _, u := range users {
		if !IsASCII(u.Email) {
			found = append(found, u.Email)
		}
	}
	sort.Strings(found)
	return found, nil
}

// WarnNonASCIIAccounts logs, as a warning at start-up, the accounts whose stored address is not
// ASCII, so that an administrator can correct or replace them.
func WarnNonASCIIAccounts(repo Repository) {
	found, err := NonASCIIAccountEmails(repo)
	if err != nil {
		log.Printf("[WARN] checking the account addresses: %v", err)
		return
	}
	if len(found) == 0 {
		return
	}
	log.Printf("[WARN] %d account(s) have a stored e-mail address that is not ASCII and are matched by that exact address only (an address with the ASCII letters never reaches them): %v", len(found), found)
}
