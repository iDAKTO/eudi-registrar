// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"eudi-registrar/pkg/model"
)

// ValidateMailbox checks that value is exactly one bare e-mail address
// ("user@host"): no display name, no list, no control character, no space, no
// angle bracket, no address literal, and ASCII only (a configured address is written as it
// is). It applies the rule of model.NormalizeMailbox, which registration and sending share.
// A value that passes cannot add a header line or a second recipient.
func ValidateMailbox(value string) error {
	if value == "" || value != strings.TrimSpace(value) {
		return errors.New("empty address or surrounding white space")
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r > unicode.MaxASCII {
			return fmt.Errorf("character %q is not allowed in an address", r)
		}
	}
	if _, err := model.NormalizeMailbox(value); err != nil {
		return fmt.Errorf("not a single e-mail address: %w", err)
	}
	// A configured address is typed by an operator: its local part follows the rule of every
	// typed address.
	if err := model.CheckDeclaredLocalPart(value); err != nil {
		return fmt.Errorf("not a single e-mail address: %w", err)
	}
	return nil
}

// IsPlaceholderMailDomain reports whether the domain of an e-mail address is
// one that never receives mail: a name of model.ReservedNames, the one list that declared names
// and account addresses use too (the reserved top-level names and the example domains).
// A production registrar must not send mandatory notices to such an address.
func IsPlaceholderMailDomain(address string) bool {
	at := strings.LastIndex(address, "@")
	domain := strings.ToLower(strings.TrimSuffix(address[at+1:], "."))
	for _, reserved := range model.ReservedNames(true) {
		if domain == reserved || strings.HasSuffix(domain, "."+reserved) {
			return true
		}
	}
	return false
}
