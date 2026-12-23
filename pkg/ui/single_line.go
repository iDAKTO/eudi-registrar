// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import "eudi-registrar/pkg/model"

// singleLineRefusalKey is the catalogue key of the answer to a one-line field that holds a control
// character, a line break or an invisible or bidirectional formatting character.
const singleLineRefusalKey = "server.operator.line_invalid_characters"

// singleLineRefusal returns the catalogue key of the reason why a value of a one-line field (a
// reference, a short reason, an address) is refused, "" when all of them are accepted. The fields
// that take a text on several lines (comments, the reason and the assessment of the life-cycle
// form) use commentRefusal instead.
func singleLineRefusal(values ...string) string {
	for _, v := range values {
		if model.CheckSingleLine(v) != nil {
			return singleLineRefusalKey
		}
	}
	return ""
}
