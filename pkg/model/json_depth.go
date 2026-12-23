// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"errors"
	"fmt"
)

// MaxDeclarationJSONDepth bounds the nesting of the JSON body of a declaration. The deepest
// declaration of the seed data is 11 levels deep; the decoder of encoding/json stops at 10,000,
// and a record that is stored one level deeper than what was decoded can then no longer be read.
const MaxDeclarationJSONDepth = 32

// ErrJSONTooDeep is returned for a JSON document that nests objects or arrays too deeply.
var ErrJSONTooDeep = errors.New("JSON nested too deeply")

// CheckJSONDepth returns ErrJSONTooDeep when raw nests objects and arrays more than max levels
// deep. It reads the brackets only (those inside strings do not count) and does not validate
// the document.
func CheckJSONDepth(raw []byte, max int) error {
	depth := 0
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			switch c {
			case '\\':
				i++
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '[', '{':
			if depth++; depth > max {
				return fmt.Errorf("%w: more than %d levels", ErrJSONTooDeep, max)
			}
		case ']', '}':
			depth--
		}
	}
	return nil
}
