// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrNULCharacter is returned by a write whose record or key holds a NUL character. PostgreSQL
// cannot store it in a text or in a JSON column (it answers with an error that is not the caller's
// to understand), and the file storage would keep it. It is the fault of the input, never of the
// storage: a caller that turns it into a refusal of the input (400) is right to.
var ErrNULCharacter = errors.New("the text holds a NUL character, which cannot be stored")

// hasNUL reports whether one of the values holds a NUL character. A look-up by such a value finds
// nothing, and does not ask the database.
func hasNUL(values ...string) bool {
	for _, v := range values {
		if strings.ContainsRune(v, 0) {
			return true
		}
	}
	return false
}

// checkNoNUL returns ErrNULCharacter when the record, written as JSON, holds a NUL character in
// any text or key.
func checkNoNUL(record any) error {
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encoding a record to check it: %w", err)
	}
	if jsonHoldsNULEscape(raw) {
		return ErrNULCharacter
	}
	return nil
}

// jsonHoldsNULEscape looks for the escape \u0000 in encoded JSON. A backslash that is itself
// escaped (the text "\u0000", written \\u0000) is not one.
func jsonHoldsNULEscape(raw []byte) bool {
	const escape = `\u0000`
	for i := 0; i+len(escape) <= len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		if string(raw[i:i+len(escape)]) == escape {
			return true
		}
		i++ // the character after a backslash is part of the same escape
	}
	return false
}

// ErrUnreadableRecord is returned by a write of a record that the reader of the storage would
// refuse to decode: it would sit in the storage and every listing that meets it would fail.
var ErrUnreadableRecord = errors.New("the record cannot be read back once stored")

// checkReadsBack decodes the encoded record the way the readers of the storage do and returns
// ErrUnreadableRecord when that fails.
func checkReadsBack(encoded []byte, into any) error {
	if err := json.Unmarshal(encoded, into); err != nil {
		return fmt.Errorf("%w: %v", ErrUnreadableRecord, err)
	}
	return nil
}
