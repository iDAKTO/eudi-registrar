// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// A cursor is text that a caller sends back: only a readable identifier is accepted, so that
// neither storage ever receives bytes it cannot compare.
func TestDecodeWRPCursor_AcceptsOnlyAReadableIdentifier(t *testing.T) {
	enc := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

	got, err := DecodeWRPCursor(EncodeWRPCursor("FR-SIREN-000000018"))
	if err != nil || got != "FR-SIREN-000000018" {
		t.Fatalf("round trip = %q, %v", got, err)
	}
	if got, err := DecodeWRPCursor(""); err != nil || got != "" {
		t.Fatalf("empty cursor = %q, %v", got, err)
	}

	refused := map[string]string{
		"not base64":         "!!!",
		"unpadded base64":    "bm9wZQ",
		"bytes, not text":    "NOPE",
		"invalid UTF-8":      enc([]byte{0xff, 0xfe, 0x41}),
		"control character":  enc([]byte("FR-1\x00")),
		"line break":         enc([]byte("FR-1\nFR-2")),
		"empty after decode": enc(nil) + "====",
		"too long":           enc([]byte(strings.Repeat("A", maxCursorIdentifierBytes+1))),
	}
	for name, cursor := range refused {
		if _, err := DecodeWRPCursor(cursor); !errors.Is(err, ErrInvalidCursor) {
			t.Errorf("%s: DecodeWRPCursor(%q) error = %v, want ErrInvalidCursor", name, cursor, err)
		}
	}
}
