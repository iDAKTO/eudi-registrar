// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package config

import (
	"strings"
	"testing"
)

// A secret of exactly 32 characters is used as the key as it is: it is reported, and reported more
// strongly when it has little variety. Every other value is derived with a stretching function or
// decoded, and gets no warning.
func TestKEKWarning(t *testing.T) {
	cases := []struct {
		name, secret string
		warn         bool
		low          bool
	}{
		{"empty", "", false, false},
		{"passphrase of another length", "a long passphrase that is stretched", false, false},
		{"base64 of 32 random bytes", "ZmFrZS1rZXktZm9yLXRlc3Rpbmctb25seS0hISE=", false, false},
		{"32 characters of low variety", "abababababababababababababababab", true, true},
		{"32 characters of high variety", "q7Zk2mV9xR4tB8nC5wD1jF6hG3sL0pYe", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := kekWarning(tc.secret)
			if (w != "") != tc.warn {
				t.Fatalf("warning %q, want a warning: %v", w, tc.warn)
			}
			if strings.Contains(w, "different characters") != tc.low {
				t.Errorf("low variety mention: %q", w)
			}
		})
	}
}
