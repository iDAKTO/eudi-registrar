// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"eudi-registrar/pkg/i18n"
)

// The review file does not point to screenshots unless a directory is given.
func TestReviewFileHasNoScreenshotColumnByDefault(t *testing.T) {
	c, err := i18n.Load(os.DirFS("../../pkg/i18n/locales"), ".")
	if err != nil {
		t.Fatal(err)
	}
	var plain, withShots bytes.Buffer
	if err := writeReview(&plain, c, "el", ""); err != nil {
		t.Fatal(err)
	}
	if err := writeReview(&withShots, c, "el", "proofs/i18n/captures"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.String(), "proofs/") || strings.Contains(plain.String(), "screenshots") {
		t.Fatal("the default review file points to screenshots")
	}
	if !strings.Contains(withShots.String(), "proofs/i18n/captures") {
		t.Fatal("the screenshots column is missing when a directory is given")
	}
}
