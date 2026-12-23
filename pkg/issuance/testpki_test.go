// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance

import (
	"testing"

	"eudi-registrar/pkg/internal/testpki"
)

// GenerateTestPKI writes a throwaway demo PKI under baseDir (see pkg/internal/testpki).
func GenerateTestPKI(t *testing.T, baseDir string) {
	t.Helper()
	testpki.Generate(t, baseDir)
}
