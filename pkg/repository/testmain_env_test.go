// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"os"
	"testing"
)

// The registrar treats every environment that is not explicitly local, dev or
// test as production (see config.Environment). These tests use the generated
// development PKI and development features, so they declare a test environment.
// Tests that exercise production behaviour set ENV themselves (ENV has priority).
func TestMain(m *testing.M) {
	os.Setenv("REGISTRAR_ENV", "test")
	os.Exit(m.Run())
}
