// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Package testpki generates a throwaway PKI for tests (see package devpki).
//
// It is only imported from _test.go files, so it is never linked into the registrar.
package testpki

import (
	"path/filepath"
	"testing"

	"eudi-registrar/pkg/devpki"
)

// Generate writes a throwaway PKI (certs/, keys/, crl/) under baseDir.
func Generate(t testing.TB, baseDir string) {
	t.Helper()
	if err := devpki.Generate(baseDir); err != nil {
		t.Fatalf("generating test PKI: %v", err)
	}
}

// Dir generates a throwaway PKI in a temporary directory of the test and
// returns its absolute path.
func Dir(t testing.TB) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "testpki")
	Generate(t, dir)
	return dir
}
