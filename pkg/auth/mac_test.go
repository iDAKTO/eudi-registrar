// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import "testing"

func TestMAC(t *testing.T) {
	s := NewService(nil, "a-secret-for-the-test")
	code := s.MAC("flash", "success", "key", "a@example.org")
	if !s.VerifyMAC(code, "flash", "success", "key", "a@example.org") {
		t.Fatal("a MAC does not verify")
	}
	for name, ok := range map[string]bool{
		"other purpose": s.VerifyMAC(code, "other", "success", "key", "a@example.org"),
		"other part":    s.VerifyMAC(code, "flash", "success", "key", "b@example.org"),
		"fewer parts":   s.VerifyMAC(code, "flash", "success", "key"),
		"moved byte":    s.VerifyMAC(s.MAC("flash", "ab", "c"), "flash", "a", "bc"),
		"empty":         s.VerifyMAC("", "flash", "success", "key", "a@example.org"),
		"other key":     NewService(nil, "another-secret").VerifyMAC(code, "flash", "success", "key", "a@example.org"),
	} {
		if ok {
			t.Errorf("%s: the MAC verifies", name)
		}
	}
	if code == s.GenerateCSRFToken("flash") || code == s.GenerateCSRFToken("success") {
		t.Error("a MAC equals a CSRF token")
	}
}
