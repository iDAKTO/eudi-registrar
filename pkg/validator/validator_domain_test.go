// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package validator

import (
	"strings"
	"testing"
)

func TestNormalizeAndValidateDomain(t *testing.T) {
	testCases := []struct {
		name        string
		input       string
		expected    string
		expectError bool
		errMsg      string
	}{
		{
			name:        "Valid simple domain",
			input:       "auth.example",
			expected:    "auth.example",
			expectError: false,
		},
		{
			name:        "Valid with trim and uppercase",
			input:       "  AUTH.Example  ",
			expected:    "auth.example",
			expectError: false,
		},
		{
			name:        "Valid IDN punycode",
			input:       "café.example",
			expected:    "xn--caf-dma.example",
			expectError: false,
		},
		{
			name:        "Wildcard rejected",
			input:       "*.example",
			expectError: true,
			errMsg:      "wildcard",
		},
		{
			name:        "Trailing dot rejected",
			input:       "auth.example.",
			expectError: true,
			errMsg:      "trailing dot",
		},
		{
			name:        "Localhost rejected",
			input:       "localhost",
			expectError: true,
			errMsg:      "localhost",
		},
		{
			name:        "Subdomain localhost rejected",
			input:       "test.localhost",
			expectError: true,
			errMsg:      "localhost",
		},
		{
			name:        "Single label without dot rejected",
			input:       "mybank",
			expectError: true,
			errMsg:      "at least one dot",
		},
		{
			name:        "IPv4 address rejected",
			input:       "192.168.1.1",
			expectError: true,
			errMsg:      "IP addresses",
		},
		{
			name:        "IPv6 address rejected",
			input:       "::1",
			expectError: true,
			errMsg:      "IP addresses",
		},
		{
			name:        "Label starting with hyphen rejected",
			input:       "-auth.example",
			expectError: true,
			errMsg:      "invalid characters",
		},
		{
			name:        "Label ending with hyphen rejected",
			input:       "auth-.example",
			expectError: true,
			errMsg:      "invalid characters",
		},
		{
			name:        "Label exceeding 63 chars rejected",
			input:       strings.Repeat("a", 64) + ".example",
			expectError: true,
			errMsg:      "longer than 63",
		},
		{
			name:        "Total length exceeding 253 chars rejected",
			input:       strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 63) + ".example",
			expectError: true,
			errMsg:      "longer than 253",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := NormalizeAndValidateDomain(tc.input)
			if tc.expectError {
				if err == nil {
					t.Fatalf("expected error for %q, got nil (result: %q)", tc.input, res)
				}
				if tc.errMsg != "" && !strings.Contains(err.Error(), tc.errMsg) {
					t.Errorf("expected error containing %q, got %v", tc.errMsg, err)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error for %q: %v", tc.input, err)
				}
				if res != tc.expected {
					t.Errorf("expected %q, got %q", tc.expected, res)
				}
			}
		})
	}
}

func TestValidateServiceDNSNames_LimitAndDeduplication(t *testing.T) {
	// Deduplication test
	input := []string{
		"auth.example",
		"  AUTH.example  ",
		"login.example",
	}
	res, err := ValidateServiceDNSNames(input)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(res) != 2 {
		t.Fatalf("expected 2 deduplicated domains, got %d: %v", len(res), res)
	}

	// Max 10 limit test
	elevenDomains := []string{
		"d1.example", "d2.example", "d3.example", "d4.example", "d5.example",
		"d6.example", "d7.example", "d8.example", "d9.example", "d10.example",
		"d11.example",
	}
	_, err = ValidateServiceDNSNames(elevenDomains)
	if err == nil {
		t.Fatal("expected error when declaring 11 domains, got nil")
	}
	if !strings.Contains(err.Error(), "10") {
		t.Errorf("expected error to mention 10, got: %v", err)
	}
}
