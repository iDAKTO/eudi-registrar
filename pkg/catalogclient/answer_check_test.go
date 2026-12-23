// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package catalogclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func validateQuestion() *ValidateRequest {
	return &ValidateRequest{Credentials: []DCQLCredential{{ID: "cred_0", Claims: []DCQLClaim{{ID: "claim_0_0", Path: []any{"a", 0, nil}}}}}}
}

// An answer out of bounds is an error of the client, whatever the caller does with it.
func TestValidate_RefusesAnAnswerOutOfBounds(t *testing.T) {
	answers := map[string]string{
		"long version":        `{"catalog_version":"` + strings.Repeat("v", 500) + `","credentials":[]}`,
		"too many credential": `{"catalog_version":"v1","credentials":[{"id":"cred_0"},{"id":"cred_1"}]}`,
		"foreign identifier":  `{"catalog_version":"v1","credentials":[{"id":"other"}]}`,
		"too many claims":     `{"catalog_version":"v1","credentials":[{"id":"cred_0","claims":[{"path":["a"],"status":"ok"},{"path":["b"],"status":"ok"}]}]}`,
		"negative index":      `{"catalog_version":"v1","credentials":[{"id":"cred_0","claims":[{"path":[-1],"status":"ok"}]}]}`,
		"object in a path":    `{"catalog_version":"v1","credentials":[{"id":"cred_0","claims":[{"path":[{"a":1}],"status":"ok"}]}]}`,
	}
	for name, body := range answers {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer srv.Close()
			c, _ := NewClient(Config{BaseURL: srv.URL})
			if _, err := c.Validate(context.Background(), validateQuestion()); !errors.Is(err, ErrInvalidAnswer) {
				t.Fatalf("expected ErrInvalidAnswer, got %v", err)
			}
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"catalog_version":"2026.10.15","credentials":[{"id":"cred_0","known_doctype":true,"claims":[{"path":["a",0,null],"status":"ok"}]}]}`))
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL})
	if _, err := c.Validate(context.Background(), validateQuestion()); err != nil {
		t.Fatalf("a regular answer must be accepted: %v", err)
	}
}

// The text of a catalogue error is quoted: it cannot add lines or forge entries in a log.
func TestErrorBodyIsQuoted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom\n2026/12/22 [ERROR] forged line"))
	}))
	defer srv.Close()
	c, _ := NewClient(Config{BaseURL: srv.URL})
	_, err := c.Validate(context.Background(), validateQuestion())
	if err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), `\n`) {
		t.Fatalf("the error text must be quoted, got %q", err)
	}
	_, err = c.ListAttestations(context.Background())
	if err == nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("the error text must be quoted, got %q", err)
	}
}

// An answer with fewer claims than were asked is refused (the claims left out would never be
// checked), and the claims are matched by path, not by position.
func TestCheckValidateResponse_ClaimsAreMatchedByPathAndNoneIsLeftOut(t *testing.T) {
	asked := &ValidateRequest{Credentials: []DCQLCredential{{ID: "cred_0", Claims: []DCQLClaim{
		{Path: []any{"family_name"}}, {Path: []any{"given_name"}}, {Path: []any{"address", "city"}},
	}}}}
	answer := func(paths ...[]any) *ValidateResponse {
		vc := ValidatedCredential{ID: "cred_0", KnownDoctype: true, FormatMatches: true}
		for _, p := range paths {
			vc.Claims = append(vc.Claims, ValidatedClaim{Path: p, Status: "ok"})
		}
		return &ValidateResponse{CatalogVersion: "v1", Credentials: []ValidatedCredential{vc}}
	}
	if err := CheckValidateResponse(asked, answer([]any{"family_name"}, []any{"given_name"})); !errors.Is(err, ErrInvalidAnswer) {
		t.Errorf("a shorter answer must be refused, got %v", err)
	}
	if err := CheckValidateResponse(asked, answer([]any{"family_name"}, []any{"given_name"}, []any{"other"})); !errors.Is(err, ErrInvalidAnswer) {
		t.Errorf("an answer about another claim must be refused, got %v", err)
	}
	if err := CheckValidateResponse(asked, answer([]any{"family_name"}, []any{"family_name"}, []any{"given_name"})); !errors.Is(err, ErrInvalidAnswer) {
		t.Errorf("one claim answered twice and another not at all must be refused, got %v", err)
	}
	reordered := answer([]any{"address", "city"}, []any{"family_name"}, []any{"given_name"})
	if err := CheckValidateResponse(asked, reordered); err != nil {
		t.Fatalf("a complete answer in another order is accepted: %v", err)
	}
	idx, err := MatchClaims(asked.Credentials[0].Claims, reordered.Credentials[0].Claims)
	if err != nil || idx[0] != 1 || idx[1] != 2 || idx[2] != 0 {
		t.Errorf("claims must be matched by path: %v %v", idx, err)
	}
}

// The answer of the version endpoint is held to the same bounds as the others: a version that is
// not a short token is not believed.
func TestGetVersion_RefusesAnAnswerOutOfBounds(t *testing.T) {
	for name, body := range map[string]string{
		"long version":                      `{"catalog_version":"` + strings.Repeat("v", 500) + `"}`,
		"version with a bidirectional mark": `{"catalog_version":"v1\u202e"}`,
		"too many doctypes":                 `{"catalog_version":"v1","doctypes":[` + strings.Repeat(`"x",`, 6000) + `"x"]}`,
		"doctype too long":                  `{"catalog_version":"v1","doctypes":["` + strings.Repeat("x", 500) + `"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer srv.Close()
			c, _ := NewClient(Config{BaseURL: srv.URL})
			if _, err := c.GetVersion(context.Background()); !errors.Is(err, ErrInvalidAnswer) {
				t.Fatalf("expected ErrInvalidAnswer, got %v", err)
			}
		})
	}
}

// The path of an answered claim replaces the declared one, and is stored and signed: its elements
// follow the rule of a declared path element (no control, bidirectional, zero-width or separator
// character, no markup, no space), not only the rule for control characters.
func TestCheckValidateResponse_RefusesAnUnsafeClaimPath(t *testing.T) {
	for name, element := range map[string]string{
		"bidirectional mark": "a\u202eb",
		"zero-width":         "a\u200bb",
		"line separator":     "a\u2028b",
		"markup":             "<a",
		"space":              "a b",
		"control":            "a\u0007b",
	} {
		t.Run(name, func(t *testing.T) {
			question := &ValidateRequest{Credentials: []DCQLCredential{{ID: "cred_0", Claims: []DCQLClaim{{ID: "claim_0_0", Path: []any{element, 0, nil}}}}}}
			answer := &ValidateResponse{CatalogVersion: "v1", Credentials: []ValidatedCredential{{ID: "cred_0", Claims: []ValidatedClaim{{Path: []any{element, 0, nil}, Status: "ok"}}}}}
			if err := CheckValidateResponse(question, answer); !errors.Is(err, ErrInvalidAnswer) {
				t.Fatalf("a path element %q must be refused, got %v", element, err)
			}
		})
	}
	question := &ValidateRequest{Credentials: []DCQLCredential{{ID: "cred_0", Claims: []DCQLClaim{{ID: "claim_0_0", Path: []any{"eu.europa.ec.eudi.pid.1", "family_name", "é-ñ_1"}}}}}}
	answer := &ValidateResponse{CatalogVersion: "v1", Credentials: []ValidatedCredential{{ID: "cred_0", Claims: []ValidatedClaim{{Path: []any{"eu.europa.ec.eudi.pid.1", "family_name", "é-ñ_1"}, Status: "ok"}}}}}
	if err := CheckValidateResponse(question, answer); err != nil {
		t.Fatalf("an ordinary path must be accepted: %v", err)
	}
}
