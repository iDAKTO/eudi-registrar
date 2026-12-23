// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"fmt"
	"net/http"
	"testing"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// The portal refuses a filing from an account that already has the maximum number of open
// identity requests, like the API; the requests that merely name the account as a contact, and
// the requests of another account, do not count.
func TestSubmitRequest_RefusesAnAccountOverTheOpenRequestLimit(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &UIHandler{repo: repo}
	alice := &model.User{Username: "alice@example.org", Role: model.RoleDeclarant}

	file := func(id, account, contact string) {
		t.Helper()
		req := &model.Request{
			RequestID: id, Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview,
			SubmittedBy: account, WRPIdentifier: "FR-SIREN-" + id,
		}
		if contact != "" {
			req.Proposed.Contact = &model.ElectronicAddress{Email: contact}
		}
		if err := repo.SaveRequest(req); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < repository.MaxOpenRequestsPerAccount-1; i++ {
		file(fmt.Sprintf("a%d", i), alice.Username, "")
	}
	for i := 0; i < 30; i++ {
		file(fmt.Sprintf("m%d", i), "mallory@example.org", alice.Username)
	}

	// One below the limit: the filing goes on to its own checks (an empty form is refused for
	// another reason).
	if _, e := h.submitRequest(alice, RequestInput{}); e == nil || e.Status == http.StatusTooManyRequests {
		t.Fatalf("below the limit the filing must not be refused for the limit: %+v", e)
	}

	file("a-last", alice.Username, "")
	_, e := h.submitRequest(alice, RequestInput{})
	if e == nil || e.Status != http.StatusTooManyRequests || e.Code != "too_many_open_requests" {
		t.Fatalf("at the limit the filing must be refused with 429: %+v", e)
	}
	// The refusal is a catalogue message, translated for the reader.
	for _, lang := range []string{"en", "fr", "el"} {
		if got := i18n.Localize(lang, e.Msg); got == "" || got == e.Message && lang != "en" {
			t.Errorf("%s: the refusal is not translated: %q", lang, got)
		}
	}
}
