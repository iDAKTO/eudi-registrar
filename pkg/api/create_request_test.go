// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func freshOrganisationBody(id string) map[string]any {
	return map[string]any{
		"identifier": id, "legalName": "Fresh SAS", "country": "FR",
		"contact":  map[string]string{"email": "contact@fresh.example"},
		"services": []map[string]any{{"serviceIdentifier": "srv-1", "serviceTradeName": "Fresh", "entitlements": []string{"Service_Provider"}, "dnsNames": []string{"fresh.example.org"}}},
	}
}

// Request identifiers are random and distinct: two calls made in the same instant never share
// one (a save with an existing identifier overwrites the request).
func TestAPI_POST_WRP_RequestIdentifiersAreRandom(t *testing.T) {
	env := newHardeningEnv(t, false)
	token := env.bearer(t, "alice")
	shape := regexp.MustCompile(`^req-[0-9a-f]{32}$`)
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", freshOrganisationBody(fmt.Sprintf("FR-SIREN-00000013%d", i)))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := env.do(req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("call %d: %d %s", i, rec.Code, rec.Body.String())
		}
		var resp map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		id, _ := resp["requestId"].(string)
		if !shape.MatchString(id) || seen[id] {
			t.Fatalf("request identifier %q is not a fresh random identifier", id)
		}
		seen[id] = true
	}
}

// Requests of another account that name this account as their contact address are not counted
// for it: it is not refused because of them.
func TestAPI_POST_WRP_ContactAddressOfAnotherAccountDoesNotCount(t *testing.T) {
	env := newHardeningEnv(t, false)
	for i := 0; i < repository.MaxOpenRequestsPerAccount+5; i++ {
		req := &model.Request{
			RequestID: fmt.Sprintf("r-m-%d", i), Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview,
			SubmittedBy: "bob", WRPIdentifier: fmt.Sprintf("FR-SIREN-9100000%02d", i),
		}
		req.Proposed.Contact = &model.ElectronicAddress{Email: "alice"}
		if err := env.repo.SaveRequest(req); err != nil {
			t.Fatal(err)
		}
	}
	req := jsonRequest(http.MethodPost, "/wrp?mandateRef=KBIS-1", freshOrganisationBody("FR-SIREN-000000125"))
	req.Header.Set("Authorization", "Bearer "+env.bearer(t, "alice"))
	if rec := env.do(req); rec.Code != http.StatusAccepted {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
}
