// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// The history of a request is read by the declarant: it never carries the account name of an operator.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func openRequestOf(t *testing.T, e *guardEnv, wrpID string) *model.Request {
	t.Helper()
	reqs, _, err := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: wrpID})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reqs {
		if r.IsOpenIdentityRequest() {
			return r
		}
	}
	t.Fatalf("no open identity request for %s", wrpID)
	return nil
}

func TestRequestHistory_DoesNotNameTheOperator(t *testing.T) {
	serviceID := "srv-acme"
	t.Run("domain change by the operator on a request", func(t *testing.T) {
		e := setupGuardEnv(t, false)
		if rec := e.do(http.MethodPost, "/declarant/domains", "alice", url.Values{"wrp": {guardWRPA}, "service_id": {serviceID}, "dns_names": {"api.acme.example"}}); rec.Code >= 400 {
			t.Fatalf("domain change: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		req := openRequestOf(t, e, guardWRPA)
		if rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/domains", "oscar", url.Values{"service_id": {serviceID}, "dns_names": {"login.acme.example"}, "comment": {"typo in the domain"}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("operator edit: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		assertDeclarantHistoryHides(t, e, req.RequestID, "oscar", "login.acme.example")
	})
	t.Run("domain change on the operator's initiative", func(t *testing.T) {
		e := setupGuardEnv(t, false)
		rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/domains", "oscar", url.Values{"service_id": {serviceID}, "dns_names": {"login.acme.example"}, "comment": {"requested by phone"}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("operator initiative: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		req := openRequestOf(t, e, guardWRPA)
		assertDeclarantHistoryHides(t, e, req.RequestID, "oscar", "login.acme.example")
	})
}

func assertDeclarantHistoryHides(t *testing.T, e *guardEnv, reqID, operator, wantText string) {
	t.Helper()
	rec := e.do(http.MethodGet, "/declarant/requests/"+reqID, "alice", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("request page: HTTP %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, operator) {
		t.Errorf("the declarant's page names the operator account %q", operator)
	}
	if !strings.Contains(body, wantText) || !strings.Contains(strings.ToLower(body), "the registrar") {
		t.Errorf("the history must say what changed and that the registrar did it")
	}
}
