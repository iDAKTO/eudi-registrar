// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// domainForm is the form of the domain-names pages.
func domainForm(serviceID, dns string) url.Values {
	f := url.Values{}
	f.Set("wrp", guardWRPA)
	f.Set("service_id", serviceID)
	f.Add("dns_names[]", dns)
	return f
}

func (e *guardEnv) storedRequest(id string) *model.Request {
	e.t.Helper()
	req, err := e.fileRepo.GetRequest(id)
	if err != nil || req == nil {
		e.t.Fatalf("GetRequest %s: %v", id, err)
	}
	return req
}

// requestsOf lists the identity-change requests of an organisation (not its registration).
func (e *guardEnv) requestsOf(wrpID string) []*model.Request {
	e.t.Helper()
	reqs, _, err := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: wrpID})
	if err != nil {
		e.t.Fatalf("ListRequests: %v", err)
	}
	var out []*model.Request
	for _, r := range reqs {
		if r.Type == model.ReqTypeUpdateIdentity {
			out = append(out, r)
		}
	}
	return out
}

func requestIDFromRedirect(t *testing.T, loc string) string {
	t.Helper()
	i := strings.Index(loc, "/requests/")
	if i < 0 {
		t.Fatalf("no request in the redirect %q", loc)
	}
	id := loc[i+len("/requests/"):]
	if j := strings.IndexAny(id, "?/"); j >= 0 {
		id = id[:j]
	}
	return id
}

// A domain-change request goes through the submission path of the other identity
// requests: it is UNDER_REVIEW, an operator can refuse it or ask for a supplement, and only one
// identity request is open per organisation.
func TestDomainChange_IsDecidableAndLimitedToOneOpenRequest(t *testing.T) {
	e := setupGuardEnv(t, false)

	rec := e.do(http.MethodPost, "/declarant/domains", "alice", domainForm("srv-acme", "login.acme.example"))
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("domain change: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	id := requestIDFromRedirect(t, rec.Header().Get("Location"))
	req := e.storedRequest(id)
	if req.Status != model.ReqStatusUnderReview || req.Type != model.ReqTypeUpdateIdentity || req.InitiatorRole != "DECLARANT" {
		t.Fatalf("the request must be an identity request under review: %s %s %s", req.Status, req.Type, req.InitiatorRole)
	}
	if len(req.Checks) == 0 || req.ResponseDueAt == nil {
		t.Errorf("the request must carry its automatic checks and its response deadline")
	}

	// One open identity request per organisation.
	rec = e.do(http.MethodPost, "/declarant/domains", "alice", domainForm("srv-acme", "other.acme.example"))
	if rec.Code != http.StatusConflict {
		t.Errorf("second domain change: HTTP %d, want 409", rec.Code)
	}
	if n := len(e.requestsOf(guardWRPA)); n != 1 {
		t.Errorf("%d requests for the organisation, want 1", n)
	}

	// An operator asks for a supplement: it was impossible before, the request was SUBMITTED.
	rec = e.do(http.MethodPost, "/operator/requests/"+id+"/decision", "oscar", url.Values{"action": {"SUPPLEMENT"}, "supplement_message": {"Show the zone file"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("supplement: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if got := e.storedRequest(id).Status; got != model.ReqStatusNeedsSupplement {
		t.Fatalf("status after the supplement request: %s", got)
	}
	if rows := e.audit("REQUEST_INFO_REQUESTED", id); len(rows) != 1 || rows[0].Actor != "oscar" {
		t.Errorf("the supplement request is not in the audit log: %+v", rows)
	}

	// The declarant answers: back under review. Staff cannot answer for them.
	if rec = e.do(http.MethodPost, "/declarant/requests/"+id+"/respond", "oscar", url.Values{"response_message": {"x"}}); rec.Code != http.StatusForbidden {
		t.Errorf("staff answer: HTTP %d, want 403", rec.Code)
	}
	if rec = e.do(http.MethodPost, "/declarant/requests/"+id+"/respond", "bob", url.Values{"response_message": {"x"}}); rec.Code != http.StatusNotFound {
		t.Errorf("answer from another organisation: HTTP %d, want 404", rec.Code)
	}
	if rec = e.do(http.MethodPost, "/declarant/requests/"+id+"/respond", "alice", url.Values{"response_message": {"  "}}); rec.Code != http.StatusBadRequest {
		t.Errorf("empty answer: HTTP %d, want 400", rec.Code)
	}
	if rec = e.do(http.MethodPost, "/declarant/requests/"+id+"/respond", "alice", url.Values{"response_message": {"The zone file is attached to the mandate"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("answer: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	req = e.storedRequest(id)
	if req.Status != model.ReqStatusUnderReview || len(req.Comments) != 2 {
		t.Fatalf("after the answer: %s, %d comments", req.Status, len(req.Comments))
	}
	if rows := e.audit("REQUEST_INFO_PROVIDED", id); len(rows) != 1 || rows[0].Actor != "alice" {
		t.Errorf("the answer is not in the audit log: %+v", rows)
	}
	// An answer to a request that no longer waits for one changes nothing.
	if rec = e.do(http.MethodPost, "/declarant/requests/"+id+"/respond", "alice", url.Values{"response_message": {"again"}}); rec.Code != http.StatusConflict {
		t.Errorf("answer to a request under review: HTTP %d, want 409", rec.Code)
	}

	// The operator refuses it; the refusal is audited like the API's.
	rec = e.do(http.MethodPost, "/operator/requests/"+id+"/decision", "oscar", url.Values{"action": {"REFUSE"}, "refusal_reason": {"The domain is not controlled by the organisation"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("refusal: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if got := e.storedRequest(id).Status; got != model.ReqStatusRefused {
		t.Fatalf("status after the refusal: %s", got)
	}
	rows := e.audit("REQUEST_REFUSED", id)
	if len(rows) != 1 || rows[0].Actor != "oscar" || rows[0].Details["outcome"] != "REFUSED" || rows[0].Details["wrp"] != guardWRPA {
		t.Errorf("the refusal is not in the audit log as the API writes it: %+v", rows)
	}
	// The slot is free again.
	if rec = e.do(http.MethodPost, "/declarant/domains", "alice", domainForm("srv-acme", "again.acme.example")); rec.Code != http.StatusSeeOther {
		t.Errorf("new domain change after the refusal: HTTP %d, want 303", rec.Code)
	}
}

// Staff do not file domain changes through the declarant's page.
func TestDomainChange_StaffRefused(t *testing.T) {
	e := setupGuardEnv(t, false)
	for _, user := range []string{"oscar", "ada"} {
		if rec := e.do(http.MethodGet, "/declarant/domains?wrp="+guardWRPA, user, nil); rec.Code != http.StatusForbidden {
			t.Errorf("GET as %s: HTTP %d, want 403", user, rec.Code)
		}
		if rec := e.do(http.MethodPost, "/declarant/domains", user, domainForm("srv-acme", "staff.acme.example")); rec.Code != http.StatusForbidden {
			t.Errorf("POST as %s: HTTP %d, want 403", user, rec.Code)
		}
	}
	if n := len(e.requestsOf(guardWRPA)); n != 0 {
		t.Errorf("%d requests filed by staff", n)
	}
}

// The operator's own domain edit uses the same path, so that another operator can decide it.
func TestOperatorDomainEdit_FilesAnUnderReviewRequest(t *testing.T) {
	e := setupGuardEnv(t, false)
	form := url.Values{"service_id": {"srv-acme"}, "comment": {"Audit follow-up"}}
	form.Add("dns_names[]", "sso.acme.example")
	rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/domains", "oscar", form)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("operator domain edit: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	req := e.storedRequest(requestIDFromRedirect(t, rec.Header().Get("Location")))
	if req.Status != model.ReqStatusUnderReview || req.InitiatorRole != "OPERATOR_INITIATIVE" || !req.OperatorModified || req.SubmittedBy != "oscar" {
		t.Fatalf("unexpected request: %+v", req)
	}
	// One open identity request per organisation here too.
	rec = e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/domains", "oscar", form)
	if rec.Code != http.StatusConflict {
		t.Errorf("second operator domain edit: HTTP %d, want 409", rec.Code)
	}
	// The author cannot decide it, another operator can.
	rec = e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/decision", "oscar", url.Values{"action": {"REFUSE"}, "refusal_reason": {"x"}})
	if rec.Code != http.StatusForbidden {
		t.Errorf("author's decision: HTTP %d, want 403", rec.Code)
	}
}

// A request stored SUBMITTED by the former domain-change route becomes decidable: an operator who
// opens it takes it into review, and a decision on it is accepted.
func TestLegacySubmittedRequest_BecomesDecidable(t *testing.T) {
	e := setupGuardEnv(t, false)
	e.seedRequest("req-legacy-1", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusSubmitted, "alice")
	e.seedRequest("req-legacy-2", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusSubmitted, "alice")

	if rec := e.do(http.MethodGet, "/operator/requests/req-legacy-1", "oscar", nil); rec.Code != http.StatusOK {
		t.Fatalf("opening the request: HTTP %d", rec.Code)
	}
	got := e.storedRequest("req-legacy-1")
	if got.Status != model.ReqStatusUnderReview {
		t.Fatalf("an operator who opens a SUBMITTED request takes it into review, got %s", got.Status)
	}
	if rows := e.audit("REQUEST_TAKEN_IN_REVIEW", "req-legacy-1"); len(rows) != 1 {
		t.Errorf("taking the request into review is not audited: %d rows", len(rows))
	}

	// A decision on a request that nobody opened works as well.
	rec := e.do(http.MethodPost, "/operator/requests/req-legacy-2/decision", "oscar", url.Values{"action": {"REFUSE"}, "refusal_reason": {"Duplicate"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("decision on a SUBMITTED request: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if got := e.storedRequest("req-legacy-2").Status; got != model.ReqStatusRefused {
		t.Errorf("status: %s, want REFUSED", got)
	}
}

// No operator route puts a decided request back to an open state, adds to it or opens
// it for writing; the answer is 409 and the stored request is unchanged.
func TestOperatorRoutes_RefuseAClosedRequest(t *testing.T) {
	e := setupGuardEnv(t, false)
	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		return e.do(http.MethodPost, path, "oscar", form)
	}

	for _, status := range []string{model.ReqStatusApplied, model.ReqStatusRefused, model.ReqStatusAbandoned} {
		id := "req-closed-" + strings.ToLower(status)
		req := e.seedRequest(id, guardWRPA, model.ReqTypeUpdateIdentity, status, "alice")
		req.Proposed.Services = []model.WalletRelyingPartyService{{ServiceIdentifier: "srv-acme"}}
		req.AssignedTo = "nobody"
		if err := e.fileRepo.SaveRequest(req); err != nil {
			t.Fatal(err)
		}
		before := e.storedRequest(id)

		dns := url.Values{"service_id": {"srv-acme"}}
		dns.Add("dns_names[]", "late.acme.example")
		calls := []struct {
			name, path string
			form       url.Values
		}{
			{"assign", "/assign", url.Values{"assignee": {"oscar"}}},
			{"comment", "/comment", url.Values{"comment_message": {"late comment"}}},
			{"verify", "/domains/verify", nil},
			{"override", "/domains/override", url.Values{"domain": {"late.acme.example"}, "comment": {"x"}}},
			{"domains", "/domains", dns},
			{"delete", "/delete", url.Values{"reason": {"closing"}}},
		}
		for _, c := range calls {
			if rec := post("/operator/requests/"+id+c.path, c.form); rec.Code != http.StatusConflict {
				t.Errorf("%s on a %s request: HTTP %d, want 409", c.name, status, rec.Code)
			}
		}
		after := e.storedRequest(id)
		if after.Status != status || after.AssignedTo != "nobody" || len(after.Comments) != len(before.Comments) ||
			len(after.History) != len(before.History) || !after.UpdatedAt.Equal(before.UpdatedAt) {
			t.Errorf("a %s request was changed: %+v", status, after)
		}
		// Opening it for reading writes nothing.
		if rec := e.do(http.MethodGet, "/operator/requests/"+id, "ada", nil); rec.Code != http.StatusOK {
			t.Errorf("GET on a %s request: HTTP %d", status, rec.Code)
		}
		if after := e.storedRequest(id); !after.UpdatedAt.Equal(before.UpdatedAt) || len(after.DomainValidations) != 0 {
			t.Errorf("viewing a %s request wrote it", status)
		}
	}
}

// An open request still accepts these actions.
func TestOperatorRoutes_OpenRequest(t *testing.T) {
	e := setupGuardEnv(t, false)
	id := "req-open-1"
	req := e.seedRequest(id, guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	req.Proposed.Services = []model.WalletRelyingPartyService{{ServiceIdentifier: "srv-acme", DNSNames: []string{"app.acme.example"}}}
	if err := e.fileRepo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}

	if rec := e.do(http.MethodPost, "/operator/requests/"+id+"/comment", "oscar", url.Values{"comment_message": {"first look"}, "is_internal": {"true"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("comment: HTTP %d", rec.Code)
	}
	// Assignee: an existing operator account only, bounded.
	for _, c := range []struct {
		name string
		want int
	}{
		{"oscar", http.StatusSeeOther},
		{"alice", http.StatusBadRequest},  // the declarant who filed it
		{"bob", http.StatusBadRequest},    // a declarant
		{"nobody", http.StatusBadRequest}, // no such account
		{strings.Repeat("x", 5000), http.StatusBadRequest},
		{"<script>alert(1)</script>", http.StatusBadRequest},
		{"ada", http.StatusSeeOther}, // an administrator
	} {
		rec := e.do(http.MethodPost, "/operator/requests/"+id+"/assign", "oscar", url.Values{"assignee": {c.name}})
		if rec.Code != c.want {
			t.Errorf("assignee %.20q: HTTP %d, want %d", c.name, rec.Code, c.want)
		}
	}
	got := e.storedRequest(id)
	if got.AssignedTo != "ada" {
		t.Errorf("AssignedTo = %q, want the last valid assignee", got.AssignedTo)
	}
	if len(got.Comments) != 1 || got.Status != model.ReqStatusUnderReview {
		t.Errorf("comments %d, status %s", len(got.Comments), got.Status)
	}
	if rows := e.audit("REQUEST_ASSIGNED", id); len(rows) != 2 {
		t.Errorf("assignments in the audit log: %d, want 2", len(rows))
	}

	// Domain verification with a matching TXT record, then the override.
	old := ui.LookupTXTFunc
	defer func() { ui.LookupTXTFunc = old }()
	if rec := e.do(http.MethodPost, "/operator/requests/"+id+"/domains/verify", "oscar", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("verify: HTTP %d", rec.Code)
	}
	entry := e.storedRequest(id).DomainValidations["app.acme.example"]
	if entry == nil || entry.Status != "pending" {
		t.Fatalf("validation entry: %+v", entry)
	}
	ui.LookupTXTFunc = func(string) ([]string, error) { return []string{entry.ExpectedTXT}, nil }
	if rec := e.do(http.MethodPost, "/operator/requests/"+id+"/domains/verify", "oscar", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("verify: HTTP %d", rec.Code)
	}
	if got := e.storedRequest(id).DomainValidations["app.acme.example"]; got.Status != "verified" || got.VerifiedBy != "oscar" {
		t.Errorf("validation after the check: %+v", got)
	}
	if rows := e.audit("DOMAINS_DNS_VERIFIED", id); len(rows) != 2 {
		t.Errorf("verification audit rows: %d, want 2", len(rows))
	}
}

// A declarant whose request waits for their answer can withdraw it, and then file a new
// one. Nobody else can, and a request under review cannot be withdrawn.
func TestDeclarant_CanWithdrawARequestThatNeedsInformation(t *testing.T) {
	e := setupGuardEnv(t, false)
	e.seedRequest("req-info-1", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusNeedsSupplement, "alice")

	if rec := e.do(http.MethodPost, "/declarant/requests/req-info-1/delete", "bob", nil); rec.Code != http.StatusNotFound {
		t.Errorf("withdrawal from another organisation: HTTP %d, want 404", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/declarant/requests/req-info-1/delete", "oscar", nil); rec.Code != http.StatusForbidden {
		t.Errorf("withdrawal by staff: HTTP %d, want 403", rec.Code)
	}
	if body := e.do(http.MethodGet, "/declarant/requests/req-info-1", "alice", nil).Body.String(); !strings.Contains(body, "/declarant/requests/req-info-1/delete") || !strings.Contains(body, "/declarant/requests/req-info-1/respond") {
		t.Errorf("the request page must offer the withdrawal and the answer")
	}
	if rec := e.do(http.MethodPost, "/declarant/requests/req-info-1/delete", "alice", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("withdrawal: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if got := e.storedRequest("req-info-1").Status; got != model.ReqStatusAbandoned {
		t.Fatalf("status after the withdrawal: %s", got)
	}
	if rows := e.audit("REQUEST_ABANDON", "req-info-1"); len(rows) != 1 || rows[0].Actor != "alice" {
		t.Errorf("the withdrawal is not in the audit log: %+v", rows)
	}
	// The answer to a withdrawn request is refused.
	if rec := e.do(http.MethodPost, "/declarant/requests/req-info-1/respond", "alice", url.Values{"response_message": {"late"}}); rec.Code != http.StatusConflict {
		t.Errorf("answer to a withdrawn request: HTTP %d, want 409", rec.Code)
	}

	e.seedRequest("req-review-1", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	if rec := e.do(http.MethodPost, "/declarant/requests/req-review-1/delete", "alice", nil); rec.Code != http.StatusConflict {
		t.Errorf("withdrawal of a request under review: HTTP %d, want 409", rec.Code)
	}
}
