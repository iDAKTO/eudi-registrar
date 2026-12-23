// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/ui"
)

// An operator closes someone else's application only with a reason, which is
// recorded and sent to the declarant, and never on their own request.
func TestOperatorAbandon_ReasonAuditNoticeAndSeparationOfDuties(t *testing.T) {
	mock := notifytest.New()
	e := setupGuardEnv(t, false, func(h *ui.UIHandler) { h.SetNotifier(mock) })
	path := func(r *model.Request) string { return "/operator/requests/" + r.RequestID + "/delete" }

	// No reason, a blank reason, a reason that is too long: refused, nothing changes.
	open := e.seedRequest("req-abandon-1", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	for name, reason := range map[string]string{"none": "", "blank": "  \t ", "too long": strings.Repeat("x", 1001)} {
		form := url.Values{}
		if name != "none" {
			form.Set("reason", reason)
		}
		if rec := e.do(http.MethodPost, path(open), "oscar", form); rec.Code != http.StatusBadRequest {
			t.Errorf("reason %s: HTTP %d, want 400", name, rec.Code)
		}
	}
	if r, _ := e.fileRepo.GetRequest(open.RequestID); r.Status != model.ReqStatusUnderReview {
		t.Fatalf("the request changed without a valid reason: %s", r.Status)
	}
	if len(mock.GetMessages()) != 0 {
		t.Fatalf("a notice was sent for a refused closing")
	}

	// A reason: closed, recorded, audited, sent.
	const reason = "Duplicate of req-2026-000012, filed twice by mistake"
	if rec := e.do(http.MethodPost, path(open), "oscar", url.Values{"reason": {reason}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("with a reason: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
	}
	r, _ := e.fileRepo.GetRequest(open.RequestID)
	if r.Status != model.ReqStatusAbandoned {
		t.Fatalf("status %s, want %s", r.Status, model.ReqStatusAbandoned)
	}
	last := r.History[len(r.History)-1]
	if last.By != "oscar" || !strings.Contains(last.Comment, reason) {
		t.Errorf("history entry %+v does not carry the operator and the reason", last)
	}
	audit := e.audit("REQUEST_ABANDON", open.RequestID)
	if len(audit) != 1 || audit[0].Actor != "oscar" || audit[0].Details["reason"] != reason {
		t.Errorf("audit entry does not carry the reason: %+v", audit)
	}
	msgs := mock.GetMessages()
	if len(msgs) != 1 || len(msgs[0].To) != 1 || msgs[0].To[0] != "alice@acme.example" || !strings.Contains(msgs[0].TextBody, reason) {
		t.Errorf("the declarant was not told with the reason: %+v", msgs)
	}

	// Separation of duties: not on their own request, whichever the reason.
	own := e.seedRequest("req-abandon-own", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "oscar")
	if rec := e.do(http.MethodPost, path(own), "oscar", url.Values{"reason": {"my own mistake"}}); rec.Code != http.StatusForbidden {
		t.Errorf("an operator closing their own request: HTTP %d, want 403", rec.Code)
	}
	if r, _ := e.fileRepo.GetRequest(own.RequestID); r.Status != model.ReqStatusUnderReview {
		t.Errorf("the operator's own request was closed: %s", r.Status)
	}
	// Another member of staff can.
	if rec := e.do(http.MethodPost, path(own), "ada", url.Values{"reason": {"closed at the author's request"}}); rec.Code != http.StatusSeeOther {
		t.Errorf("another member of staff: HTTP %d, want 303", rec.Code)
	}

	// The author's route does not take staff: a request that a declarant could
	// abandon stays open for an operator on that route (no reason is asked there).
	draft := e.seedRequest("req-abandon-draft", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusAutoRejected, "alice")
	for _, staff := range []string{"oscar", "ada"} {
		if rec := e.do(http.MethodPost, "/declarant/requests/"+draft.RequestID+"/delete", staff, nil); rec.Code == http.StatusSeeOther {
			t.Errorf("%s abandoned a request through the author's route", staff)
		}
	}
	if r, _ := e.fileRepo.GetRequest(draft.RequestID); r.Status != model.ReqStatusAutoRejected {
		t.Errorf("the request was closed through the author's route: %s", r.Status)
	}
}
