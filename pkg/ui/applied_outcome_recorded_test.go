// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/ui"
)

// What the page of an applied request says was issued comes from what the application recorded,
// not from the dates of the certificates of the organisation: a change that issued nothing says
// so even when other certificates were issued a moment before, and the history does not claim
// certificates the decision did not issue.
func TestAppliedRequestPage_SaysWhatTheApplicationRecorded(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	e.withdrawFirstRegistrationCertificate()

	form := usageForm(e, guardWRPA, "iuse-mixed")
	form.Set("sub_entitlements_text", "sub-entitlement-test")
	if rec := e.do(http.MethodPost, "/declarant/new-request", "alice", form); rec.Code != http.StatusSeeOther {
		t.Fatalf("mixed submission: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var held, identity *model.Request
	for _, r := range e.requestsAll(guardWRPA) {
		switch {
		case r.HeldReason != "" && r.Status == model.ReqStatusUnderReview:
			held = r
		case r.Type == model.ReqTypeUpdateIdentity && r.Status == model.ReqStatusUnderReview:
			identity = r
		}
	}
	if held == nil || identity == nil {
		t.Fatalf("a held part and an identity part expected (held %v, identity %v)", held != nil, identity != nil)
	}

	// The identity part is accepted: the use under the measure is not part of it, nothing is issued.
	if rec := e.do(http.MethodPost, "/operator/requests/"+identity.RequestID+"/decision", "ada", identityReviewForm()); rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance of the identity part: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	page := e.get("/declarant/requests/"+identity.RequestID, "alice")
	if !strings.Contains(page, "No new certificate was issued") {
		t.Errorf("the page of a change that issued nothing does not say so")
	}
	for _, claim := range []string{"have been issued", "has been issued", "certificates issued"} {
		if strings.Contains(page, claim) {
			t.Errorf("the page of a change that issued nothing says %q", claim)
		}
	}

	// The held part, rebased and confirmed, issues the registration certificate of its use.
	if rec := e.do(http.MethodPost, "/operator/requests/"+held.RequestID+"/sync-version", "ada", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("rebase: HTTP %d", rec.Code)
	}
	ids := measureIDs(e.get("/operator/requests/"+held.RequestID, "ada"))
	if len(ids) != 1 {
		t.Fatalf("%d measure confirmation(s), want 1", len(ids))
	}
	confirmed := reviewForm("ACCEPT")
	confirmed.Add("confirm_measure", ids[0])
	if rec := e.do(http.MethodPost, "/operator/requests/"+held.RequestID+"/decision", "ada", confirmed); rec.Code != http.StatusSeeOther {
		t.Fatalf("confirmed acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	page = e.get("/declarant/requests/"+held.RequestID, "alice")
	if !strings.Contains(page, "The registration certificates (WRPRC) have been issued") {
		t.Errorf("the page of a change that issued a registration certificate does not say so")
	}
	// The page of the first change still says nothing was issued, though a certificate was issued
	// right after it.
	if page := e.get("/declarant/requests/"+identity.RequestID, "alice"); !strings.Contains(page, "No new certificate was issued") {
		t.Errorf("a certificate issued after the change changed what its page says")
	}

	// An applied request that has no record of its application (stored before the outcome was
	// recorded) is not told anything about certificates.
	old := e.seedRequest("req-old-applied", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusApplied, "alice")
	old.History = append(old.History, model.RequestHistoryEntry{To: model.ReqStatusApplied, By: "oscar", Comment: "Request accepted by the operator (WRPAC and WRPRC certificates issued)"})
	if err := e.fileRepo.SaveRequest(old); err != nil {
		t.Fatal(err)
	}
	page = e.get("/declarant/requests/"+old.RequestID, "alice")
	for _, claim := range []string{"have been issued", "has been issued", "certificates issued", "No new certificate was issued"} {
		if strings.Contains(page, claim) {
			t.Errorf("the page of a request with no record of its application says %q", claim)
		}
	}
}
