// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// newHeldEnv is a guard environment whose daily limit of certificates issued without review is one,
// with the real issuance service on file storage: the first new intended use is applied at once, the
// second is held for an operator.
func newHeldEnv(t *testing.T) *guardEnv {
	t.Helper()
	return setupGuardEnvWrapped(t, false, nil, nil, func(c *config.Config) { c.WRPRC.ReissueBudget = 1 }, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
}

// fileUsage files a new intended use as alice and returns the answer.
func (e *guardEnv) fileUsage(iuseID string) int {
	e.t.Helper()
	return e.do(http.MethodPost, "/declarant/new-request", "alice", usageForm(e, guardWRPA, iuseID)).Code
}

func (e *guardEnv) heldRequests(wrpID string) []*model.Request {
	e.t.Helper()
	reqs, _, err := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: wrpID})
	if err != nil {
		e.t.Fatal(err)
	}
	var held []*model.Request
	for _, r := range reqs {
		if r.HeldReason != "" {
			held = append(held, r)
		}
	}
	return held
}

// reviewForm is the form an operator posts to accept a change that touches transparency only.
func reviewForm(action string) url.Values {
	f := url.Values{"action": {action}}
	if action == "ACCEPT" {
		f.Set("check_entitlements", "on")
		f.Set("check_intermediary", "on")
	}
	return f
}

// holdOne files two new intended uses: the first is applied at once and uses up the daily limit, the
// second is held. It returns the held request.
func holdOne(t *testing.T, e *guardEnv) *model.Request {
	t.Helper()
	if c := e.fileUsage("iuse-second"); c != http.StatusSeeOther {
		t.Fatalf("first change: HTTP %d", c)
	}
	if c := e.fileUsage("iuse-third"); c != http.StatusSeeOther {
		t.Fatalf("second change: HTTP %d, want it held", c)
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 || held[0].Status != model.ReqStatusUnderReview {
		t.Fatalf("one held request under review expected, got %d", len(held))
	}
	return held[0]
}

const rawHeldError = "too many registration certificates were issued"

func hasIntendedUse(w *model.WalletRelyingParty, id string) bool {
	for _, s := range w.Services {
		for _, u := range s.IntendedUses {
			if u.IntendedUseID == id {
				return true
			}
		}
	}
	return false
}

func validRegistrationCertificates(w *model.WalletRelyingParty) int {
	n := 0
	for _, c := range w.Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			n++
		}
	}
	return n
}

// A change above the daily limit is held, shown to the operators (queue, page of the organisation,
// review page) and to the declarant with its reason in their language, never as the stored error text;
// an operator accepts it and the certificates are issued.
func TestHeldRequest_ListedAndAccepted(t *testing.T) {
	e := newHeldEnv(t)
	req := holdOne(t, e)
	if !strings.Contains(req.HeldReason, rawHeldError) {
		t.Fatalf("test set-up: unexpected reason %q", req.HeldReason)
	}

	// The operator's queue: "to do" and "all", with the mark and the translated reason.
	for _, tab := range []string{"todo", "all"} {
		body := e.get("/operator?tab="+tab, "oscar")
		if !strings.Contains(body, req.RequestID) {
			t.Errorf("tab %s of the queue does not list the held request", tab)
		}
	}
	queue := e.get("/operator?tab=todo", "oscar")
	if !strings.Contains(queue, ">Held<") || !strings.Contains(queue, "daily limit of changes applied without review") {
		t.Errorf("the queue must mark the held request and give its reason")
	}
	if strings.Contains(queue, rawHeldError) {
		t.Errorf("the queue shows the stored error text")
	}
	if fr := e.get("/operator?tab=todo&lang=fr", "oscar"); !strings.Contains(fr, "limite quotidienne") || strings.Contains(fr, rawHeldError) {
		t.Errorf("the reason must be translated in French")
	}
	if el := e.get("/operator?tab=todo&lang=el", "oscar"); !strings.Contains(el, "ημερήσιο όριο") || strings.Contains(el, rawHeldError) {
		t.Errorf("the reason must be translated in Greek")
	}

	// The page of the organisation.
	if page := e.get("/operator/wrp/"+guardWRPA, "oscar"); !strings.Contains(page, req.RequestID) || strings.Contains(page, rawHeldError) {
		t.Errorf("the page of the organisation must list the held request without the stored error text")
	}
	// The review page: a banner, the checks of a transparency change only, no stored error text.
	review := e.get("/operator/requests/"+req.RequestID, "oscar")
	if !strings.Contains(review, "Change held for review") || strings.Contains(review, rawHeldError) {
		t.Errorf("the review page must say that the change is held, without the stored error text")
	}
	if strings.Count(review, `type="checkbox" name="check_`) < 2 || !strings.Contains(review, `name="check_entitlements"`) {
		t.Errorf("the review page must offer the checks of the grid")
	}

	// The declarant is told that the change waits for an operator, and why.
	mine := e.get("/declarant/requests/"+req.RequestID, "alice")
	if !strings.Contains(mine, "Waiting for an operator") || !strings.Contains(mine, "daily limit") || strings.Contains(mine, rawHeldError) {
		t.Errorf("the declarant must read that the change waits and why, without the stored error text")
	}
	if !strings.Contains(mine, "/delete") {
		t.Errorf("the declarant must be able to withdraw the held change")
	}
	if home := e.get("/declarant", "alice"); !strings.Contains(home, "Waiting for an operator") {
		t.Errorf("the dashboard must mark the held change")
	}

	// A second change above the limit while the first is held is refused.
	if c := e.fileUsage("iuse-fourth"); c != http.StatusTooManyRequests {
		t.Errorf("a second change while one is held: HTTP %d, want 429", c)
	}
	if n := len(e.heldRequests(guardWRPA)); n != 1 {
		t.Errorf("%d held requests, want 1", n)
	}

	// The operator accepts it: the intended use is registered and its certificate issued.
	if hasIntendedUse(e.wrp(guardWRPA), "iuse-third") {
		t.Fatal("the held change is registered before it was accepted")
	}
	validBefore := validRegistrationCertificates(e.wrp(guardWRPA))
	if rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/decision", "oscar", reviewForm("ACCEPT")); rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	w := e.wrp(guardWRPA)
	if !hasIntendedUse(w, "iuse-third") {
		t.Errorf("the accepted change is not registered")
	}
	if n := validRegistrationCertificates(w); n != validBefore+1 {
		t.Errorf("a registration certificate must be issued for the accepted change: %d valid, was %d", n, validBefore)
	}
	got, _ := e.fileRepo.GetRequest(req.RequestID)
	if got.Status != model.ReqStatusApplied || got.Decision == nil || got.Decision.DecidedBy != "oscar" {
		t.Errorf("the request must be applied on the operator's decision: %+v", got.Status)
	}
	if after := e.get("/operator?tab=todo", "oscar"); strings.Contains(after, req.RequestID) {
		t.Errorf("a decided request is still in the \"to do\" tab")
	}
}

// An operator refuses a held change: nothing is registered, the declarant can file another.
func TestHeldRequest_Refused(t *testing.T) {
	e := newHeldEnv(t)
	req := holdOne(t, e)
	form := reviewForm("REFUSE")
	form.Set("refusal_reason", "Not justified")
	if rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/decision", "oscar", form); rec.Code != http.StatusSeeOther {
		t.Fatalf("refusal: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if hasIntendedUse(e.wrp(guardWRPA), "iuse-third") {
		t.Error("a refused change was registered")
	}
	if got, _ := e.fileRepo.GetRequest(req.RequestID); got.Status != model.ReqStatusRefused {
		t.Errorf("status %s, want REFUSED", got.Status)
	}
	if n := len(e.heldRequests(guardWRPA)); n != 1 {
		t.Fatalf("test set-up: the request keeps its reason as a record (%d)", n)
	}
	// Refused, it no longer blocks the organisation: another change is held in its turn.
	if c := e.fileUsage("iuse-fifth"); c != http.StatusSeeOther {
		t.Errorf("a change after the refusal: HTTP %d, want 303", c)
	}
}

// The declarant withdraws a held change, so that the organisation is not blocked.
func TestHeldRequest_WithdrawnByTheDeclarant(t *testing.T) {
	e := newHeldEnv(t)
	req := holdOne(t, e)

	// Not by someone who has no link with the organisation, nor by another organisation's account.
	for _, user := range []string{"bob", "carol"} {
		if rec := e.do(http.MethodPost, "/declarant/requests/"+req.RequestID+"/delete", user, nil); rec.Code == http.StatusSeeOther {
			t.Errorf("%s withdrew the change of another organisation", user)
		}
	}
	if rec := e.do(http.MethodPost, "/declarant/requests/"+req.RequestID+"/delete", "alice", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("withdrawal: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	got, _ := e.fileRepo.GetRequest(req.RequestID)
	if got.Status != model.ReqStatusAbandoned {
		t.Fatalf("status %s, want ABANDONED", got.Status)
	}
	if hasIntendedUse(e.wrp(guardWRPA), "iuse-third") {
		t.Error("a withdrawn change was registered")
	}
	if rows := e.audit("REQUEST_ABANDON", req.RequestID); len(rows) != 1 || rows[0].Actor != "alice" {
		t.Errorf("the withdrawal must be audited in alice's name: %+v", rows)
	}
	if after := e.get("/operator?tab=todo", "oscar"); strings.Contains(after, req.RequestID) {
		t.Errorf("a withdrawn request is still in the \"to do\" tab")
	}
	// The organisation is not blocked: the next change is held again instead of refused.
	if c := e.fileUsage("iuse-fourth"); c != http.StatusSeeOther {
		t.Errorf("a change after the withdrawal: HTTP %d, want 303 (held)", c)
	}
	// An operator who decides meanwhile wins: a decided request cannot be withdrawn.
	second := e.heldRequests(guardWRPA)
	var open *model.Request
	for _, r := range second {
		if r.Status == model.ReqStatusUnderReview {
			open = r
		}
	}
	if open == nil {
		t.Fatal("no held request after the second change")
	}
	if rec := e.do(http.MethodPost, "/operator/requests/"+open.RequestID+"/decision", "oscar", reviewForm("ACCEPT")); rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance: HTTP %d", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/declarant/requests/"+open.RequestID+"/delete", "alice", nil); rec.Code != http.StatusConflict {
		t.Errorf("withdrawing a decided request: HTTP %d, want 409", rec.Code)
	}
}

// The reason shown comes from the stored request: an unknown cause reads as a general message, and the
// stored text is never shown.
func TestHeldRequest_UnknownCauseReadsAsGeneralMessage(t *testing.T) {
	e := newHeldEnv(t)
	req := holdOne(t, e)
	stored, _ := e.fileRepo.GetRequest(req.RequestID)
	stored.HeldReason = "an operator measure applies to the service of the new intended use"
	if err := e.fileRepo.SaveRequest(stored); err != nil {
		t.Fatal(err)
	}
	body := e.get("/operator?tab=todo", "oscar")
	if !strings.Contains(body, "needs the review of an operator") || strings.Contains(body, "operator measure applies") {
		t.Errorf("an unknown cause must read as the general message")
	}
}

// get returns the body of a page read by a user.
func (e *guardEnv) get(path, username string) string {
	e.t.Helper()
	rec := e.do(http.MethodGet, path, username, nil)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("GET %s as %s: HTTP %d", path, username, rec.Code)
	}
	return rec.Body.String()
}
