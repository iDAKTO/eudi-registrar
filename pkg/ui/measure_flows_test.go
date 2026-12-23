// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// hookRepo runs a function right after the portal has read the organisation, once: a request that
// completes between the read and the write of another.
type hookRepo struct {
	repository.Repository
	target string
	hook   atomic.Pointer[func()]
}

func (r *hookRepo) GetWRP(id string) (*model.WalletRelyingParty, error) {
	w, err := r.Repository.GetWRP(id)
	if id == r.target {
		if f := r.hook.Swap(nil); f != nil {
			(*f)()
		}
	}
	return w, err
}

func (e *guardEnv) withdrawFirstRegistrationCertificate() string {
	e.t.Helper()
	for _, c := range e.wrp(guardWRPA).Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {c.ID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"abuse of the intended use"}}); rec.Code != http.StatusSeeOther {
				e.t.Fatalf("revocation by the operator: HTTP %d: %s", rec.Code, rec.Body.String())
			}
			return c.ID
		}
	}
	e.t.Fatal("no registration certificate to withdraw")
	return ""
}

// identityReviewForm accepts an identity change: every criterion of the grid is confirmed.
func identityReviewForm() url.Values {
	f := url.Values{"action": {"ACCEPT"}}
	for _, c := range []string{"check_legal_name", "check_identifiers", "check_url", "check_mandate", "check_entitlements", "check_intermediary", "check_no_other_registration"} {
		f.Set(c, "on")
	}
	return f
}

// A declarant who sends, in one submission, a use under a new identifier and a change of the
// sub-entitlements of the service: the transparency part is held, and the identity part filed for the operator does not
// carry the held use. Accepting the identity part issues nothing new; the held part is decided on its
// own, with the measure shown and confirmed.
func TestMixedSubmission_HeldUseDoesNotComeBackThroughTheIdentityPart(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	withdrawn := e.withdrawFirstRegistrationCertificate()
	before := validRegistrationCertificates(e.wrp(guardWRPA))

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
		for _, r := range e.requestsAll(guardWRPA) {
			t.Logf("request %s type %s status %s held %q", r.RequestID, r.Type, r.Status, r.HeldReason)
		}
		t.Fatalf("a held transparency part and an identity part under review expected (held %v, identity %v)", held != nil, identity != nil)
	}
	if !hasIntendedUseIn(&held.Proposed, "iuse-mixed") {
		t.Fatal("the held part must carry the new use")
	}
	if hasIntendedUseIn(&identity.Proposed, "iuse-mixed") {
		t.Fatal("the identity part must not carry the held use")
	}
	if len(identity.Proposed.Services[0].SubEntitlements) != 1 {
		t.Fatal("the identity part must carry the change of the sub-entitlements")
	}

	// The operator accepts the identity part: nothing new is issued for the held use.
	if rec := e.do(http.MethodPost, "/operator/requests/"+identity.RequestID+"/decision", "ada", identityReviewForm()); rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance of the identity part: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	after := e.wrp(guardWRPA)
	if hasIntendedUse(after, "iuse-mixed") {
		t.Error("the held use reached the register through the identity part")
	}
	if got := validRegistrationCertificates(after); got != before {
		t.Errorf("accepting the identity part issued registration certificates: %d valid, %d before", got, before)
	}
	if len(after.Services[0].SubEntitlements) != 1 {
		t.Error("the identity part was not applied")
	}

	// The held part is stale now. It is rebased, then decided on its own: the measure is shown and
	// must be confirmed.
	if rec := e.do(http.MethodPost, "/operator/requests/"+held.RequestID+"/sync-version", "ada", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("rebase of the held part: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	review := e.get("/operator/requests/"+held.RequestID, "ada")
	ids := measureIDs(review)
	if len(ids) != 1 || !strings.Contains(review, "abuse of the intended use") {
		t.Fatalf("the review page of the held part must show the measure, got %d confirmation(s)", len(ids))
	}
	if rec := e.do(http.MethodPost, "/operator/requests/"+held.RequestID+"/decision", "ada", reviewForm("ACCEPT")); rec.Code != http.StatusConflict {
		t.Fatalf("acceptance of the held part without the confirmation: HTTP %d, want 409", rec.Code)
	}
	if got := validRegistrationCertificates(e.wrp(guardWRPA)); got != before {
		t.Fatalf("the refused acceptance issued a certificate (%d valid, %d before)", got, before)
	}
	confirmed := reviewForm("ACCEPT")
	confirmed.Add("confirm_measure", ids[0])
	if rec := e.do(http.MethodPost, "/operator/requests/"+held.RequestID+"/decision", "ada", confirmed); rec.Code != http.StatusSeeOther {
		t.Fatalf("confirmed acceptance of the held part: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	final := e.wrp(guardWRPA)
	if !hasIntendedUse(final, "iuse-mixed") || validRegistrationCertificates(final) != before+1 {
		t.Errorf("the confirmed use must be issued (valid %d, before %d)", validRegistrationCertificates(final), before)
	}
	for _, c := range final.Certificates {
		if c.ID == withdrawn && (c.Status != "REVOKED" || !c.OperatorHold) {
			t.Errorf("the withdrawn certificate must stay withdrawn, got %s, hold %v", c.Status, c.OperatorHold)
		}
	}
}

func hasIntendedUseIn(w *model.WalletRelyingParty, id string) bool { return hasIntendedUse(w, id) }

func (e *guardEnv) requestsAll(wrpID string) []*model.Request {
	e.t.Helper()
	reqs, _, err := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: wrpID})
	if err != nil {
		e.t.Fatal(err)
	}
	return reqs
}

// A held request that is rebased still needs the confirmation of the measure.
func TestHeldRequest_RebasedStillNeedsTheConfirmationOfTheMeasure(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	e.withdrawFirstRegistrationCertificate()
	if c := e.fileUsage("iuse-held"); c != http.StatusSeeOther {
		t.Fatalf("new use: HTTP %d", c)
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 {
		t.Fatalf("one held request expected, got %d", len(held))
	}
	// An identity change is accepted meanwhile: the held request goes stale.
	later := e.wrp(guardWRPA)
	later.URL = "https://www.changed-later.example"
	if err := e.fileRepo.SaveWRP(later); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/sync-version", "ada", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("rebase: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	before := validRegistrationCertificates(e.wrp(guardWRPA))
	if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", reviewForm("ACCEPT")); rec.Code != http.StatusConflict {
		t.Fatalf("rebased request accepted without the confirmation: HTTP %d, want 409", rec.Code)
	}
	if validRegistrationCertificates(e.wrp(guardWRPA)) != before {
		t.Fatal("a certificate was issued without the confirmation")
	}
}

// An access certificate that an operator revoked blocks the changes of the organisation: they are
// held for an operator, with a reason, never answered with a server error.
func TestChangeOfAnOrganisationWhoseAccessCertificateIsUnderAMeasureIsHeld(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	wrpac := e.activeCert(guardWRPA, "WRPAC")
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {wrpac.ID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"key compromise"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("revocation of the access certificate: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	// A change applied without review (a new use on a service that has no measure on a registration
	// certificate) is held, not refused.
	if c := e.fileUsage("iuse-after-wrpac"); c != http.StatusSeeOther {
		t.Fatalf("change of the organisation: HTTP %d, want it held (303)", c)
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 || held[0].Status != model.ReqStatusUnderReview {
		t.Fatalf("one held request under review expected, got %d", len(held))
	}
	if hasIntendedUse(e.wrp(guardWRPA), "iuse-after-wrpac") {
		t.Error("the held change reached the register")
	}
	if page := e.get("/declarant/requests/"+held[0].RequestID, "alice"); !strings.Contains(page, "access certificate") {
		t.Error("the declarant's page must give the reason of the hold")
	}
	// A second change while one is held is refused with a clear 409.
	rec := e.do(http.MethodPost, "/declarant/new-request", "alice", usageForm(e, guardWRPA, "iuse-second-after-wrpac"))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "access certificate") {
		t.Errorf("second change while one is held: HTTP %d, want 409 with the message about the access certificate", rec.Code)
	}
	// The operator cannot accept it before the measure is lifted: a clear 409, nothing changes.
	if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", reviewForm("ACCEPT")); rec.Code != http.StatusConflict {
		t.Errorf("acceptance under the measure: HTTP %d, want 409", rec.Code)
	}
}

// An operator who records that the organisation asked for a suspension or a cancellation writes
// down the reference of its request: that origin needs no supervisory body and no proportionality
// assessment, so it is not a way round them.
func TestOperatorLifecycle_AnOrganisationRequestNeedsItsReference(t *testing.T) {
	e := newLifecycleEnv(t)
	form := func() url.Values {
		return url.Values{"action": {"SUSPEND"}, "origin": {"WRP_SELF"}, "lifecycle_reason": {"The organisation asked for it"}}
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form()); rec.Code != http.StatusBadRequest {
		t.Fatalf("no reference: HTTP %d, want 400", rec.Code)
	}
	long := form()
	long.Set("organisation_request_ref", strings.Repeat("r", 257))
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", long); rec.Code != http.StatusBadRequest {
		t.Fatalf("reference too long: HTTP %d, want 400", rec.Code)
	}
	if st := model.CanonicalWRPStatus(e.wrp(guardWRPA).Status); st != model.WRPStatusRegistered {
		t.Fatalf("a refused request changed the status to %s", st)
	}
	ok := form()
	ok.Set("organisation_request_ref", "LETTER-2026-04-18")
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", ok); rec.Code != http.StatusSeeOther {
		t.Fatalf("with the reference: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	w := e.wrp(guardWRPA)
	last := w.StatusHistory[len(w.StatusHistory)-1]
	if last.Origin != "WRP_SELF" || last.RequestRef != "LETTER-2026-04-18" || last.ControlRef != "" || last.Actor != "oscar" {
		t.Errorf("the history entry must keep the reference of the request and the operator: %+v", last)
	}
	rows := e.audit("WRP_SUSPENDED", guardWRPA)
	if len(rows) != 1 || rows[0].Details["organisation_request_ref"] != "LETTER-2026-04-18" {
		t.Errorf("the audit row must carry the reference: %+v", rows)
	}
	// The organisation's own route is unchanged.
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/cancel", "alice", nil); rec.Code != http.StatusSeeOther {
		t.Errorf("the organisation's own cancellation: HTTP %d, want 303", rec.Code)
	}
}

// A resumption that is posted while another operator's cancellation completes between its read and
// its write is refused: the organisation stays cancelled with no valid certificate, and the history
// never says that it was resumed.
func TestOperatorLifecycle_AResumptionRacingACancellationIsRefused(t *testing.T) {
	var hook *hookRepo
	e := setupGuardEnvWrapped(t, false, func(r repository.Repository) repository.Repository {
		hook = &hookRepo{Repository: r, target: guardWRPA}
		return hook
	}, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	form := func(action string) url.Values {
		return url.Values{"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"Decision of the supervisory body"}}
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form("SUSPEND")); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d", rec.Code)
	}

	cancel := func() {
		if err := e.issSvc.RevokeAllForWRP(guardWRPA, "cancellation", "oscar"); err != nil {
			t.Error(err)
		}
		w := e.wrp(guardWRPA)
		w.Status = model.WRPStatusCancelled
		if err := e.fileRepo.SaveWRP(w); err != nil {
			t.Error(err)
		}
	}
	hook.hook.Store(&cancel)
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form("RESUME")); rec.Code != http.StatusConflict {
		t.Fatalf("resumption after a cancellation: HTTP %d, want 409: %s", rec.Code, rec.Body.String())
	}
	w := e.wrp(guardWRPA)
	if w.Status != model.WRPStatusCancelled {
		t.Fatalf("status %s, want CANCELLED", w.Status)
	}
	for _, c := range w.Certificates {
		if c.Status == "VALID" {
			t.Errorf("certificate %s %s%s is valid on a cancelled organisation", c.Type, c.SerialHex, c.ID)
		}
	}
	for _, h := range w.StatusHistory {
		if h.ToStatus == model.WRPStatusRegistered {
			t.Errorf("the history says that the organisation was resumed: %+v", h)
		}
	}
}

// A use that comes back on a new service (the service renamed) is reviewed by an operator who is
// told about the measure: the acceptance is refused with 409 and issues nothing without the
// confirmation, and the review page names the service of the withdrawn certificate.
func TestNewServiceUnderAnOperatorMeasureNeedsTheConfirmation(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	withdrawn := e.withdrawFirstRegistrationCertificate()
	before := validRegistrationCertificates(e.wrp(guardWRPA))
	oldService := e.wrp(guardWRPA).Services[0].ServiceIdentifier

	form := usageForm(e, guardWRPA, "iuse-on-new-service")
	form.Set("service_id", "srv-renamed")
	if rec := e.do(http.MethodPost, "/declarant/new-request", "alice", form); rec.Code != http.StatusSeeOther {
		t.Fatalf("new service: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var pending *model.Request
	for _, r := range e.requestsAll(guardWRPA) {
		if r.Status == model.ReqStatusUnderReview && hasIntendedUseIn(&r.Proposed, "iuse-on-new-service") {
			pending = r
		}
	}
	if pending == nil {
		t.Fatal("the new service must wait for an operator")
	}
	review := e.get("/operator/requests/"+pending.RequestID, "ada")
	ids := measureIDs(review)
	if len(ids) != 1 || !strings.Contains(review, oldService) || !strings.Contains(review, "abuse of the intended use") {
		t.Fatalf("the review page must show the measure and the service of the withdrawn certificate (%d confirmation(s))", len(ids))
	}
	if rec := e.do(http.MethodPost, "/operator/requests/"+pending.RequestID+"/decision", "ada", identityReviewForm()); rec.Code != http.StatusConflict {
		t.Fatalf("acceptance without the confirmation: HTTP %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if got := e.wrp(guardWRPA); len(got.Services) != 1 || validRegistrationCertificates(got) != before {
		t.Fatal("the refused acceptance changed the register")
	}
	confirmed := identityReviewForm()
	confirmed.Add("confirm_measure", ids[0])
	if rec := e.do(http.MethodPost, "/operator/requests/"+pending.RequestID+"/decision", "ada", confirmed); rec.Code != http.StatusSeeOther {
		t.Fatalf("confirmed acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	final := e.wrp(guardWRPA)
	if validRegistrationCertificates(final) != before+1 || !hasIntendedUse(final, "iuse-on-new-service") {
		t.Errorf("the confirmed certificate must be issued (valid %d, before %d)", validRegistrationCertificates(final), before)
	}
	for _, c := range final.Certificates {
		if c.ID == withdrawn && (c.Status != "REVOKED" || !c.OperatorHold) {
			t.Errorf("the withdrawn certificate must stay withdrawn: %s, hold %v", c.Status, c.OperatorHold)
		}
	}
}

// beforeRepo runs a function just before the n-th read of the organisation.
type beforeRepo struct {
	repository.Repository
	target string
	n      int
	calls  int
	hook   func()
}

func (r *beforeRepo) GetWRP(id string) (*model.WalletRelyingParty, error) {
	if id == r.target {
		r.calls++
		if r.calls == r.n && r.hook != nil {
			r.hook()
		}
	}
	return r.Repository.GetWRP(id)
}

// A resumption that arrives while a cancellation is being recorded waits for it (the revocation and
// the change of status are one critical section of the issuance service) and then finds the
// organisation cancelled, which is final: the organisation ends cancelled with no valid certificate.
func TestOperatorLifecycle_AResumptionDuringACancellationWaitsAndIsRefused(t *testing.T) {
	var hook *beforeRepo
	e := setupGuardEnvWrapped(t, false, func(r repository.Repository) repository.Repository {
		hook = &beforeRepo{Repository: r, target: guardWRPA}
		return hook
	}, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	form := func(action string) url.Values {
		return url.Values{"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"Decision of the supervisory body"}}
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form("SUSPEND")); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d", rec.Code)
	}
	// Reads of the organisation by the cancellation: the handler (1), the check of the stored
	// record (2), the one that records the status, inside the critical section (3). A resumption
	// starts before the third.
	resumed := make(chan error, 1)
	hook.calls, hook.n = 0, 3
	hook.hook = func() {
		go func() { resumed <- e.issSvc.ResumeWRPAndIssueNewCertificates(guardWRPA, "oscar") }()
		time.Sleep(300 * time.Millisecond)
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form("CANCEL")); rec.Code != http.StatusSeeOther {
		t.Fatalf("cancellation: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if err := <-resumed; !errors.Is(err, issuance.ErrWRPNotSuspended) {
		t.Fatalf("the resumption must find the organisation cancelled, got %v", err)
	}
	w := e.wrp(guardWRPA)
	if w.Status != model.WRPStatusCancelled {
		t.Fatalf("status %s, want CANCELLED", w.Status)
	}
	for _, c := range w.Certificates {
		if c.Status == "VALID" {
			t.Errorf("certificate %s %s%s is valid on a cancelled organisation", c.Type, c.SerialHex, c.ID)
		}
	}
	if last := w.StatusHistory[len(w.StatusHistory)-1]; last.FromStatus != model.WRPStatusSuspended || last.ToStatus != model.WRPStatusCancelled {
		t.Errorf("the history must say what the stored record was: %+v", last)
	}
}
