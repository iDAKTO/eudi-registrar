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
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// An operator withdrew a registration certificate of a service. A declarant who then declares a new
// intended use on that service does not get a certificate for it without review: the change is held
// for an operator, with a reason that names the measure, and an operator who accepts it issues the
// certificate of the new use while the withdrawn one stays withdrawn.
func TestHeldRequest_NewUseOnAServiceUnderAnOperatorMeasure(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	var withdrawn string
	for _, c := range e.wrp(guardWRPA).Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			withdrawn = c.ID
		}
	}
	if withdrawn == "" {
		t.Fatal("test set-up: no registration certificate to withdraw")
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {withdrawn}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"abuse of the intended use"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("revocation by the operator: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	before := validRegistrationCertificates(e.wrp(guardWRPA))

	// The declarant declares the use again under an identifier of their choice.
	if c := e.fileUsage("iuse-declared-again"); c != http.StatusSeeOther {
		t.Fatalf("new intended use: HTTP %d, want it held", c)
	}
	if got := validRegistrationCertificates(e.wrp(guardWRPA)); got != before {
		t.Fatalf("a certificate was issued without review for a new use of a service under an operator measure (%d valid, %d before)", got, before)
	}
	if hasIntendedUse(e.wrp(guardWRPA), "iuse-declared-again") {
		t.Error("the new intended use was published before an operator reviewed it")
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 || held[0].Status != model.ReqStatusUnderReview {
		t.Fatalf("one held request under review expected, got %d", len(held))
	}

	// The operators and the declarant read why it waits.
	const reason = "An operator withdrew a registration certificate of this organisation"
	if queue := e.get("/operator?tab=todo", "oscar"); !strings.Contains(queue, held[0].RequestID) || !strings.Contains(queue, reason) {
		t.Error("the operator's queue must list the held request with the reason of the measure")
	}
	if page := e.get("/declarant/requests/"+held[0].RequestID, "alice"); !strings.Contains(page, reason) {
		t.Error("the declarant's page must give the reason of the hold")
	}

	// A second such change while the first waits is refused with its own message.
	rec := e.do(http.MethodPost, "/declarant/new-request", "alice", usageForm(e, guardWRPA, "iuse-declared-a-third-time"))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "withdrew a registration certificate") {
		t.Errorf("second change while one is held: HTTP %d, want 409 with the message about the measure", rec.Code)
	}

	// The review page shows the measure: the certificate that was withdrawn, when, by whom and why.
	review := e.get("/operator/requests/"+held[0].RequestID, "ada")
	for _, want := range []string{"confirm_measure", "iuse-declared-again", "oscar", "abuse of the intended use"} {
		if !strings.Contains(review, want) {
			t.Errorf("the review page must show the measure (%q missing)", want)
		}
	}

	// An acceptance that does not confirm the use is refused and issues nothing.
	if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", reviewForm("ACCEPT")); rec.Code != http.StatusConflict {
		t.Fatalf("acceptance without the confirmation: HTTP %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if hasIntendedUse(e.wrp(guardWRPA), "iuse-declared-again") || validRegistrationCertificates(e.wrp(guardWRPA)) != before {
		t.Fatal("the refused acceptance changed the register")
	}
	if got := e.heldRequests(guardWRPA); len(got) != 1 || got[0].Status != model.ReqStatusUnderReview {
		t.Fatal("the refused acceptance must leave the request under review")
	}

	// An operator accepts and confirms: the new use gets its certificate, the withdrawn one stays
	// withdrawn, and the confirmation is in the history and the audit log with the actor.
	confirmed := reviewForm("ACCEPT")
	for _, id := range measureIDs(review) {
		confirmed.Add("confirm_measure", id)
	}
	if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", confirmed); rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance by an operator: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	stored, _ := e.repo.GetRequest(held[0].RequestID)
	if stored == nil || !historyMentions(stored, "ada", "accepted a change to uses under a measure") {
		t.Error("the confirmation must be in the history of the request, with the operator")
	}
	if !auditHas(e, "APPLY_REQUEST", "measureConfirmedBy", "ada") {
		t.Error("the confirmation must be in the audit log, with the operator")
	}
	after := e.wrp(guardWRPA)
	if !hasIntendedUse(after, "iuse-declared-again") {
		t.Error("the accepted intended use is not registered")
	}
	if got := validRegistrationCertificates(after); got != before+1 {
		t.Errorf("want one more valid registration certificate after the acceptance, got %d (before %d)", got, before)
	}
	for _, c := range after.Certificates {
		if c.ID == withdrawn && (c.Status != "REVOKED" || !c.OperatorHold) {
			t.Errorf("the withdrawn certificate must stay revoked and under the measure, got status %s, hold %v", c.Status, c.OperatorHold)
		}
	}
}

// measureIDs returns the values of the confirmation checkboxes of a review page.
func measureIDs(page string) []string {
	var ids []string
	const marker = `name="confirm_measure" value="`
	for {
		i := strings.Index(page, marker)
		if i < 0 {
			return ids
		}
		page = page[i+len(marker):]
		j := strings.Index(page, `"`)
		ids = append(ids, page[:j])
	}
}

func historyMentions(req *model.Request, by, text string) bool {
	for _, h := range req.History {
		if h.By == by && strings.Contains(h.Comment, text) {
			return true
		}
	}
	return false
}

// auditHas reports whether an audit row of the action carries the detail.
func auditHas(e *guardEnv, action, key, value string) bool {
	rows, err := e.repo.ListAudit(repository.AuditFilter{Action: action})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, r := range rows {
		if r.Details[key] == value {
			return true
		}
	}
	return false
}
