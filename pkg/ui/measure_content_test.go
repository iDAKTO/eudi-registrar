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

// The organisation has two uses and an operator withdraws the certificate of the first. The declarant
// then gives the second the purpose, privacy policy and attributes of the first. The change is held
// for an operator, shown with its measure on the review page, and an acceptance without the box is
// refused; with the box, the certificate of the second is replaced and the first stays withdrawn.
func TestMeasure_ChangedUseTakingTheContentOfAWithdrawnUseThroughThePortal(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	// 1. A harmless second use, applied at once: there is no measure yet.
	if c := e.fileUsage("iuse-newsletter"); c != http.StatusSeeOther {
		t.Fatalf("second use: HTTP %d", c)
	}
	first := e.wrp(guardWRPA).Services[0].IntendedUses[0]
	if !hasIntendedUse(e.wrp(guardWRPA), "iuse-newsletter") {
		t.Fatal("the harmless use must be applied at once")
	}
	// 2. The operator withdraws the certificate of the first use.
	var withdrawn string
	for _, c := range e.wrp(guardWRPA).Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" && c.IUseID == first.IntendedUseID {
			withdrawn = c.ID
		}
	}
	if withdrawn == "" {
		t.Fatal("no certificate for the first use")
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {withdrawn}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"abuse of the intended use"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("revocation: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	before := validRegistrationCertificates(e.wrp(guardWRPA))

	// 3. The second use takes the content of the first.
	var claims []string
	for _, c := range first.Credentials[0].Claims {
		claims = append(claims, c.Path[0].(string))
	}
	form := usageForm(e, guardWRPA, "iuse-newsletter")
	form.Set("purpose", first.Purpose[0].Value)
	form.Set("policy_url", first.PrivacyPolicy.PolicyURI)
	form.Set("claims", strings.Join(claims, ","))
	form.Set("cred_format", first.Credentials[0].Format)
	form.Set("cred_type", first.Credentials[0].Type)
	if rec := e.do(http.MethodPost, "/declarant/new-request", "alice", form); rec.Code != http.StatusSeeOther {
		t.Fatalf("change of the second use: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if got := validRegistrationCertificates(e.wrp(guardWRPA)); got != before {
		t.Fatalf("a certificate was issued without review (%d valid, %d before)", got, before)
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 || held[0].Status != model.ReqStatusUnderReview {
		t.Fatalf("the change must be held for an operator, got %d held request(s)", len(held))
	}
	for _, r := range e.requestsAll(guardWRPA) {
		if r.Status == model.ReqStatusApplied && r.Decision != nil && r.Decision.DecidedBy == "system" && r.RequestID == held[0].RequestID {
			t.Fatal("the change was applied by the system")
		}
	}

	// The review page shows a box for the changed use, with the withdrawn certificate and its reason.
	review := e.get("/operator/requests/"+held[0].RequestID, "ada")
	ids := measureIDs(review)
	if len(ids) != 1 || !strings.Contains(review, "abuse of the intended use") || !strings.Contains(review, "oscar") || !strings.Contains(review, "Changed use") {
		t.Fatalf("the review page must show one box for the changed use with the measure (boxes: %d)", len(ids))
	}
	if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", reviewForm("ACCEPT")); rec.Code != http.StatusConflict {
		t.Fatalf("acceptance without the box: HTTP %d, want 409", rec.Code)
	}
	if got := validRegistrationCertificates(e.wrp(guardWRPA)); got != before {
		t.Fatalf("the refused acceptance issued a certificate (%d valid, %d before)", got, before)
	}
	confirmed := reviewForm("ACCEPT")
	confirmed.Add("confirm_measure", ids[0])
	if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", confirmed); rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance with the box: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	after := e.wrp(guardWRPA)
	for _, c := range after.Certificates {
		if c.ID == withdrawn && (c.Status != "REVOKED" || !c.OperatorHold) {
			t.Errorf("the withdrawn certificate must stay withdrawn, got %s, hold %v", c.Status, c.OperatorHold)
		}
	}
	if got := validRegistrationCertificates(after); got != before {
		t.Errorf("the certificate of the changed use replaces the old one: %d valid, %d before", got, before)
	}
}

// A resumption that would issue a registration certificate with other content than before, while an
// operator measure is in force, answers 409 and leaves the organisation suspended with nothing issued.
func TestMeasure_ResumptionWithChangedContentAnswers409(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
	if c := e.fileUsage("iuse-newsletter"); c != http.StatusSeeOther { // a second certificate, which has a recorded content
		t.Fatalf("second use: HTTP %d", c)
	}
	e.withdrawFirstRegistrationCertificate()
	form := func(action string) url.Values {
		return url.Values{"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"Decision of the supervisory body"}}
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form("SUSPEND")); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d", rec.Code)
	}
	w := e.wrp(guardWRPA)
	w.LegalName = "Changed While Suspended"
	if err := e.fileRepo.SaveWRP(w); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form("RESUME")); rec.Code != http.StatusConflict {
		t.Fatalf("resumption with changed content: HTTP %d, want 409: %s", rec.Code, rec.Body.String())
	}
	after := e.wrp(guardWRPA)
	if model.CanonicalWRPStatus(after.Status) != model.WRPStatusSuspended || validRegistrationCertificates(after) != 0 {
		t.Errorf("the refused resumption changed the organisation: status %s, %d valid registration certificates", after.Status, validRegistrationCertificates(after))
	}
}
