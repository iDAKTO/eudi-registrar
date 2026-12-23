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

func measureEnv(t *testing.T) *guardEnv {
	return setupGuardEnvWrapped(t, false, nil, nil, nil, func(h *ui.UIHandler) {
		h.SetNotifier(notifytest.New())
		h.SetDebug(true, "dev")
	})
}

// withdrawFirstUse has a harmless second use applied at once, then has the operator withdraw the
// certificate of the first use. It returns the first use and the withdrawn certificate.
func (e *guardEnv) withdrawFirstUse() (model.IntendedUse, string) {
	e.t.Helper()
	if c := e.fileUsage("iuse-newsletter"); c != http.StatusSeeOther {
		e.t.Fatalf("second use: HTTP %d", c)
	}
	first := e.wrp(guardWRPA).Services[0].IntendedUses[0]
	var withdrawn string
	for _, c := range e.wrp(guardWRPA).Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" && c.IUseID == first.IntendedUseID {
			withdrawn = c.ID
		}
	}
	if withdrawn == "" {
		e.t.Fatal("no certificate for the first use")
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {withdrawn}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"abuse of the intended use"}}); rec.Code != http.StatusSeeOther {
		e.t.Fatalf("revocation: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	return first, withdrawn
}

// editedFirstUse files the first use again with another purpose and one more attribute.
func (e *guardEnv) editFirstUse(first model.IntendedUse) int {
	e.t.Helper()
	var claims []string
	for _, c := range first.Credentials[0].Claims {
		claims = append(claims, c.Path[0].(string))
	}
	claims = append(claims, "birthdate")
	form := usageForm(e, guardWRPA, first.IntendedUseID)
	form.Set("purpose", "EDITED WHILE WITHHELD "+first.Purpose[0].Value)
	form.Set("policy_url", first.PrivacyPolicy.PolicyURI)
	form.Set("claims", strings.Join(claims, ","))
	form.Set("cred_format", first.Credentials[0].Format)
	form.Set("cred_type", first.Credentials[0].Type)
	return e.do(http.MethodPost, "/declarant/new-request", "alice", form).Code
}

// Three steps through the portal: a harmless use, a measure on the first use, an
// edit of the first use. The edit is held for an operator and nothing of it reaches the register; the
// page of the lift shows the content of the withdrawn certificate and says so; the lift works.
func TestPortal_EditOfTheWithdrawnUseIsHeldAndTheLiftShowsTheContent(t *testing.T) {
	e := measureEnv(t)
	first, withdrawn := e.withdrawFirstUse()
	before := validRegistrationCertificates(e.wrp(guardWRPA))

	if code := e.editFirstUse(first); code != http.StatusSeeOther {
		t.Fatalf("edit of the withdrawn use: HTTP %d", code)
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 || held[0].Status != model.ReqStatusUnderReview {
		t.Fatalf("the edit must be held for an operator, got %d held request(s)", len(held))
	}
	if got := e.wrp(guardWRPA).Services[0].IntendedUses[0].Purpose[0].Value; strings.Contains(got, "EDITED") {
		t.Fatalf("the held edit reached the register: %q", got)
	}
	// The review page lists the confirmation for the changed use.
	review := e.get("/operator/requests/"+held[0].RequestID, "ada")
	if ids := measureIDs(review); len(ids) != 1 || !strings.Contains(review, "Changed use") {
		t.Fatalf("the review page must show the changed use under the measure (boxes: %d)", len(ids))
	}
	// The page of the organisation shows the content to be signed, the same as the withdrawn one, and
	// carries its digest; the revoke form asks for a reason.
	page := e.get("/operator/wrp/"+guardWRPA, "oscar")
	if !strings.Contains(page, "This is the content of the withdrawn certificate.") || !strings.Contains(page, `name="content_digest"`) {
		t.Fatal("the page of the lift must say that the content is the withdrawn one and carry the digest")
	}
	if !strings.Contains(page, `name="reason_code"`) || strings.Contains(page, `name="reason" value="keyCompromise"`) {
		t.Fatal("the revoke form must ask for a reason code and not send a constant reason")
	}
	if !strings.Contains(review, "Measure of the operator") {
		t.Fatal("the review page must show the reason code of the measure")
	}
	if got := validRegistrationCertificates(e.wrp(guardWRPA)); got != before {
		t.Fatalf("a certificate was issued by the held edit: %d valid, %d before", got, before)
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "oscar", url.Values{"cert_id": {withdrawn}, "reason": {"checked"}, "content_digest": {e.liftDigest(guardWRPA, withdrawn)}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("lift: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if got := validRegistrationCertificates(e.wrp(guardWRPA)); got != before+1 {
		t.Fatalf("the lift issues the certificate: %d valid, want %d", got, before+1)
	}
}

// A change made between the page of the lift and the lift is refused with a 409: nothing is issued and
// the measure stays. The page shown after that change says that the content differs.
func TestPortal_LiftAfterAChangeBetweenThePageAndTheLiftAnswers409(t *testing.T) {
	e := measureEnv(t)
	first, withdrawn := e.withdrawFirstUse()
	shown := e.liftDigest(guardWRPA, withdrawn)

	// An operator accepts the edit of the withdrawn use (confirmed) after the page was built.
	if code := e.editFirstUse(first); code != http.StatusSeeOther {
		t.Fatalf("edit: HTTP %d", code)
	}
	held := e.heldRequests(guardWRPA)
	if len(held) != 1 {
		t.Fatalf("held requests: %d", len(held))
	}
	review := e.get("/operator/requests/"+held[0].RequestID, "ada")
	confirmed := reviewForm("ACCEPT")
	for _, id := range measureIDs(review) {
		confirmed.Add("confirm_measure", id)
	}
	if rec := e.do(http.MethodPost, "/operator/requests/"+held[0].RequestID+"/decision", "ada", confirmed); rec.Code != http.StatusSeeOther {
		t.Fatalf("acceptance with the box: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	before := validRegistrationCertificates(e.wrp(guardWRPA))

	rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "oscar", url.Values{"cert_id": {withdrawn}, "reason": {"checked"}, "content_digest": {shown}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("lift of a content that is not the shown one: HTTP %d, want 409", rec.Code)
	}
	after := e.wrp(guardWRPA)
	if got := validRegistrationCertificates(after); got != before {
		t.Fatalf("a refused lift issued a certificate: %d valid, %d before", got, before)
	}
	for _, c := range after.Certificates {
		if c.ID == withdrawn && !c.OperatorHold {
			t.Fatal("the measure was lifted by a refused lift")
		}
	}
	page := e.get("/operator/wrp/"+guardWRPA, "oscar")
	if !strings.Contains(page, "This content is not the one of the withdrawn certificate") || !strings.Contains(page, "EDITED WHILE WITHHELD") {
		t.Fatal("the page must show the content that would be signed and say that it differs from the withdrawn certificate")
	}
	// The same lift with the digest of the page as it is now works.
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "oscar", url.Values{"cert_id": {withdrawn}, "reason": {"checked"}, "content_digest": {e.liftDigest(guardWRPA, withdrawn)}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("unchanged lift: HTTP %d: %s", rec.Code, rec.Body.String())
	}
}

// The revocation of one certificate by an operator needs a reason code from the list and a text: a
// request without them is refused and nothing is revoked; both are kept with the measure and shown on
// the review page that later asks for the confirmation.
func TestPortal_RevocationNeedsAReasonCodeAndAText(t *testing.T) {
	e := measureEnv(t)
	var cert string
	for _, c := range e.wrp(guardWRPA).Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			cert = c.ID
		}
	}
	post := func(form url.Values) int {
		form.Set("cert_id", cert)
		return e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", form).Code
	}
	for name, form := range map[string]url.Values{
		"no reason at all":      {},
		"the old constant only": {"reason": {"keyCompromise"}},
		"code without text":     {"reason_code": {"keyCompromise"}},
		"text without code":     {"reason_text": {"because"}},
		"unknown code":          {"reason_code": {"whatever"}, "reason_text": {"because"}},
	} {
		if code := post(form); code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d, want 400", name, code)
		}
	}
	for _, c := range e.wrp(guardWRPA).Certificates {
		if c.ID == cert && c.Status != "VALID" {
			t.Fatal("a refused revocation revoked the certificate")
		}
	}
	if code := post(url.Values{"reason_code": {"cessationOfOperation"}, "reason_text": {"the use is withdrawn by the organisation"}}); code != http.StatusSeeOther {
		t.Fatalf("revocation: HTTP %d", code)
	}
	for _, c := range e.wrp(guardWRPA).Certificates {
		if c.ID == cert && (c.RevocationReasonCode != "cessationOfOperation" || c.RevocationReason != "the use is withdrawn by the organisation") {
			t.Fatalf("the code and the text are kept with the measure: %+v", c)
		}
	}
}
