// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// registerThroughTwoIntermediaries registers two intermediaries and an organisation that uses both,
// so that its use has one registration certificate through each. It returns the organisation.
func registerThroughTwoIntermediaries(e *guardEnv) string {
	e.t.Helper()
	now := time.Now().UTC()
	var ids []string
	for _, s := range []struct{ siren, slug string }{{"000000208", "interone"}, {"000000216", "intertwo"}} {
		id := "FR-SIREN-" + s.siren
		f := guardFixture(id, s.siren, "Intermediary "+s.slug, s.slug)
		f.IsIntermediary = true
		req := &model.Request{RequestID: "req-" + s.slug, Type: model.ReqTypeCreate, WRPIdentifier: id, Status: model.ReqStatusUnderReview, SubmittedBy: "alice", SubmittedAt: &now, Proposed: f, CreatedAt: now, UpdatedAt: now}
		if err := e.fileRepo.SaveRequest(req); err != nil {
			e.t.Fatal(err)
		}
		if err := e.issSvc.ApplyAcceptedRequest(req, "oscar"); err != nil {
			e.t.Fatalf("intermediary %s: %v", id, err)
		}
		ids = append(ids, id)
	}
	const org = "FR-SIREN-000000109"
	f := guardFixture(org, "000000109", "Org Two Intermediaries", "twointer")
	f.UsesIntermediaries = ids
	req := &model.Request{RequestID: "req-twointer", Type: model.ReqTypeCreate, WRPIdentifier: org, Status: model.ReqStatusUnderReview, SubmittedBy: "alice", SubmittedAt: &now, Proposed: f, CreatedAt: now, UpdatedAt: now}
	if err := e.fileRepo.SaveRequest(req); err != nil {
		e.t.Fatal(err)
	}
	if err := e.issSvc.ApplyAcceptedRequest(req, "oscar"); err != nil {
		e.t.Fatalf("organisation: %v", err)
	}
	return org
}

var liftFormConfirm = regexp.MustCompile(`(?s)<form action="/operator/wrp/[^"]*/lift-hold"[^>]*data-confirm="([^"]*)"`)

// A lift of a use that is withdrawn through two intermediaries clears both measures and issues two
// certificates. The dialog that the operator confirms and the banner that follows say how many,
// instead of speaking of one certificate.
func TestLift_ThroughTwoIntermediariesTheDialogAndTheBannerSayHowMany(t *testing.T) {
	e := measureEnv(t)
	org := registerThroughTwoIntermediaries(e)
	var certs []string
	for _, c := range e.wrp(org).Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			certs = append(certs, c.ID)
		}
	}
	if len(certs) != 2 {
		t.Fatalf("one registration certificate per intermediary expected, got %d", len(certs))
	}
	for _, id := range certs {
		if rec := e.do(http.MethodPost, "/operator/wrp/"+org+"/revoke-cert", "oscar", url.Values{"cert_id": {id}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"abuse of the intended use"}}); rec.Code != http.StatusSeeOther {
			t.Fatalf("withdrawal: HTTP %d: %s", rec.Code, rec.Body.String())
		}
	}

	for lang, want := range map[string]string{"en": "2 certificates", "fr": "2 certificats", "el": "2 "} {
		page := e.get("/operator/wrp/"+org+"?lang="+lang, "oscar")
		forms := liftFormConfirm.FindAllStringSubmatch(page, -1)
		if len(forms) == 0 {
			t.Fatalf("?lang=%s: no lift form on the page", lang)
		}
		for _, m := range forms {
			dialog := html.UnescapeString(m[1])
			if !strings.Contains(dialog, want) {
				t.Errorf("?lang=%s: the dialog of a lift that issues two certificates does not say how many (%q): %q", lang, want, dialog)
			}
			if lang == "en" && strings.Contains(dialog, "A new certificate is issued") {
				t.Errorf("?lang=en: the dialog speaks of one certificate: %q", dialog)
			}
		}
	}

	rec := e.do(http.MethodPost, "/operator/wrp/"+org+"/lift-hold", "oscar", url.Values{"cert_id": {certs[0]}, "reason": {"reviewed"}, "content_digest": {e.liftDigest(org, certs[0])}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("lift: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if got := validRegistrationCertificates(e.wrp(org)); got != 2 {
		t.Fatalf("test set-up: the lift issued %d certificates, want 2", got)
	}
	loc := rec.Header().Get("Location")
	for lang, want := range map[string]string{"en": "2 new certificates", "fr": "2 nouveaux certificats", "el": "2 "} {
		page := e.get(loc+"&lang="+lang, "oscar")
		if !strings.Contains(page, want) {
			t.Errorf("?lang=%s: the banner after a lift that issued two certificates does not say how many (%q)", lang, want)
		}
		if lang == "en" && strings.Contains(page, "a new certificate was issued") {
			t.Errorf("?lang=en: the banner speaks of one certificate")
		}
	}
}

// A lift that issues one certificate keeps its wording: the dialog and the banner speak of one
// certificate, so that the count is shown only when there is more than one.
func TestLift_OfOneCertificateKeepsTheSingularWording(t *testing.T) {
	e := measureEnv(t)
	_, withdrawn := e.withdrawFirstUse()
	page := e.get("/operator/wrp/"+guardWRPA, "oscar")
	forms := liftFormConfirm.FindAllStringSubmatch(page, -1)
	if len(forms) == 0 {
		t.Fatal("no lift form on the page")
	}
	for _, m := range forms {
		if dialog := html.UnescapeString(m[1]); !strings.Contains(dialog, "A new certificate is issued in place of the revoked one.") {
			t.Errorf("the dialog of a lift of one certificate: %q", dialog)
		}
	}
	rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "oscar", url.Values{"cert_id": {withdrawn}, "reason": {"reviewed"}, "content_digest": {e.liftDigest(guardWRPA, withdrawn)}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("lift: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if banner := e.get(rec.Header().Get("Location"), "oscar"); !strings.Contains(banner, "a new certificate was issued") {
		t.Errorf("the banner of a lift of one certificate does not say that a new certificate was issued")
	}
}
