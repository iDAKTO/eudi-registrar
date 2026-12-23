// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// Static files are served; the directories that hold them are not listed.
func TestStatic_FilesAreServedDirectoriesAreNot(t *testing.T) {
	for _, theme := range shippedThemes() {
		t.Run(theme, func(t *testing.T) {
			t.Setenv("REGISTRAR_BRAND_MODE", theme)
			e := setupGuardEnv(t, false)

			if rec := e.do(http.MethodGet, "/static/"+theme+"/app.js", "", nil); rec.Code != http.StatusOK || rec.Body.Len() == 0 {
				t.Errorf("app.js of the theme: HTTP %d, %d bytes", rec.Code, rec.Body.Len())
			}
			if rec := e.do(http.MethodGet, "/static/style.css", "", nil); rec.Code != http.StatusOK {
				t.Errorf("style.css: HTTP %d", rec.Code)
			}
			for _, dir := range []string{"/static/", "/static", "/static/" + theme + "/", "/static/" + theme, "/static/idakto/fonts/", "/static/./"} {
				rec := e.do(http.MethodGet, dir, "", nil)
				body := rec.Body.String()
				redirect := rec.Code == http.StatusTemporaryRedirect || rec.Code == http.StatusMovedPermanently
				if rec.Code == http.StatusOK || (!redirect && strings.Contains(body, "<a href=")) || strings.Contains(body, "app.js") {
					t.Errorf("GET %s lists a directory: HTTP %d: %.120s", dir, rec.Code, body)
				}
			}
		})
	}
}

// The messages of the banners travel as codes: a link carrying any other text
// shows nothing; a code shows its translation.
func TestFlashMessages_AreCodesNotText(t *testing.T) {
	e := setupGuardEnv(t, false)
	const spoof = "Your account is suspended, call 0800 000 000"

	req := e.seedRequest("req-flash", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	for _, p := range []struct{ path, user string }{
		{"/operator/requests/" + req.RequestID, "oscar"},
		{"/operator/wrp/" + guardWRPA, "oscar"},
		{"/admin/accounts", "ada"},
	} {
		for _, name := range []string{"error", "success"} {
			body := e.do(http.MethodGet, p.path+"?"+name+"="+url.QueryEscape(spoof), p.user, nil).Body.String()
			if strings.Contains(body, spoof) {
				t.Errorf("GET %s?%s= shows a text it was given", p.path, name)
			}
		}
	}
	// A key of the catalogue that is not a flash message is not shown either.
	body := e.do(http.MethodGet, "/operator/wrp/"+guardWRPA+"?success=server.operator.revoke_error", "oscar", nil).Body.String()
	if strings.Contains(body, "The certificate could not be revoked.") {
		t.Errorf("a catalogue message that is not a flash message is shown")
	}
	// An allowed code with no signature shows nothing; the signed link of a real action shows
	// its translation (also tested in both sign-in modes in pkg/api).
	body = e.do(http.MethodGet, "/operator/wrp/"+guardWRPA+"?success=server.operator.cert_revoked", "oscar", nil).Body.String()
	if strings.Contains(body, "Certificate revoked.") {
		t.Errorf("an unsigned flash code shows a banner")
	}
	revoke := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {e.activeCert(guardWRPA, "WRPRC").ID}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"test"}})
	if signed := e.do(http.MethodGet, revoke.Header().Get("Location"), "oscar", nil).Body.String(); !strings.Contains(signed, "Certificate revoked.") {
		t.Errorf("the signed link of a revocation shows nothing")
	}

	// A refused account operation redirects to a code, not to the text of the error.
	rec := e.do(http.MethodPost, "/admin/accounts/invite", "ada", url.Values{"email": {"not an address"}, "role": {"operator"}, "providers": {"keycloak"}})
	loc := rec.Header().Get("Location")
	if rec.Code != http.StatusSeeOther || !strings.Contains(loc, "error=admin.accounts.flash.error_") {
		t.Fatalf("invitation with an invalid address: HTTP %d to %q", rec.Code, loc)
	}
	if strings.Contains(loc, "%20") || strings.Contains(loc, "+") {
		t.Errorf("the redirect carries a text: %q", loc)
	}
	page := e.do(http.MethodGet, loc, "ada", nil).Body.String()
	if !strings.Contains(page, "The e-mail address is not valid.") {
		t.Errorf("the banner does not show the translated message")
	}
}

// A declarant is told what the registrar did, not which member of staff did it;
// staff see the names.
func TestRequestHistory_StaffNamesAreNotShownToDeclarants(t *testing.T) {
	e := setupGuardEnv(t, false)
	req := e.seedRequest("req-history", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	req.History = append(req.History,
		model.RequestHistoryEntry{By: "oscar", From: model.ReqStatusUnderReview, To: model.ReqStatusNeedsSupplement, Comment: "Please send the mandate"},
		model.RequestHistoryEntry{By: "ada", From: model.ReqStatusNeedsSupplement, To: model.ReqStatusUnderReview},
		model.RequestHistoryEntry{By: "system", From: model.ReqStatusSubmitted, To: model.ReqStatusUnderReview},
	)
	if err := e.fileRepo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}
	page := "/declarant/requests/" + req.RequestID

	body := e.do(http.MethodGet, page, "alice", nil).Body.String()
	for _, name := range []string{"oscar", "ada"} {
		if strings.Contains(body, "<code>"+name+"</code>") {
			t.Errorf("the declarant sees the staff user name %q", name)
		}
	}
	if !strings.Contains(body, "<code>Operator</code>") || !strings.Contains(body, "<code>Administrator</code>") {
		t.Errorf("the history does not show the roles")
	}
	if !strings.Contains(body, "<code>alice</code>") || !strings.Contains(body, "<code>system</code>") {
		t.Errorf("the declarant's own name and the system are still shown")
	}

	body = e.do(http.MethodGet, page, "oscar", nil).Body.String()
	if !strings.Contains(body, "<code>oscar</code>") {
		t.Errorf("staff do not see the user names")
	}
}
