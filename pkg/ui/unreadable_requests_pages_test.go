// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"bytes"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// brokenListRepo lists requests the way PostgreSQL does when a stored row cannot be decoded, once
// the switch is on: the readable requests come with an error, or, for a caller that asks to skip
// unreadable rows, without one; the total counts the row that was left out.
type brokenListRepo struct {
	repository.Repository
	on *atomic.Bool
}

func (r brokenListRepo) ListRequests(f repository.RequestFilter) ([]*model.Request, int, error) {
	rows, total, err := r.Repository.ListRequests(f)
	if err != nil || !r.on.Load() {
		return rows, total, err
	}
	total++
	if f.SkipUnreadable {
		return rows, total, nil
	}
	return rows, total, errors.New(`the register holds a request row that cannot be read ("req-unreadable")`)
}

func newBrokenListEnv(t *testing.T) (*guardEnv, *atomic.Bool) {
	t.Helper()
	on := &atomic.Bool{}
	e := setupGuardEnvWrapped(t, false, func(r repository.Repository) repository.Repository {
		return brokenListRepo{Repository: r, on: on}
	}, nil, nil)
	return e, on
}

var unreadableNotice = map[string]string{
	"en": "1 request(s) could not be read",
	"fr": "1 demande(s) n&#39;ont pas pu être lues",
	"el": "Δεν ήταν δυνατή η ανάγνωση 1 αίτησης(-εων)",
}

func hasNotice(body, lang string) bool {
	return strings.Contains(strings.ReplaceAll(body, "&#39;", "'"), strings.ReplaceAll(unreadableNotice[lang], "&#39;", "'"))
}

// A page that lists requests and meets a row it cannot read says so, in the three languages,
// instead of presenting what it could read as the whole list; without such a row it says nothing.
func TestPagesThatListRequestsSayWhenARowCannotBeRead(t *testing.T) {
	e, on := newBrokenListEnv(t)
	req := e.seedRequest("req-readable", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	pages := []struct{ name, user, path string }{
		{"operator queue", "oscar", "/operator"},
		{"operator organisation page", "oscar", "/operator/wrp/" + guardWRPA},
		{"operator review page", "oscar", "/operator/requests/" + req.RequestID},
		{"declarant dashboard", "alice", "/declarant"},
	}
	for _, p := range pages {
		on.Store(false)
		if body := e.get(p.path, p.user); hasNotice(body, "en") {
			t.Errorf("%s: a notice about unreadable requests without any such row", p.name)
		}
		on.Store(true)
		for _, lang := range []string{"en", "fr", "el"} {
			sep := "?"
			if strings.Contains(p.path, "?") {
				sep = "&"
			}
			body := e.get(p.path+sep+"lang="+lang, p.user)
			if !hasNotice(body, lang) {
				t.Errorf("%s (%s): no notice that a request could not be read", p.name, lang)
			}
		}
	}
	// The readable requests are still listed.
	on.Store(true)
	if body := e.get("/operator?tab=all", "oscar"); !strings.Contains(body, "req-readable") {
		t.Errorf("the operator queue does not list the readable request")
	}
}

// A page that decides, or that prepares a decision, does not go on with the rows it could read.
func TestSubmissionsAndFormsFailWhenARequestCannotBeRead(t *testing.T) {
	e, on := newBrokenListEnv(t)
	on.Store(true)
	before := func() int { r, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{}); return len(r) }
	n := before()

	t.Run("domain change", func(t *testing.T) {
		rec := e.do(http.MethodPost, "/declarant/domains", "alice", domainForm("srv-acme", "login.acme.example"))
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("HTTP %d, want 500", rec.Code)
		}
	})
	t.Run("registration of a new organisation", func(t *testing.T) {
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		for k, v := range map[string]string{
			"confirm_accuracy": "true", "identifier_type": "SIREN", "identifier_val": "000000026", "legal_name": "CyberBank France SAS",
			"trade_name": "CyberBank", "country": "FR", "site_url": "https://www.cyberbank.example", "contact_email": "contact@cyberbank.example",
			"rep_name": "Alice Dupont", "rep_role": "Managing Director", "rep_email": "alice.dupont@test-corp.example",
			"mandate_ref": "Legal mandate 2026-01", "no_other_registration": "on", "service_id": "srv-cyberbank-web",
			"service_name": "CyberBank Onboarding", "entitlements": "Service_Provider", "purpose": "Secure online bank account opening",
			"policy_url": "https://www.cyberbank.example/privacy", "claims": "family_name,given_name", "cred_format": "dc+sd-jwt", "cred_type": "urn:eudi:pid:1",
		} {
			_ = w.WriteField(k, v)
		}
		_ = w.WriteField("csrf_token", e.authSvc.GenerateCSRFToken(e.token("carol")))
		part, _ := w.CreateFormFile("mandate_file", "mandate.pdf")
		_, _ = part.Write([]byte("%PDF-1.4 mandate"))
		_ = w.Close()
		req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &b)
		req.Header.Set("Content-Type", w.FormDataContentType())
		req.AddCookie(&http.Cookie{Name: "session_token", Value: e.token("carol")})
		rec := httptest.NewRecorder()
		e.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("HTTP %d, want 500: %.200s", rec.Code, rec.Body.String())
		}
	})
	t.Run("form of a change", func(t *testing.T) {
		rec := e.do(http.MethodGet, "/declarant/new-request?wrp="+guardWRPA, "alice", nil)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("HTTP %d, want 500", rec.Code)
		}
	})
	t.Run("identifier check", func(t *testing.T) {
		rec := e.do(http.MethodGet, "/api/v1/ui/identifier-check?country=FR&type=SIREN&value=000000026", "carol", nil)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("HTTP %d, want 500: %s", rec.Code, rec.Body.String())
		}
	})
	if got := before(); got != n {
		t.Errorf("%d requests stored by the refused calls", got-n)
	}

	// Once every row can be read, the same calls work.
	on.Store(false)
	if rec := e.do(http.MethodPost, "/declarant/domains", "alice", domainForm("srv-acme", "login.acme.example")); rec.Code != http.StatusSeeOther {
		t.Errorf("domain change with readable rows: HTTP %d, want 303", rec.Code)
	}
	if rec := e.do(http.MethodGet, "/api/v1/ui/identifier-check?country=FR&type=SIREN&value=000000026", "carol", nil); rec.Code != http.StatusOK {
		t.Errorf("identifier check with readable rows: HTTP %d, want 200", rec.Code)
	}
}
