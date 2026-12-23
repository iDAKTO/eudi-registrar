// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/repository"
)

// acceptForm is the form of an acceptance in the portal, with the checks of the grid ticked.
func acceptForm() url.Values {
	form := url.Values{"action": {"ACCEPT"}}
	for _, check := range []string{"legal_name", "identifiers", "url", "mandate", "entitlements", "intermediary", "no_other_registration"} {
		form.Set("check_"+check, "on")
	}
	return form
}

// seedCreation files a request for a new organisation by the declarant "alice".
func seedCreation(t *testing.T, reg *signInRegister, id string) {
	t.Helper()
	now := time.Now().UTC()
	req := &model.Request{
		RequestID: id, Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
		WRPIdentifier: "FR-SIREN-000000125", SubmittedAt: &now, CreatedAt: now, UpdatedAt: now,
		Proposed: model.WalletRelyingParty{
			Identifier: "FR-SIREN-000000125", LegalName: "Notice SAS", Country: "FR",
			Contact: &model.ElectronicAddress{Email: "contact@notice.example"},
			Services: []model.WalletRelyingPartyService{{
				ServiceIdentifier: "srv-1", ServiceTradeName: "Notice", Entitlements: []string{"Service_Provider"},
				IntendedUses: []model.IntendedUse{{
					IntendedUseID: "iu-1", Purpose: []model.LanguageString{{Lang: "en", Value: "Open an account"}},
					PrivacyPolicy: model.Policy{PolicyURI: "https://notice.example/privacy"},
					Credentials:   []model.Credential{{Format: "dc+sd-jwt", Type: "urn:eudi:pid:1", Claims: []model.Claim{{Path: []any{"family_name"}}}}},
					Status:        "ACTIVE",
				}},
				Status: "ACTIVE",
			}},
		},
	}
	if err := reg.Repo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}
}

// noticeText is every text of the messages queued so far, subject and bodies, in one string.
func noticeText(reg *signInRegister) string {
	var b strings.Builder
	for _, m := range reg.Notifier.GetMessages() {
		b.WriteString(m.Subject + "\n" + m.TextBody + "\n" + html.UnescapeString(m.HTMLBody) + "\n")
	}
	return b.String()
}

func countCategory(reg *signInRegister, category string) int {
	n := 0
	for _, m := range reg.Notifier.GetMessages() {
		if m.Category == category {
			n++
		}
	}
	return n
}

// The notice of an acceptance says what the acceptance issued, as the banner of the same acceptance
// does: an acceptance that issued nothing is not announced as "certificates available".
func TestAcceptanceNotice_SaysWhatTheAcceptanceIssued(t *testing.T) {
	t.Run("nothing issued", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/decision", acceptForm())
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
			}
			rows, _ := reg.Repo.ListAudit(auditApply(reg.IDs.OwnWRP))
			if len(rows) == 0 || rows[0].Details["wrpacIssued"] != "false" || rows[0].Details["wrprcIssued"] != "0" {
				t.Fatalf("test set-up: the acceptance was expected to issue nothing: %+v", rows)
			}
			banner := reg.Do("operator", http.MethodGet, rec.Header().Get("Location"), nil).Body.String()
			if !strings.Contains(banner, "No certificate was issued") {
				t.Fatalf("test set-up: the banner was expected to say that nothing was issued")
			}
			text := noticeText(reg)
			for _, claim := range []string{"certificates available", "certificates are available", "certificates are ready", "WRPAC & WRPRC"} {
				if strings.Contains(text, claim) {
					t.Errorf("the notice of an acceptance that issued nothing says %q:\n%s", claim, text)
				}
			}
			if n := countCategory(reg, notify.CategoryCertificatesReady); n != 0 {
				t.Errorf("%d certificates-ready notices were queued, want none", n)
			}
			if n := countCategory(reg, notify.CategoryRequestStatus); n != 1 {
				t.Errorf("%d status notices were queued, want 1", n)
			}
			if !strings.Contains(text, "No certificate was issued") {
				t.Errorf("the notice does not say that no certificate was issued:\n%s", text)
			}
		})
	})

	t.Run("certificates issued", func(t *testing.T) {
		forEachMode(t, func(t *testing.T, reg *signInRegister) {
			seedCreation(t, reg, "req-notice-create")
			rec := reg.Do("operator", http.MethodPost, "/operator/requests/req-notice-create/decision", acceptForm())
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("acceptance: HTTP %d: %s", rec.Code, rec.Body.String())
			}
			rows, _ := reg.Repo.ListAudit(auditApply("FR-SIREN-000000125"))
			if len(rows) == 0 || rows[0].Details["wrpacIssued"] != "true" || rows[0].Details["wrprcIssued"] != "1" {
				t.Fatalf("test set-up: the acceptance was expected to issue both: %d rows, first %v", len(rows), firstDetails(rows))
			}
			if n := countCategory(reg, notify.CategoryCertificatesReady); n != 1 {
				t.Errorf("%d certificates-ready notices were queued, want 1", n)
			}
			text := noticeText(reg)
			if strings.Contains(text, "No certificate was issued") {
				t.Errorf("the notice of an acceptance that issued certificates says that none was issued")
			}
		})
	})
}

var statusLine = regexp.MustCompile(`(?m)^New status: .*$`)

// The status line of the notice of an acceptance does not promise certificates: the statement of
// what was issued is in the message of the notice.
func TestAcceptanceNotice_StatusLineMakesNoPromise(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		rec := reg.Do("operator", http.MethodPost, "/operator/requests/"+reg.IDs.OwnRequest+"/decision", acceptForm())
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("acceptance: HTTP %d", rec.Code)
		}
		for _, m := range reg.Notifier.GetMessages() {
			if m.Category != notify.CategoryRequestStatus {
				continue
			}
			if line := statusLine.FindString(m.TextBody); strings.Contains(line, "available") || strings.Contains(m.Subject, "available") {
				t.Errorf("the status of the notice promises certificates: %q / %q", line, m.Subject)
			}
		}
	})
}

// auditApply selects the audit rows of the applications of requests to one organisation.
func auditApply(wrpID string) repository.AuditFilter {
	return repository.AuditFilter{Action: "APPLY_REQUEST", TargetType: "WRP", TargetID: wrpID, Limit: 50}
}

func firstDetails(rows []*model.AuditEntry) map[string]string {
	if len(rows) == 0 {
		return nil
	}
	return rows[0].Details
}

// The JSON route chooses the notice of an acceptance as the portal does: from what the application
// issued. An acceptance that issued an access certificate only says so, and a later acceptance of
// a change that calls for no certificate says that none was issued and queues no notice of
// certificates.
func TestAPI_Decision_AcceptanceNoticeFollowsWhatWasIssued(t *testing.T) {
	env, notifier := newNoticeEnv(t)
	id := env.fileCreation(t, "r-notice-issued")
	rec := env.decideAs(t, env.bearer(t, "claire"), id, map[string]any{"decision": "ACCEPTED", "reason": "ok", "checks": allChecks})
	if rec.Code != http.StatusOK {
		t.Fatalf("first acceptance: %d: %s", rec.Code, rec.Body.String())
	}
	notifier.mu.Lock()
	if len(notifier.ready) != 1 || !strings.Contains(notifier.comments[0], "Issued by this decision: a new access certificate.") {
		t.Errorf("an acceptance that issued an access certificate: ready %v, message %q", notifier.ready, notifier.comments)
	}
	notifier.ready, notifier.comments, notifier.statuses = nil, nil, nil
	notifier.mu.Unlock()

	// A change of the registered organisation that calls for no certificate.
	current, err := env.repo.GetWRP("FR-SIREN-000000125")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := env.repo.SaveRequest(&model.Request{
		RequestID: "r-notice-nothing", Type: model.ReqTypeUpdateTransparency, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
		WRPIdentifier: current.Identifier, BaseVersion: current.Version, Proposed: *current, SubmittedAt: &now, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	rec = env.decideAs(t, env.bearer(t, "claire"), "r-notice-nothing", map[string]any{"decision": "ACCEPTED", "reason": "ok", "checks": allChecks})
	if rec.Code != http.StatusOK {
		t.Fatalf("second acceptance: %d: %s", rec.Code, rec.Body.String())
	}
	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	if len(notifier.statuses) != 1 || len(notifier.ready) != 0 {
		t.Fatalf("an acceptance that issued nothing: statuses %v, ready %v", notifier.statuses, notifier.ready)
	}
	if !strings.Contains(notifier.comments[0], "No certificate was issued by this decision") {
		t.Errorf("the message of the notice does not say that nothing was issued: %q", notifier.comments[0])
	}
}

var acceptConfirm = regexp.MustCompile(`id="btnAccept"[^>]*data-confirm="([^"]*)"`)

// The confirmation dialog of an acceptance does not promise an issuance that the acceptance may not
// make: it is worded so that it is true whether the decision issues a certificate or none.
func TestAcceptanceDialog_PromisesNoIssuance(t *testing.T) {
	forEachMode(t, func(t *testing.T, reg *signInRegister) {
		seedCreation(t, reg, "req-dialog-create")
		own, err := reg.Repo.GetWRP(reg.IDs.OwnWRP)
		if err != nil {
			t.Fatal(err)
		}
		renamed := own.Clone()
		renamed.LegalName = "Renamed Bank S.A."
		now := time.Now().UTC()
		if err := reg.Repo.SaveRequest(&model.Request{
			RequestID: "req-dialog-identity", Type: model.ReqTypeUpdateIdentity, Status: model.ReqStatusUnderReview, SubmittedBy: "alice",
			WRPIdentifier: own.Identifier, BaseVersion: own.Version, Proposed: *renamed, SubmittedAt: &now, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		// The organisation has one change in progress at a time: the identity change is read on its own page.
		for _, id := range []string{"req-dialog-create", "req-dialog-identity", reg.IDs.OwnRequest} {
			for lang, forbidden := range map[string][]string{
				"en": {"will be issued"},
				"fr": {"seront émis"},
				"el": {"Θα εκδοθούν"},
			} {
				page := reg.Do("operator", http.MethodGet, "/operator/requests/"+id+"?lang="+lang, nil).Body.String()
				m := acceptConfirm.FindStringSubmatch(page)
				if m == nil {
					t.Fatalf("%s ?lang=%s: no accept button with a dialog", id, lang)
				}
				dialog := html.UnescapeString(m[1])
				if want := map[string]string{"en": "call", "fr": "appelle", "el": "απαιτ"}[lang]; !strings.Contains(dialog, want) {
					t.Errorf("%s ?lang=%s: the dialog does not say that certificates are issued where the request calls for it (%q): %q", id, lang, want, dialog)
				}
				for _, claim := range forbidden {
					if strings.Contains(dialog, claim) {
						t.Errorf("%s ?lang=%s: the dialog promises an issuance (%q): %q", id, lang, claim, dialog)
					}
				}
			}
		}
	})
}
