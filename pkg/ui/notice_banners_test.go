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

// A deployment with no mail notifier records a refusal and a status change and queues nothing: the
// banner says so, in each language, instead of saying that the declarant or the organisation was
// notified.
func TestBanners_WithoutANotifierTheyDoNotSayNotified(t *testing.T) {
	e := setupGuardEnv(t, false)
	e.seedRequest("req-refuse-banner", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	refusal := e.do(http.MethodPost, "/operator/requests/req-refuse-banner/decision", "oscar", url.Values{"action": {"REFUSE"}, "refusal_reason": {"The mandate is unreadable"}})
	if refusal.Code != http.StatusSeeOther {
		t.Fatalf("refusal: HTTP %d: %s", refusal.Code, refusal.Body.String())
	}
	change := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", url.Values{
		"action": {"SUSPEND"}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"Inspection in progress"},
	})
	if change.Code != http.StatusSeeOther {
		t.Fatalf("status change: HTTP %d: %s", change.Code, change.Body.String())
	}
	for _, c := range []struct {
		name string
		loc  string
		want map[string]string
	}{
		{"refusal", refusal.Header().Get("Location"), map[string]string{"en": "no mail notifier is configured", "fr": "aucun service de messagerie", "el": "υπηρεσία αλληλογραφίας"}},
		{"status change", change.Header().Get("Location"), map[string]string{"en": "no mail notifier is configured", "fr": "aucun service de messagerie", "el": "υπηρεσία αλληλογραφίας"}},
	} {
		for lang, want := range c.want {
			page := e.get(c.loc+"&lang="+lang, "oscar")
			if want != "" && !strings.Contains(page, want) {
				t.Errorf("%s ?lang=%s: the banner does not say that no notice was queued (%q)", c.name, lang, want)
			}
			for _, claim := range []string{"and notified", "et notifiée", "et notifié", "κοινοποιήθηκε"} {
				if strings.Contains(page, claim) {
					t.Errorf("%s ?lang=%s: the banner says %q, and no notice was queued", c.name, lang, claim)
				}
			}
		}
	}
}
