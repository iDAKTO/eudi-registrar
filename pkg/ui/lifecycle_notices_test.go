// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// The notices of Article 9(5) are queued by every route that suspends, cancels or resumes
// a registration: operator, the organisation itself, administration.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/ui"
)

// noticeEnv is a guard environment whose notifier is a recording one with an outbox.
type noticeEnv struct {
	*guardEnv
	mock *notifytest.Mock
}

func newNoticeEnv(t *testing.T, notifier func(*notifytest.Mock) notify.Notifier) *noticeEnv {
	t.Helper()
	mock := notifytest.New()
	var ob *notify.OutboxManager
	var err error
	ob, err = notify.NewOutboxManager(filepath.Join(t.TempDir(), "outbox"), mock, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock.OutboxMgr = ob
	n := notify.Notifier(mock)
	if notifier != nil {
		n = notifier(mock)
	}
	env := setupGuardEnv(t, false, func(h *ui.UIHandler) {
		h.SetNotifier(n)
		h.SetDebug(true, "dev")
	})
	return &noticeEnv{guardEnv: env, mock: mock}
}

// noticesFor returns the categories of the mandatory messages sent so far for one organisation
// and one history entry, and the recipients of each.
func (e *noticeEnv) noticesSince(already int) map[string][]string {
	out := map[string][]string{}
	for _, m := range e.mock.GetMessages()[already:] {
		if m.IsMandatory {
			out[m.Category] = append(out[m.Category], m.To...)
		}
	}
	return out
}

func requireNotices(t *testing.T, got map[string][]string, withProviders bool, contact string) {
	t.Helper()
	if r := got[notify.CategoryLegalWRP]; len(r) != 1 || r[0] != contact {
		t.Errorf("the organisation's contact %s must get its own notice, got %v", contact, r)
	}
	for _, c := range []string{notify.CategoryLegalWRPACProvider, notify.CategoryLegalWRPRCProvider} {
		if _, ok := got[c]; ok != withProviders {
			t.Errorf("notice %s: present=%v, want %v (%v)", c, ok, withProviders, got)
		}
	}
}

// The organisation suspends and cancels itself: the notices are queued, as for an operator.
func TestLifecycleNotices_OrganisationRequestedMeasure(t *testing.T) {
	e := newNoticeEnv(t, nil)
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "alice", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d", rec.Code)
	}
	requireNotices(t, e.noticesSince(0), true, "contact@acme.example")
	w := e.wrp(guardWRPA)
	items, _ := e.mock.OutboxMgr.LoadAllItems()
	if len(items) != 3 {
		t.Fatalf("3 notices expected (organisation, two providers), got %d", len(items))
	}
	for _, it := range items {
		if it.WRPIdentifier != guardWRPA || it.HistoryIndex != len(w.StatusHistory)-1 || !it.IsMandatory {
			t.Errorf("a notice must point at the history entry of the change: %+v", it)
		}
	}

	sent := len(e.mock.GetMessages())
	if rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/cancel", "alice", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("cancellation: HTTP %d", rec.Code)
	}
	requireNotices(t, e.noticesSince(sent), true, "contact@acme.example")
}

// The operator's route, and a lifting of the suspension (the organisation only).
func TestLifecycleNotices_OperatorSuspensionAndResumption(t *testing.T) {
	e := newNoticeEnv(t, nil)
	form := func(action string) url.Values {
		return url.Values{"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"REF-1"}, "lifecycle_reason": {"Supervisory request"}}
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPB+"/lifecycle", "oscar", form("SUSPEND")); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d", rec.Code)
	}
	requireNotices(t, e.noticesSince(0), true, "contact@passerelle.example")

	sent := len(e.mock.GetMessages())
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPB+"/lifecycle", "oscar", form("RESUME")); rec.Code != http.StatusSeeOther {
		t.Fatalf("resumption: HTTP %d", rec.Code)
	}
	// The lifting is notified to the organisation; there is nothing for the providers to revoke.
	requireNotices(t, e.noticesSince(sent), false, "contact@passerelle.example")
}

// The administration (debug) route.
func TestLifecycleNotices_AdministrationRoute(t *testing.T) {
	e := newNoticeEnv(t, nil)
	rec := e.do(http.MethodPost, "/admin/debug/entities/"+guardWRPA+"/status", "ada", url.Values{"status": {model.WRPStatusSuspended}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("HTTP %d", rec.Code)
	}
	requireNotices(t, e.noticesSince(0), true, "contact@acme.example")
}

// failingQueue is a notifier that cannot queue.
type failingQueue struct{ *notifytest.Mock }

func (failingQueue) QueueWRPStatusChange(ctx context.Context, tx notify.OutboxRepository, p notify.LegalStatusChangeParams) error {
	return errors.New("the queue is unavailable")
}

// A notice that cannot be queued is an error, never dropped silently.
func TestLifecycleNotices_QueueFailureIsReported(t *testing.T) {
	e := newNoticeEnv(t, func(m *notifytest.Mock) notify.Notifier { return failingQueue{m} })
	rec := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "alice", nil)
	if rec.Code == http.StatusSeeOther {
		t.Fatal("the organisation was told that the suspension succeeded although its notices were not queued")
	}
	rec = e.do(http.MethodPost, "/operator/wrp/"+guardWRPB+"/lifecycle", "oscar", url.Values{"action": {"SUSPEND"}, "origin": {"CONTROL_BODY"}, "control_ref": {"R"}, "lifecycle_reason": {"x"}})
	if rec.Code == http.StatusSeeOther {
		t.Fatal("the operator was told that the suspension succeeded although its notices were not queued")
	}
}
