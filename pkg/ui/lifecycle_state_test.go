// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// The server decides which lifecycle actions apply to which status, whatever the page offers, and a
// failure of one step leaves a state from which the same request can be made again.

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// txFailingRepo cannot open a transaction while fail is set.
type txFailingRepo struct {
	repository.Repository
	fail *atomic.Bool
}

func (r txFailingRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	if r.fail.Load() {
		return errors.New("injected failure: the transaction cannot be opened")
	}
	return r.Repository.WithTx(ctx, func(tx repository.Repository) error { return fn(txFailingRepo{tx, r.fail}) })
}

// revokeFailingRepo cannot store a revocation while fail is set.
type revokeFailingRepo struct {
	repository.Repository
	fail *atomic.Bool
}

func (r revokeFailingRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	return r.Repository.WithTx(ctx, func(tx repository.Repository) error { return fn(revokeFailingRepo{tx, r.fail}) })
}

func (r revokeFailingRepo) RevokeCertificatesForEntity(ctx context.Context, entityID, reason string) error {
	if r.fail.Load() {
		return errors.New("injected failure: the revocation cannot be stored")
	}
	return r.Repository.RevokeCertificatesForEntity(ctx, entityID, reason)
}

// lifecycleEnv is a notice environment (recording notifier with an outbox) where the last step of a
// lifecycle action and the revocation can be made to fail.
type lifecycleEnv struct {
	*noticeEnv
	saveFails, revokeFails *atomic.Bool
}

func newLifecycleEnv(t *testing.T) *lifecycleEnv {
	t.Helper()
	mock := notifytest.New()
	ob, err := notify.NewOutboxManager(filepath.Join(t.TempDir(), "outbox"), mock, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock.OutboxMgr = ob
	saveFails, revokeFails := new(atomic.Bool), new(atomic.Bool)
	env := setupGuardEnvWrapped(t, false,
		func(r repository.Repository) repository.Repository { return txFailingRepo{r, saveFails} },
		func(r repository.Repository) repository.Repository { return revokeFailingRepo{r, revokeFails} },
		nil,
		func(h *ui.UIHandler) {
			h.SetNotifier(mock)
			h.SetDebug(true, "dev")
		})
	return &lifecycleEnv{noticeEnv: &noticeEnv{guardEnv: env, mock: mock}, saveFails: saveFails, revokeFails: revokeFails}
}

func (e *lifecycleEnv) noticeCount() int {
	items, err := e.mock.OutboxMgr.LoadAllItems()
	if err != nil {
		e.t.Fatal(err)
	}
	return len(items)
}

func (e *lifecycleEnv) validCertificates(wrpID string) int {
	n := 0
	for _, c := range e.wrp(wrpID).Certificates {
		if c.Status == "VALID" {
			n++
		}
	}
	return n
}

func lifecycleForm(action string) url.Values {
	return url.Values{"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-2026-17"}, "lifecycle_reason": {"Decision of the supervisory body"}}
}

func (e *lifecycleEnv) operatorLifecycle(wrpID, action string) *httptest.ResponseRecorder {
	return e.do(http.MethodPost, "/operator/wrp/"+wrpID+"/lifecycle", "oscar", lifecycleForm(action))
}

// The transitions of docs/WORKFLOW.md section 6 are checked on the server: anything else answers 409
// and changes nothing, an unknown action answers 400. A repeated suspension is one of them.
func TestOperatorLifecycle_RefusedTransitionsChangeNothing(t *testing.T) {
	e := newLifecycleEnv(t)
	id := guardWRPA

	// Registered: lifting a suspension that does not exist is refused.
	state := func() (string, int, int, int) {
		w := e.wrp(id)
		return model.CanonicalWRPStatus(w.Status), len(w.StatusHistory), e.noticeCount(), len(e.audit("WRP_RESUMED", id)) + len(e.audit("WRP_SUSPENDED", id)) + len(e.audit("WRP_CANCELLED", id))
	}
	refused := func(action string, wantStatus int) {
		t.Helper()
		s1, h1, n1, a1 := state()
		rec := e.operatorLifecycle(id, action)
		if rec.Code != wantStatus {
			t.Fatalf("%s from %s: HTTP %d, want %d (%s)", action, s1, rec.Code, wantStatus, rec.Body.String())
		}
		s2, h2, n2, a2 := state()
		if s1 != s2 || h1 != h2 || n1 != n2 || a1 != a2 {
			t.Errorf("%s from %s changed something: status %s→%s, history %d→%d, notices %d→%d, audit rows %d→%d", action, s1, s1, s2, h1, h2, n1, n2, a1, a2)
		}
		if wantStatus == http.StatusConflict && strings.Contains(rec.Body.String(), "server.") {
			t.Errorf("the refusal shows a raw key: %q", rec.Body.String())
		}
	}
	refused("RESUME", http.StatusConflict)
	refused("REGISTER", http.StatusBadRequest)
	refused("", http.StatusBadRequest)

	if rec := e.operatorLifecycle(id, "SUSPEND"); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if n := len(e.wrp(id).StatusHistory); n != 1 {
		t.Fatalf("one history entry expected after the suspension, got %d", n)
	}
	// A repeated suspension: no second history entry, no second set of notices.
	refused("SUSPEND", http.StatusConflict)

	if rec := e.operatorLifecycle(id, "CANCEL"); rec.Code != http.StatusSeeOther {
		t.Fatalf("cancellation of a suspended organisation: HTTP %d", rec.Code)
	}
	// A cancellation is final.
	refused("SUSPEND", http.StatusConflict)
	refused("RESUME", http.StatusConflict)
	refused("CANCEL", http.StatusConflict)
	if s, _, _, _ := state(); s != model.WRPStatusCancelled {
		t.Errorf("the organisation must stay cancelled, got %s", s)
	}
}

// The page of a cancelled organisation offers no action, and no "register again" option.
func TestOperatorWRPPage_CancelledOffersNoAction(t *testing.T) {
	e := newLifecycleEnv(t)
	page := func() string {
		rec := e.do(http.MethodGet, "/operator/wrp/"+guardWRPA, "oscar", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d", rec.Code)
		}
		return rec.Body.String()
	}
	if p := page(); !strings.Contains(p, `id="lifecycleAction"`) {
		t.Fatal("a registered organisation must offer the actions")
	}
	if rec := e.operatorLifecycle(guardWRPA, "CANCEL"); rec.Code != http.StatusSeeOther {
		t.Fatalf("cancellation: HTTP %d", rec.Code)
	}
	p := page()
	if strings.Contains(p, `id="lifecycleAction"`) || strings.Contains(p, `value="RESUME"`) || strings.Contains(p, "/lifecycle") {
		t.Errorf("a cancelled organisation must offer no action")
	}
	for _, want := range []string{"CB-2026-17", "oscar"} {
		if !strings.Contains(p, want) {
			t.Errorf("the history of the record must show %q", want)
		}
	}
}

// The operator's route writes the audit row of the measure, like the organisation's own route, and
// keeps the reference of the supervisory body and the acting account in the history entry.
func TestOperatorLifecycle_AuditRowAndHistoryEntry(t *testing.T) {
	e := newLifecycleEnv(t)
	id := guardWRPB
	steps := []struct{ action, audit string }{{"SUSPEND", "WRP_SUSPENDED"}, {"RESUME", "WRP_RESUMED"}, {"CANCEL", "WRP_CANCELLED"}}
	for i, st := range steps {
		if rec := e.operatorLifecycle(id, st.action); rec.Code != http.StatusSeeOther {
			t.Fatalf("%s: HTTP %d: %s", st.action, rec.Code, rec.Body.String())
		}
		rows := e.audit(st.audit, id)
		if len(rows) != 1 {
			t.Fatalf("%s: %d audit rows, want 1", st.audit, len(rows))
		}
		row := rows[0]
		if row.Actor != "oscar" || row.Role != model.RoleOperator || row.Result != "SUCCESS" || row.Details["control_ref"] != "CB-2026-17" || row.Details["origin"] != "CONTROL_BODY" {
			t.Errorf("%s: unexpected audit row %+v", st.audit, row)
		}
		h := e.wrp(id).StatusHistory
		if len(h) != i+1 {
			t.Fatalf("%s: %d history entries, want %d", st.action, len(h), i+1)
		}
		if last := h[len(h)-1]; last.ControlRef != "CB-2026-17" || last.Actor != "oscar" {
			t.Errorf("%s: the history entry must keep the reference and the account, got %+v", st.action, last)
		}
	}
}

// The origin is one of the known ones, the free texts are bounded.
func TestOperatorLifecycle_InputIsValidated(t *testing.T) {
	e := newLifecycleEnv(t)
	post := func(mod func(url.Values)) int {
		f := lifecycleForm("SUSPEND")
		mod(f)
		return e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", f).Code
	}
	cases := map[string]func(url.Values){
		"unknown origin":      func(f url.Values) { f.Set("origin", "SOMEONE_ELSE") },
		"reason too long":     func(f url.Values) { f.Set("lifecycle_reason", strings.Repeat("é", 4001)) },
		"reference too long":  func(f url.Values) { f.Set("control_ref", strings.Repeat("r", 257)) },
		"no origin":           func(f url.Values) { f.Del("origin") },
		"reference is needed": func(f url.Values) { f.Del("control_ref") },
	}
	for name, mod := range cases {
		if code := post(mod); code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d, want 400", name, code)
		}
	}
	if st := model.CanonicalWRPStatus(e.wrp(guardWRPA).Status); st != model.WRPStatusRegistered {
		t.Errorf("a refused request changed the status to %s", st)
	}
	// The limits of the page are accepted.
	if code := post(func(f url.Values) { f.Set("lifecycle_reason", strings.Repeat("é", 4000)) }); code != http.StatusSeeOther {
		t.Errorf("a reason of 4,000 characters: HTTP %d, want 303", code)
	}
}

// Lifting a measure records the role of the account that lifts it, and a certificate that the
// organisation does not have answers 404.
func TestOperatorLiftHold_RoleAndUnknownCertificate(t *testing.T) {
	e := newLifecycleEnv(t)
	wrprc := ""
	for _, c := range e.wrp(guardWRPA).Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			wrprc = c.ID
		}
	}
	if code := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {wrprc}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"keyCompromise"}}).Code; code != http.StatusSeeOther {
		t.Fatalf("revoke: HTTP %d", code)
	}
	if code := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "ada", url.Values{"cert_id": {"no-such-certificate"}, "reason": {"x"}}).Code; code != http.StatusNotFound {
		t.Errorf("unknown certificate: HTTP %d, want 404", code)
	}
	if code := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "ada", url.Values{"cert_id": {wrprc}, "reason": {strings.Repeat("x", 1001)}}).Code; code != http.StatusBadRequest {
		t.Errorf("reason too long: HTTP %d, want 400", code)
	}
	if code := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {wrprc}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {strings.Repeat("x", 1001)}}).Code; code != http.StatusBadRequest {
		t.Errorf("revocation reason too long: HTTP %d, want 400", code)
	}
	if code := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "ada", url.Values{"cert_id": {wrprc}, "reason": {"checked"}, "content_digest": {e.liftDigest(guardWRPA, wrprc)}}).Code; code != http.StatusSeeOther {
		t.Fatalf("lifting by an administrator: HTTP %d", code)
	}
	rows := e.audit("CERTIFICATE_HOLD_LIFTED", wrprc)
	if len(rows) != 1 || rows[0].Actor != "ada" || rows[0].Role != model.RoleAdmin {
		t.Errorf("the audit row must record the administrator, got %+v", rows)
	}
}

// A revocation that fails leaves the organisation as it was, with a failure row in the audit log;
// the same request then completes.
func TestLifecycle_RevocationFailureIsRetryable(t *testing.T) {
	for _, route := range []string{"operator", "organisation"} {
		t.Run(route, func(t *testing.T) {
			e := newLifecycleEnv(t)
			id := guardWRPA
			send := func() int {
				if route == "operator" {
					return e.operatorLifecycle(id, "SUSPEND").Code
				}
				return e.do(http.MethodPost, "/declarant/wrp/"+id+"/suspend", "alice", nil).Code
			}
			validBefore := e.validCertificates(id)
			e.revokeFails.Store(true)
			if code := send(); code == http.StatusSeeOther {
				t.Fatal("the failure was reported as a success")
			}
			if st := model.CanonicalWRPStatus(e.wrp(id).Status); st != model.WRPStatusRegistered {
				t.Errorf("the status changed to %s although the certificates were not revoked", st)
			}
			if n := len(e.wrp(id).StatusHistory); n != 0 || e.noticeCount() != 0 {
				t.Errorf("a history entry (%d) or notices (%d) were recorded for a measure that did not happen", n, e.noticeCount())
			}
			rows := e.audit("WRP_SUSPENDED", id)
			if len(rows) != 1 || rows[0].Result != "FAILURE" || rows[0].Details["step"] != "certificates" {
				t.Fatalf("a failure row was expected, got %+v", rows)
			}

			e.revokeFails.Store(false)
			if code := send(); code != http.StatusSeeOther {
				t.Fatalf("the same request must complete once the cause is gone: HTTP %d", code)
			}
			w := e.wrp(id)
			if model.CanonicalWRPStatus(w.Status) != model.WRPStatusSuspended || len(w.StatusHistory) != 1 || e.noticeCount() != 3 {
				t.Errorf("status %s, %d history entries, %d notices", w.Status, len(w.StatusHistory), e.noticeCount())
			}
			if n := e.validCertificates(id); n != 0 {
				t.Errorf("%d certificates (of %d) are still valid after the suspension", n, validBefore)
			}
			results := map[string]int{}
			for _, r := range e.audit("WRP_SUSPENDED", id) {
				results[r.Result]++
			}
			if results["SUCCESS"] != 1 || results["FAILURE"] != 1 {
				t.Errorf("one failure row and one success row expected, got %v", results)
			}
		})
	}
}

// A last step that fails after the revocation leaves the certificates revoked and the status
// unchanged, and the same request completes.
func TestLifecycle_SaveFailureIsRetryable(t *testing.T) {
	for _, action := range []string{"SUSPEND", "CANCEL"} {
		t.Run(action, func(t *testing.T) {
			e := newLifecycleEnv(t)
			id := guardWRPB
			e.saveFails.Store(true)
			if code := e.operatorLifecycle(id, action).Code; code != http.StatusInternalServerError {
				t.Fatalf("HTTP %d, want 500", code)
			}
			w := e.wrp(id)
			if model.CanonicalWRPStatus(w.Status) != model.WRPStatusRegistered || len(w.StatusHistory) != 0 || e.noticeCount() != 0 {
				t.Errorf("status %s, %d history entries, %d notices", w.Status, len(w.StatusHistory), e.noticeCount())
			}
			if n := e.validCertificates(id); n != 0 {
				t.Errorf("the certificates are revoked first: %d still valid", n)
			}
			rows := e.audit(map[string]string{"SUSPEND": "WRP_SUSPENDED", "CANCEL": "WRP_CANCELLED"}[action], id)
			if len(rows) != 1 || rows[0].Result != "FAILURE" || rows[0].Details["step"] != "status" {
				t.Fatalf("a failure row was expected, got %+v", rows)
			}

			e.saveFails.Store(false)
			if code := e.operatorLifecycle(id, action).Code; code != http.StatusSeeOther {
				t.Fatalf("the same request must complete: HTTP %d", code)
			}
			w = e.wrp(id)
			want := map[string]string{"SUSPEND": model.WRPStatusSuspended, "CANCEL": model.WRPStatusCancelled}[action]
			if model.CanonicalWRPStatus(w.Status) != want || len(w.StatusHistory) != 1 || e.noticeCount() != 3 {
				t.Errorf("status %s, %d history entries, %d notices", w.Status, len(w.StatusHistory), e.noticeCount())
			}
		})
	}
}

// The organisation's own route writes its audit row when the last step fails too.
func TestOrganisationLifecycle_SaveFailureIsAudited(t *testing.T) {
	e := newLifecycleEnv(t)
	e.saveFails.Store(true)
	if code := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/cancel", "alice", nil).Code; code == http.StatusSeeOther {
		t.Fatal("the failure was reported as a success")
	}
	rows := e.audit("WRP_CANCELLED", guardWRPA)
	if len(rows) != 1 || rows[0].Result != "FAILURE" || rows[0].Actor != "alice" || rows[0].Role != model.RoleDeclarant {
		t.Fatalf("a failure row in alice's name was expected, got %+v", rows)
	}
	e.saveFails.Store(false)
	if code := e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/cancel", "alice", nil).Code; code != http.StatusSeeOther {
		t.Fatalf("the same request must complete: HTTP %d", code)
	}
}

// A resumption whose last step fails does not leave a registered organisation without an explanation:
// the organisation is suspended again with the new certificates revoked, and the same request completes.
func TestLifecycle_ResumptionSaveFailureIsRetryable(t *testing.T) {
	e := newLifecycleEnv(t)
	id := guardWRPB
	if code := e.operatorLifecycle(id, "SUSPEND").Code; code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d", code)
	}
	notices := e.noticeCount()
	e.saveFails.Store(true)
	if code := e.operatorLifecycle(id, "RESUME").Code; code != http.StatusInternalServerError {
		t.Fatalf("resumption: HTTP %d, want 500", code)
	}
	w := e.wrp(id)
	if model.CanonicalWRPStatus(w.Status) != model.WRPStatusSuspended || len(w.StatusHistory) != 1 || e.noticeCount() != notices {
		t.Errorf("status %s, %d history entries, %d notices", w.Status, len(w.StatusHistory), e.noticeCount())
	}
	if n := e.validCertificates(id); n != 0 {
		t.Errorf("%d certificates are valid on a suspended organisation", n)
	}
	if rows := e.audit("WRP_RESUMED", id); len(rows) != 1 || rows[0].Result != "FAILURE" {
		t.Fatalf("a failure row was expected, got %+v", rows)
	}

	e.saveFails.Store(false)
	if code := e.operatorLifecycle(id, "RESUME").Code; code != http.StatusSeeOther {
		t.Fatalf("the same request must complete: HTTP %d", code)
	}
	w = e.wrp(id)
	if model.CanonicalWRPStatus(w.Status) != model.WRPStatusRegistered || len(w.StatusHistory) != 2 {
		t.Errorf("status %s, %d history entries", w.Status, len(w.StatusHistory))
	}
	if n := e.validCertificates(id); n == 0 {
		t.Error("the resumed organisation has no valid certificate")
	}
	for _, s := range w.Services {
		if model.CanonicalWRPStatus(s.Status) != model.WRPStatusRegistered {
			t.Errorf("service %s is %s", s.ServiceIdentifier, s.Status)
		}
	}
}
