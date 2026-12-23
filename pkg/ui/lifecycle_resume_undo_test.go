// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// recordFails makes the transaction that records the new status fail once it is armed, and takes the
// publication of the lists down at that moment: the resumption has issued its certificates, the status
// cannot be recorded, and undoing the resumption cannot publish the revocations.
type recordFails struct {
	repository.Repository
	armed, listsDown *atomic.Bool
}

func (r *recordFails) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	if r.armed.Load() {
		r.listsDown.Store(true)
		return errors.New("simulated failure of the transaction")
	}
	return r.Repository.WithTx(ctx, fn)
}

// A resumption whose status cannot be recorded is undone: the new certificates are revoked and the
// organisation goes back to SUSPENDED, and the audit row says so, also when the lists of the undoing
// cannot be published at once (a pending publication is not a failed revocation).
func TestOperatorLifecycle_UndoingAResumptionWhenThePublicationIsPending(t *testing.T) {
	var armed, listsDown atomic.Bool
	e := setupGuardEnvWrapped(t, false,
		func(r repository.Repository) repository.Repository {
			return &recordFails{Repository: r, armed: &armed, listsDown: &listsDown}
		},
		func(r repository.Repository) repository.Repository {
			return &listsDownRepo{Repository: r, down: &listsDown}
		},
		nil, func(h *ui.UIHandler) { h.SetNotifier(notifytest.New()) })
	form := func(action string) url.Values {
		return url.Values{"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"Decision of the supervisory body"}}
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form("SUSPEND")); rec.Code != http.StatusSeeOther {
		t.Fatalf("suspension: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	armed.Store(true)
	rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form("RESUME"))
	armed.Store(false)
	listsDown.Store(false)
	if rec.Code == http.StatusSeeOther {
		t.Fatalf("the resumption could not be recorded, yet the answer is a success: %s", rec.Header().Get("Location"))
	}
	w := e.wrp(guardWRPA)
	if w.Status != model.WRPStatusSuspended {
		t.Errorf("status %s, want SUSPENDED: no organisation is left registered with revoked certificates", w.Status)
	}
	for _, c := range w.Certificates {
		if c.Status == "VALID" {
			t.Errorf("certificate %s %s%s issued by the resumption is still valid", c.Type, c.SerialHex, c.ID)
		}
	}
	var failure *model.AuditEntry
	for _, row := range e.audit("WRP_RESUMED", guardWRPA) {
		if row.Result == "FAILURE" {
			failure = row
		}
	}
	if failure == nil {
		t.Fatal("no audit row says that the resumption failed")
	}
	if got := failure.Details["state"]; got != "suspended, new certificates revoked" {
		t.Errorf("the audit row says the state is %q, want %q", got, "suspended, new certificates revoked")
	}
}

// listsDownRepo makes the publication of the status list fail while it is set.
type listsDownRepo struct {
	repository.Repository
	down *atomic.Bool
}

func (l *listsDownRepo) SaveStatusList(rec *model.StatusListRecord) error {
	if l.down.Load() {
		return errors.New("simulated failure of the publication")
	}
	return l.Repository.SaveStatusList(rec)
}
