// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/internal/testpki"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/ui"
)

// racingIssuance stands for a replica whose critical section is the process's own: while the first
// replica revokes the certificates of an organisation to suspend it, a second replica applies a
// change that issues a certificate.
type racingIssuance struct {
	*issuance.Service
	before func()
}

func (r *racingIssuance) RevokeAllForWRPThen(wrpID, reason, actor string, record func() error) error {
	return r.Service.RevokeAllForWRPThen(wrpID, reason, actor, func() error {
		if r.before != nil {
			f := r.before
			r.before = nil
			f()
		}
		return record()
	})
}

// A suspension never leaves the organisation with a valid certificate, even when another replica
// applies a change between the revocation and the saving of the status: the certificates are revoked
// again before the status is saved.
func TestLifecycle_SuspensionWithAChangeOfAnotherReplicaLeavesNoValidCertificate(t *testing.T) {
	var handler *ui.UIHandler
	e := setupGuardEnv(t, false, func(h *ui.UIHandler) { handler = h })

	cfg := config.DefaultConfig()
	cfg.Paths.DataDir = t.TempDir()
	cfg.Paths.CADir = testpki.Dir(t)
	cfg.Security.KEKSecret = guardKEK
	loader, err := crypto.NewCALoader(cfg)
	if err != nil {
		t.Fatal(err)
	}
	other, err := issuance.NewService(e.fileRepo, loader, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	racing := &racingIssuance{Service: e.issSvc}
	racing.before = func() {
		reg := e.wrp(guardWRPA)
		prop := *reg.Clone()
		u := prop.Services[0].IntendedUses[0]
		u.IntendedUseID = "iuse-racing"
		prop.Services[0].IntendedUses = append(prop.Services[0].IntendedUses, u)
		now := time.Now().UTC()
		req := &model.Request{
			RequestID: "req-racing", Type: model.ReqTypeUpdateTransparency, WRPIdentifier: guardWRPA,
			Status: model.ReqStatusUnderReview, SubmittedBy: "alice", SubmittedAt: &now, Proposed: prop, CreatedAt: now, UpdatedAt: now,
		}
		req.SetBase(reg)
		req.Decision = &model.Decision{DecidedBy: "system", Outcome: "ACCEPTED", DecidedAt: now}
		if err := e.fileRepo.SaveRequest(req); err != nil {
			t.Errorf("SaveRequest: %v", err)
			return
		}
		if err := other.ApplyAcceptedRequest(req, "alice"); err != nil {
			t.Errorf("the other replica applies its change: %v", err)
		}
	}
	handler.SetIssuanceService(racing)

	rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", url.Values{
		"action": {"SUSPEND"}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"test"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("suspend: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	got := e.wrp(guardWRPA)
	if model.CanonicalWRPStatus(got.Status) != model.WRPStatusSuspended {
		t.Fatalf("status %s, want SUSPENDED", got.Status)
	}
	for _, c := range got.Certificates {
		if c.Status == "VALID" {
			t.Errorf("a certificate is valid on a suspended organisation: %s %s", c.Type, c.ID)
		}
	}
	if racing.before != nil {
		t.Fatal("the other replica did not apply its change: the test did not run the race")
	}
}
