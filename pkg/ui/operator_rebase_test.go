// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// The "rebase" button of a stale request carries the identity changes of the request over
// to the current record. It does not copy the version number, so the change made to the register in
// the meantime survives, and the action is audited.
func TestOperatorRebase_KeepsTheLaterChangeAndIsAudited(t *testing.T) {
	e := setupGuardEnv(t, false)
	base, err := e.fileRepo.GetWRP(guardWRPA)
	if err != nil || base == nil {
		t.Fatalf("GetWRP: %v", err)
	}
	proposed := *base
	proposed.LegalName = "Acme Renamed"
	req := e.seedRequest("req-rebase", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	req.Proposed = proposed
	req.SetBase(base)
	if err := e.fileRepo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}

	// The registered content changes after the request was prepared.
	later := *base
	later.URL = "https://www.changed-later.example"
	if err := e.fileRepo.SaveWRP(&later); err != nil {
		t.Fatal(err)
	}
	current, _ := e.fileRepo.GetWRP(guardWRPA)

	if rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/sync-version", "oscar", nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("rebase: HTTP %d, want 303: %s", rec.Code, rec.Body.String())
	}
	stored, err := e.fileRepo.GetRequest(req.RequestID)
	if err != nil || stored == nil {
		t.Fatalf("GetRequest: %v", err)
	}
	if stored.Proposed.LegalName != "Acme Renamed" {
		t.Errorf("the identity change was lost: %q", stored.Proposed.LegalName)
	}
	if stored.Proposed.URL != "https://www.changed-later.example" {
		t.Errorf("the change made meanwhile was overwritten by the old proposal: %q", stored.Proposed.URL)
	}
	if stored.BaseContent != current.ContentDigest() || stored.BaseVersion != current.Version {
		t.Errorf("the request is not based on the current record: %d %q", stored.BaseVersion, stored.BaseContent)
	}
	logs, _ := e.fileRepo.ListAudit(repository.AuditFilter{})
	found := false
	for _, l := range logs {
		if l.Action == "REQUEST_REBASED" && l.RequestID == req.RequestID && l.Actor == "oscar" {
			found = true
		}
	}
	if !found {
		t.Errorf("the rebase was not audited")
	}
}

// A request that is no longer under review is not touched by the button.
func TestOperatorRebase_RefusesAClosedRequest(t *testing.T) {
	e := setupGuardEnv(t, false)
	req := e.seedRequest("req-rebase-closed", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusRefused, "alice")
	if rec := e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/sync-version", "oscar", nil); rec.Code != http.StatusConflict {
		t.Fatalf("rebase of a closed request: HTTP %d, want 409", rec.Code)
	}
}
