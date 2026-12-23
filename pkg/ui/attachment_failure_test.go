// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
)

// When the file that comes with a request cannot be stored, the declarant is told and no request is
// kept that points to a missing file: neither a change held for review, nor a change of identity.
func TestFilingWithAFileThatCannotBeStored_IsReportedAndStoresNothing(t *testing.T) {
	t.Run("change held for review", func(t *testing.T) {
		e := newAppliedChangeEnv(t, config.PolicyConfig{ResponseDays: 10}, 1)
		// The first change is applied at once and keeps no file; the second is held and keeps its.
		if rec := e.file("declarant_alice", nil); rec.Code != http.StatusSeeOther {
			t.Fatalf("first change: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		before := len(e.requests())
		blockMandateStorage(t, e)
		rec := e.file("declarant_alice", nil)
		if rec.Code < 500 {
			t.Fatalf("a held change whose file cannot be stored is answered HTTP %d, want an error", rec.Code)
		}
		for _, r := range e.requests() {
			if r.Status == model.ReqStatusUnderReview {
				t.Errorf("request %s (held %q) stays under review although its file was not stored", r.RequestID, r.HeldReason)
			}
		}
		if n := len(e.requests()); n > before+1 {
			t.Errorf("%d requests were stored, want at most one refused change more than before (%d)", n, before)
		}
	})
	t.Run("change of identity", func(t *testing.T) {
		e := newAppliedChangeEnv(t, config.PolicyConfig{ResponseDays: 10}, 1)
		blockMandateStorage(t, e)
		rec := e.file("declarant_alice", map[string]string{"sub_entitlements_text": "sub-entitlement-test"})
		if rec.Code < 500 {
			for _, r := range e.requests() {
				t.Logf("request %s type %s status %s held %q", r.RequestID, r.Type, r.Status, r.HeldReason)
			}
			t.Fatalf("an identity change whose file cannot be stored is answered HTTP %d, want an error", rec.Code)
		}
		for _, r := range e.requests() {
			if r.Status == model.ReqStatusUnderReview && r.Type != model.ReqTypeUpdateTransparency {
				t.Errorf("identity request %s stays under review although its file was not stored", r.RequestID)
			}
		}
	})
}

// blockMandateStorage makes the folder of the uploaded files impossible to create.
func blockMandateStorage(t *testing.T, e *appliedChangeEnv) {
	t.Helper()
	dir := filepath.Join(e.dataDir, "mandates")
	_ = os.RemoveAll(dir)
	if err := os.WriteFile(dir, []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
}
