// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"eudi-registrar/pkg/model"
	"net/http"
	"net/url"
	"testing"

	"eudi-registrar/pkg/repository"
)

// The revocation of a registration certificate by an operator stands until an operator lifts
// it on the record page. Lifting needs the operator role, the CSRF token and a reason, is audited and
// issues the certificate again.
func TestOperatorLiftHold(t *testing.T) {
	e := setupGuardEnv(t, false)
	wrp, err := e.fileRepo.GetWRP(guardWRPA)
	if err != nil || wrp == nil {
		t.Fatalf("GetWRP: %v", err)
	}
	var wrprc string
	for _, c := range wrp.Certificates {
		if c.Type != "WRPAC" && c.Status == "VALID" {
			wrprc = c.ID
		}
	}
	if wrprc == "" {
		t.Fatal("no registration certificate was issued")
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {wrprc}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"keyCompromise"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("revoke: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	lift := func(user string, form url.Values) int {
		return e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", user, form).Code
	}
	if code := lift("alice", url.Values{"cert_id": {wrprc}, "reason": {"mine"}}); code != http.StatusForbidden && code != http.StatusSeeOther {
		t.Errorf("a declarant lifting the hold: HTTP %d", code)
	}
	if code := lift("oscar", url.Values{"cert_id": {wrprc}, "csrf_token": {""}, "reason": {"ok"}}); code != http.StatusForbidden {
		t.Errorf("without the CSRF token: HTTP %d, want 403", code)
	}
	if code := lift("oscar", url.Values{"cert_id": {wrprc}}); code != http.StatusBadRequest {
		t.Errorf("without a reason: HTTP %d, want 400", code)
	}
	held := func() int {
		w, _ := e.fileRepo.GetWRP(guardWRPA)
		n := 0
		for _, c := range w.Certificates {
			if c.OperatorHold {
				n++
			}
		}
		return n
	}
	if held() != 1 {
		t.Fatalf("the hold was lost before it was lifted: %d", held())
	}
	if code := lift("oscar", url.Values{"cert_id": {wrprc}, "reason": {"key replaced, checked by phone"}}); code != http.StatusBadRequest {
		t.Fatalf("lifting without the digest of the content that was shown: HTTP %d, want 400", code)
	}
	if held() != 1 {
		t.Fatalf("a refused lift lifted the measure")
	}
	if code := lift("oscar", url.Values{"cert_id": {wrprc}, "reason": {"key replaced, checked by phone"}, "content_digest": {e.liftDigest(guardWRPA, wrprc)}}); code != http.StatusSeeOther {
		t.Fatalf("lifting: HTTP %d, want 303", code)
	}
	if held() != 0 {
		t.Errorf("the hold is still there")
	}
	after, _ := e.fileRepo.GetWRP(guardWRPA)
	valid := 0
	for _, c := range after.Certificates {
		if c.Type != "WRPAC" && c.Status == "VALID" {
			valid++
		}
	}
	if valid != 1 {
		t.Errorf("a registration certificate must be issued again: %d valid", valid)
	}
	logs, _ := e.fileRepo.ListAudit(repository.AuditFilter{})
	found := false
	for _, l := range logs {
		if l.Action == "CERTIFICATE_HOLD_LIFTED" && l.Actor == "oscar" {
			found = true
		}
	}
	if !found {
		t.Errorf("the lift was not audited")
	}
	if code := lift("oscar", url.Values{"cert_id": {wrprc}, "reason": {"again"}}); code != http.StatusConflict {
		t.Errorf("lifting twice: HTTP %d, want 409", code)
	}
}

// Lifting a suspension does not replace an access certificate that an operator revoked on
// its own; it is refused before anything changes, until the measure is lifted.
func TestOperatorResume_RefusedWhileTheAccessCertificateIsHeld(t *testing.T) {
	e := setupGuardEnv(t, false)
	wrp, _ := e.fileRepo.GetWRP(guardWRPA)
	var wrpac string
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" {
			wrpac = c.ID
		}
	}
	if wrpac == "" {
		t.Fatal("no access certificate")
	}
	lifecycle := func(action string) int {
		return e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", url.Values{
			"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"CB-1"}, "lifecycle_reason": {"test"},
		}).Code
	}
	if code := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {wrpac}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"keyCompromise"}}).Code; code != http.StatusSeeOther {
		t.Fatalf("revoke: HTTP %d", code)
	}
	if code := lifecycle("SUSPEND"); code != http.StatusSeeOther {
		t.Fatalf("suspend: HTTP %d", code)
	}
	if code := lifecycle("RESUME"); code != http.StatusConflict {
		t.Fatalf("resume while the access certificate is held: HTTP %d, want 409", code)
	}
	after, _ := e.fileRepo.GetWRP(guardWRPA)
	if model.CanonicalWRPStatus(after.Status) != model.WRPStatusSuspended {
		t.Errorf("the refused resumption changed the status to %q", after.Status)
	}
}

// liftDigest is the digest that the page of the lift carries for the certificate.
func (e *guardEnv) liftDigest(wrpID, certID string) string {
	e.t.Helper()
	p, err := e.issSvc.PreviewCertificateHoldLift(wrpID, certID)
	if err != nil {
		e.t.Fatalf("preview of the lift: %v", err)
	}
	return p.Digest
}
