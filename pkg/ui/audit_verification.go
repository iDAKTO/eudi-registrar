// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/repository"
)

// Verifying the whole hash chain of the audit log reads every record. The audit page therefore
// does not do it on each view: it shows the result of the last verification with its time, and a
// button runs a new one on demand. Verifications are serialised, and a request made within
// auditVerifyMinInterval of the last one gets that result.
const auditVerifyMinInterval = 30 * time.Second

// auditChainStatus is the last verification of the audit chain.
type auditChainStatus struct {
	mu    sync.Mutex
	done  bool
	at    time.Time
	count int64
	err   error
}

type auditChainView struct {
	Integrity  string // VALID, BROKEN, UNAVAILABLE or NOT_VERIFIED
	Tone       string // ok, warn or bad (colour of the banner)
	Message    string
	Note       string
	VerifiedAt string // formatted time of the verification, "" when there is none
	Count      int64
}

// auditChainAvailable tells whether the storage chains its log (see repository.FileRepository).
func (h *UIHandler) auditChainAvailable() bool {
	if c, ok := h.repo.(interface{ AuditChained() bool }); ok {
		return c.AuditChained()
	}
	return true
}

// verifyAuditChain runs a verification unless one ran less than auditVerifyMinInterval ago.
func (h *UIHandler) verifyAuditChain(ctx context.Context) {
	s := &h.auditChain
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done && time.Since(s.at) < auditVerifyMinInterval {
		return
	}
	count, err := h.repo.VerifyAuditChain(ctx)
	if err != nil && ctx.Err() != nil {
		return // cancelled by the caller: not a result
	}
	s.done, s.at, s.count, s.err = true, time.Now().UTC(), count, err
}

// auditChainView builds the integrity banner from the last verification, without running one.
func (h *UIHandler) auditChainView(lang string) auditChainView {
	if !h.auditChainAvailable() {
		return auditChainView{
			Integrity: "UNAVAILABLE", Tone: "warn",
			Message: i18n.T(lang, "admin.audit.chain_unavailable"),
			Note:    i18n.T(lang, "admin.audit.chain_unavailable_note"),
		}
	}
	s := &h.auditChain
	s.mu.Lock()
	done, at, count, err := s.done, s.at, s.count, s.err
	s.mu.Unlock()
	if !done {
		return auditChainView{
			Integrity: "NOT_VERIFIED", Tone: "warn",
			Message: i18n.T(lang, "admin.audit.chain_not_verified"),
			Note:    i18n.T(lang, "admin.audit.chain_not_verified_note"),
		}
	}
	v := auditChainView{
		Integrity:  "VALID",
		Tone:       "ok",
		Message:    i18n.N(lang, "admin.audit.chain_valid", int(count)),
		Note:       i18n.T(lang, "admin.audit.chain_check_note"),
		VerifiedAt: i18n.FormatDate(lang, at, i18n.StyleDateTimeSec) + " UTC",
		Count:      count,
	}
	switch {
	case errors.Is(err, repository.ErrAuditChainUnavailable):
		v.Integrity, v.Tone, v.VerifiedAt = "UNAVAILABLE", "warn", ""
		v.Message = i18n.T(lang, "admin.audit.chain_unavailable")
		v.Note = i18n.T(lang, "admin.audit.chain_unavailable_note")
	case err != nil:
		v.Integrity, v.Tone = "BROKEN", "bad"
		v.Message = i18n.T(lang, "admin.audit.chain_broken", i18n.Localize(lang, err))
	}
	return v
}

// HandleAdminAuditVerify serves POST /admin/audit/verify: it verifies the audit chain now and
// goes back to the audit page, which shows the result and its time.
func (h *UIHandler) HandleAdminAuditVerify(w http.ResponseWriter, r *http.Request) {
	if h.requireAdminOrOperator(w, r) == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}
	if h.auditChainAvailable() {
		h.verifyAuditChain(r.Context())
	}
	http.Redirect(w, r, "/admin/audit?lang="+h.lang(r), http.StatusSeeOther)
}
