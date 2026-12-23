// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// holdLifter is implemented by the issuance service: it lifts the measure an operator took when they
// revoked a certificate on its own.
type holdLifter interface {
	LiftCertificateHoldOutcome(wrpID, certID, reason, actor, role, contentDigest string) (issuance.LiftOutcome, error)
}

// liftPreviewer is implemented by the issuance service: it says what lifting the measure on a
// certificate would sign.
type liftPreviewer interface {
	PreviewCertificateHoldLift(wrpID, certID string) (*issuance.LiftPreview, error)
}

// accessCertificateAuditor is implemented by the issuance service: it says whether the access
// certificate of an organisation certifies something that its record no longer holds.
type accessCertificateAuditor interface {
	AccessCertificateBeyondRecord(wrpID string) (bool, error)
}

// LiftFieldView is a field a wallet reads from the certificate that lifting a measure would sign.
type LiftFieldView struct {
	Key       string
	Withdrawn string
	ToSign    string
	Changed   bool
}

// LiftTargetView is one certificate that lifting a measure would sign (one for each intermediary).
type LiftTargetView struct {
	Intermediary string
	Fields       []LiftFieldView
}

// LiftView is what the operator is shown before they lift a measure on a registration certificate,
// and the digest that the lift carries back.
type LiftView struct {
	Digest          string
	NothingToSign   bool
	SameAsWithdrawn bool
	WithdrawnShown  bool
	// Blocked is why the lift cannot be done now (no lift form is offered): "no_access_certificate",
	// "not_registered", or "".
	Blocked string
	Targets []LiftTargetView
	// HeldThrough lists the measures on the same use that the lift clears together (more than one).
	HeldThrough string
}

// liftViewsOf works out the content that lifting each measure of the organisation would sign, by
// certificate identifier. A certificate for which it cannot be worked out has no entry: the page
// then offers no lift (the lift needs the digest).
func (h *UIHandler) liftViewsOf(wrp *model.WalletRelyingParty) map[string]LiftView {
	pv, ok := h.issuanceSvc.(liftPreviewer)
	if !ok {
		return nil
	}
	out := map[string]LiftView{}
	for _, c := range wrp.Certificates {
		if !c.OperatorHold || c.Type != "WRPRC" {
			continue
		}
		p, err := pv.PreviewCertificateHoldLift(wrp.Identifier, c.ID)
		if err != nil {
			logInternalError("operator page: content of a lift", err)
			continue
		}
		v := LiftView{Digest: p.Digest, NothingToSign: p.NothingToSign, SameAsWithdrawn: p.SameAsWithdrawn, WithdrawnShown: p.WithdrawnShown, Blocked: p.Blocked, HeldThrough: strings.Join(p.HeldThrough, ", ")}
		for _, t := range p.Targets {
			tv := LiftTargetView{Intermediary: t.IntermediaryID}
			for _, f := range t.Fields {
				if f.ToSign == "" && f.Withdrawn == "" {
					continue
				}
				tv.Fields = append(tv.Fields, LiftFieldView{Key: f.Key, Withdrawn: f.Withdrawn, ToSign: f.ToSign, Changed: f.Changed})
			}
			v.Targets = append(v.Targets, tv)
		}
		out[c.ID] = v
	}
	return out
}

// RenewalHeldView is a registration certificate that the periodic renewal left as it is because its
// content is not the one it certified while a measure is in force.
type RenewalHeldView struct {
	Service   string
	Use       string
	ExpiresAt string
}

// renewalsHeldOf lists the renewals left to an operator whose certificate is still valid.
func (h *UIHandler) renewalsHeldOf(lang string, wrp *model.WalletRelyingParty) []RenewalHeldView {
	if h.repo == nil {
		return nil
	}
	rows, err := h.repo.ListAudit(repository.AuditFilter{Action: issuance.AuditRenewalHeld, TargetID: wrp.Identifier})
	if err != nil {
		logInternalError("operator page: renewals on hold", err)
		return nil
	}
	valid := map[string]bool{}
	for _, c := range wrp.Certificates {
		if c.Type == "WRPRC" && c.Status == "VALID" {
			valid[c.ID] = true
		}
	}
	var out []RenewalHeldView
	seen := map[string]bool{}
	for _, r := range rows {
		id := r.Details["certificateId"]
		if id == "" || !valid[id] || seen[id] {
			continue
		}
		seen[id] = true
		v := RenewalHeldView{Service: r.Details["serviceId"], Use: r.Details["intendedUseId"]}
		if t, err := time.Parse(time.RFC3339, r.Details["expiresAt"]); err == nil {
			v.ExpiresAt = i18n.FormatDate(lang, t, i18n.StyleDate)
		}
		out = append(out, v)
	}
	return out
}

// accessCertificateBeyondRecord reports whether the access certificate of the organisation certifies
// more than its record (a change applied without review, such as the removal of a service, does not
// replace it).
func (h *UIHandler) accessCertificateBeyondRecord(wrp *model.WalletRelyingParty) bool {
	auditor, ok := h.issuanceSvc.(accessCertificateAuditor)
	if !ok {
		return false
	}
	beyond, err := auditor.AccessCertificateBeyondRecord(wrp.Identifier)
	if err != nil {
		logInternalError("operator page: access certificate against the record", err)
		return false
	}
	return beyond
}

// renewalBlockedReason says, in the language of the page, why the periodic renewal could not renew
// the registration certificates of the organisation: the last row written for the access certificate
// that the organisation has now. "" when there is none.
func (h *UIHandler) renewalBlockedReason(lang string, wrp *model.WalletRelyingParty) string {
	if h.repo == nil {
		return ""
	}
	rows, err := h.repo.ListAudit(repository.AuditFilter{Action: issuance.AuditRenewalBlocked, TargetID: wrp.Identifier})
	if err != nil {
		logInternalError("operator page: renewal blocked", err)
		return ""
	}
	current := ""
	for _, c := range wrp.Certificates {
		if c.Type == "WRPAC" && c.Status == "VALID" {
			current = c.SerialHex
		}
	}
	for _, r := range rows {
		if r.Details["serial"] != current {
			continue
		}
		if r.Details["reason"] == "does_not_name_organisation" {
			return i18n.T(lang, "operator.wrp.renewal_blocked_reason_other")
		}
		return i18n.T(lang, "operator.wrp.renewal_blocked_reason_none")
	}
	return ""
}

// HandleOperatorLiftHold serves POST /operator/wrp/{id}/lift-hold
//
// A certificate that an operator revoked on its own is not issued again by a later change of the
// organisation: the revocation stands until an operator lifts it here. Lifting needs a reason, is
// audited by the issuance service, and issues the certificate again at once: when it cannot be issued
// the measure stays and the operator is told so.
func (h *UIHandler) HandleOperatorLiftHold(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}
	wrpID := r.PathValue("id")
	certID := strings.TrimSpace(r.FormValue("cert_id"))
	if certID == "" {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.cert_id_required")
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if reason == "" {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.hold_reason_required")
		return
	}
	if utf8.RuneCountInString(reason) > maxHoldReasonLength {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.hold_reason_too_long")
		return
	}
	if key := singleLineRefusal(reason); key != "" {
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}
	lifter, ok := h.issuanceSvc.(holdLifter)
	if !ok {
		h.httpError(w, r, http.StatusServiceUnavailable, "server.operator.hold_unavailable")
		return
	}
	// The lift is bound to the content that was shown: the digest comes from the page.
	outcome, err := lifter.LiftCertificateHoldOutcome(wrpID, certID, reason, user.Username, user.Role, strings.TrimSpace(r.FormValue("content_digest")))
	switch {
	case errors.Is(err, issuance.ErrLiftDigestRequired):
		h.httpError(w, r, http.StatusBadRequest, "server.operator.hold_digest_required")
	case errors.Is(err, issuance.ErrLiftMeasuresChanged):
		h.httpError(w, r, http.StatusConflict, "server.operator.hold_measures_changed")
	case errors.Is(err, issuance.ErrLiftContentChanged):
		h.httpError(w, r, http.StatusConflict, "server.operator.hold_content_changed")
	case errors.Is(err, issuance.ErrLiftNeedsAccessCertificate):
		h.httpError(w, r, http.StatusConflict, "server.operator.hold_lift_no_access_certificate")
	case errors.Is(err, issuance.ErrLiftNotRegistered):
		h.httpError(w, r, http.StatusConflict, "server.operator.hold_lift_not_registered")
	case err == nil:
		// The message says what the lift did: an access certificate, registration certificates, or
		// nothing, as the outcome of the lift reports it.
		msg, args := "server.operator.hold_lifted", []string(nil)
		n := len(outcome.Issued)
		switch {
		case outcome.IssuedAccess != "" && n > 0:
			msg, args = "server.operator.hold_lifted_access_and_registration", []string{strconv.Itoa(n)}
		case outcome.IssuedAccess != "":
			msg = "server.operator.hold_lifted_access"
		case n == 0:
			msg = "server.operator.hold_lifted_nothing_issued"
		case n > 1:
			msg, args = "server.operator.hold_lifted_several", []string{strconv.Itoa(n)}
		}
		http.Redirect(w, r, h.adminFlashURL(r, "/operator/wrp/"+wrpID, "success", msg, args...), http.StatusSeeOther)
	case errors.Is(err, issuance.ErrNoHold):
		h.httpError(w, r, http.StatusConflict, "server.operator.hold_none")
	case errors.Is(err, issuance.ErrLiftNotIssued):
		// Nothing was written: the measure stays and the lift can be tried again.
		logInternalError("lifting an operator hold: issuing", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.hold_lift_failed")
	case errors.Is(err, repository.ErrNotFound):
		h.pageNotFound(w, r)
	default:
		logInternalError("lifting an operator hold", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.hold_error")
	}
}
