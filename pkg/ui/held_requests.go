// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"strings"
	"time"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// A change that could not be applied without review is stored as a request under review with
// HeldReason set (holdForReview): it waits for an operator, who accepts or refuses it like any other
// request, or for the declarant, who may withdraw it. The portal shows it in the operator's queue and
// on the page of the organisation, and tells the declarant that it waits and why.
//
// HeldReason holds the text of the error that held the change, in English. It is never shown as it
// is: heldReasonText turns it into a catalogue message, from the stored text alone, so that a request
// stored before a new cause existed still reads correctly.

// heldReasonKeys maps a cause of a hold to its catalogue message. The stored reason is matched on the
// text of the error, which the wrapping errors keep (the details follow it).
var heldReasonKeys = []struct {
	cause error
	key   string
}{
	{issuance.ErrReissueBudgetExceeded, "server.held.reason_limit"},
	{issuance.ErrNewUseUnderOperatorMeasure, "server.held.reason_measure"},
	{issuance.ErrCertificateOnHold, "server.held.reason_certificate_measure"},
	{issuance.ErrWriteConflict, "server.held.reason_conflict"},
}

// heldReasonText returns the reason of a hold in the language of the page. A reason that no entry of
// heldReasonKeys knows reads as the general message: the raw text is never shown.
func heldReasonText(lang, stored string) string {
	for _, k := range heldReasonKeys {
		if strings.Contains(stored, k.cause.Error()) {
			return i18n.T(lang, k.key)
		}
	}
	return i18n.T(lang, "server.held.reason_other")
}

// isHeldRequest reports whether the request is a change held for an operator and still waiting.
func isHeldRequest(req *model.Request) bool {
	return req != nil && req.HeldReason != "" && req.Status == model.ReqStatusUnderReview
}

// withHeldReasonTranslated returns a copy of the request in which the raw reason of a hold, as the
// history and the checks stored it, reads as the catalogue message. The stored request is not changed.
func withHeldReasonTranslated(lang string, req *model.Request) *model.Request {
	if req == nil || req.HeldReason == "" {
		return req
	}
	text := heldReasonText(lang, req.HeldReason)
	out := *req
	out.History = append([]model.RequestHistoryEntry(nil), req.History...)
	for i := range out.History {
		out.History[i].Comment = strings.ReplaceAll(out.History[i].Comment, req.HeldReason, text)
	}
	out.Checks = append([]model.CheckResult(nil), req.Checks...)
	for i := range out.Checks {
		if out.Checks[i].ID == "held_for_review" {
			out.Checks[i].Detail = text
		}
	}
	return &out
}

// HeldRequestView is a held request as the operator's page of an organisation lists it.
type HeldRequestView struct {
	RequestID   string
	Type        string
	SubmittedBy string
	Since       time.Time
	Reason      string // in the language of the page
}

// heldRequestsOf lists the changes of an organisation that wait for an operator, oldest first. A
// stored row that cannot be read is left out of the list and counted in the second result, so
// that the page can say that something is missing; the readable ones are still listed.
func (h *UIHandler) heldRequestsOf(lang, wrpID string) ([]HeldRequestView, int) {
	open, unreadable, err := h.listRequestsCounting(repository.RequestFilter{WRPIdentifier: wrpID, Status: model.ReqStatusUnderReview})
	if err != nil {
		logInternalError("listing the held requests of an organisation", err)
		return nil, 0
	}
	var out []HeldRequestView
	for _, r := range open {
		if !isHeldRequest(r) {
			continue
		}
		out = append(out, HeldRequestView{
			RequestID:   r.RequestID,
			Type:        r.Type,
			SubmittedBy: r.SubmittedBy,
			Since:       r.CreatedAt,
			Reason:      heldReasonText(lang, r.HeldReason),
		})
	}
	// ListRequests has no order of its own.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Since.Before(out[j-1].Since); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, unreadable
}
