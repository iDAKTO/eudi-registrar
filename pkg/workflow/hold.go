// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow

import (
	"reflect"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/validator"
)

// HoldForReview turns a request that was to be applied without review into one that waits for an
// operator: the change is not lost and not refused, it is reviewed like any other. It is used when
// the automatic application cannot go ahead for a reason that is not the declarant's fault (the daily
// limit of changes applied without review, a write conflict that did not resolve). The system's
// decision is withdrawn, so that the operator's own acceptance is not counted against that limit.
// The caller stores the request.
func HoldForReview(req *model.Request, reason string, now time.Time, responseDays int) {
	if responseDays <= 0 {
		responseDays = 10
	}
	req.Status = model.ReqStatusUnderReview
	req.Decision = nil
	req.HeldReason = reason
	if req.ResponseDueAt == nil {
		due := now.Add(time.Duration(responseDays) * 24 * time.Hour)
		req.ResponseDueAt = &due
	}
	req.UpdatedAt = now
	req.Checks = append(req.Checks, model.CheckResult{
		ID:       "held_for_review",
		Block:    "transparency",
		Title:    "Change held for operator review",
		Result:   "WARN",
		Detail:   reason,
		Blocking: false,
	})
	req.History = append(req.History, model.RequestHistoryEntry{
		At: now, By: "system", From: model.ReqStatusUnderReview, To: model.ReqStatusUnderReview,
		Comment: "Held for operator review: " + reason,
	})
}

// HasHeldRequest reports whether one of the requests is a change held for operator review. An
// organisation has at most one: a second change that cannot be applied without review is refused,
// so that a declarant cannot fill the operators' queue.
func HasHeldRequest(reqs []*model.Request) bool {
	for _, r := range reqs {
		if r != nil && r.HeldReason != "" && r.Status == model.ReqStatusUnderReview {
			return true
		}
	}
	return false
}

// IdentityPartOnRegisteredBlock returns the proposed record reduced to its identity and rights
// block: the identity attributes of the proposal on the transparency block of the registered
// record (the names, the descriptions and the intended uses of the services it already has).
// Services that the registered record has and the proposal dropped are kept, and a new service is
// kept only when it carries identity attributes: the same cut as the immediate part of a mixed
// submission. The intended uses of a service whose entitlement changes and that does not hold
// Service_Provider yet stay with the identity part, as they wait for the operator with it.
func IdentityPartOnRegisteredBlock(registered, proposed *model.WalletRelyingParty) model.WalletRelyingParty {
	out := *proposed
	proposedServices := make(map[string]model.WalletRelyingPartyService, len(proposed.Services))
	for _, s := range proposed.Services {
		proposedServices[s.ServiceIdentifier] = s
	}
	out.Services = make([]model.WalletRelyingPartyService, 0, len(proposed.Services))
	registeredIDs := make(map[string]bool, len(registered.Services))
	for _, regS := range registered.Services {
		registeredIDs[regS.ServiceIdentifier] = true
		propS, kept := proposedServices[regS.ServiceIdentifier]
		if !kept {
			out.Services = append(out.Services, regS)
			continue
		}
		s := regS
		s.Entitlements = propS.Entitlements
		s.SubEntitlements = propS.SubEntitlements
		s.DNSNames = propS.DNSNames
		s.ServedWRPServices = propS.ServedWRPServices
		s.ProvidesAttestations = propS.ProvidesAttestations
		s.SupportURI = propS.SupportURI
		s.Contact = propS.Contact
		s.Status = propS.Status
		if !reflect.DeepEqual(regS.Entitlements, propS.Entitlements) && !validator.IsServiceProvider(&regS) {
			s.IntendedUses = propS.IntendedUses
		}
		out.Services = append(out.Services, s)
	}
	for _, s := range proposed.Services {
		if !registeredIDs[s.ServiceIdentifier] && serviceCarriesIdentityAttributes(s) {
			out.Services = append(out.Services, s)
		}
	}
	return out
}

// FileIdentityOnRegisteredBlock rewrites the identity request of a mixed submission, whose
// transparency part is held for an operator, so that it no longer carries that part: accepting the
// identity part must not issue anything that the held part asks for. The request is based on the
// registered record only. When the held part is accepted later, this request is out of date and is
// rebased like any other.
func FileIdentityOnRegisteredBlock(req *model.Request, registered *model.WalletRelyingParty, now time.Time) {
	if req == nil || registered == nil {
		return
	}
	req.Proposed = IdentityPartOnRegisteredBlock(registered, &req.Proposed)
	req.AlternateBaseContents = nil
	req.UpdatedAt = now
	req.History = append(req.History, model.RequestHistoryEntry{
		At: now, By: "system", From: model.ReqStatusUnderReview, To: model.ReqStatusUnderReview,
		Comment: "The transparency part waits for an operator: this request carries the identity part only",
	})
}
