// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package workflow

import (
	"context"
	"log"
	"strings"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// What follows a decision (the notices to the declarant and the appeal routes stored with it) is
// one set of functions, used by the operator portal and by the JSON API, so that a decision has the
// same effects whichever way it is taken.

// AcceptedDecisionReason is the reason that is stored with the acceptance of a request and sent in
// its notice. It says what was done (a review and an acceptance by an operator), not that the
// request meets any requirement. Records written before carry an older wording, which is shown as
// it was stored: nothing reads or compares this text.
const AcceptedDecisionReason = "Request accepted by the operator after review."

// DecisionNotifier is the part of the notifier that the notices of a decision use.
type DecisionNotifier interface {
	NotifyRequestStatus(ctx context.Context, req *model.RegistrationRequest, prevStatus, newStatus model.RequestStatus, comment string, recipient string) error
	NotifyCertificatesReady(ctx context.Context, wrp *model.WRP, recipient string) error
}

// defaultAppealText is the default appeal text of pkg/config (demonstration text).
var defaultAppealText = config.DefaultConfig().Policy.AppealText

// AppealText returns the text of the appeal routes in a language: the deployment's own text as is,
// or the translated default text when the configuration gives none or keeps the one from
// pkg/config.
func AppealText(configured, lang string) string {
	if t := strings.TrimSpace(configured); t != "" && t != defaultAppealText {
		return configured
	}
	return i18n.T(lang, "server.appeal.default")
}

// NotificationLang returns the language of the texts stored with a decision and sent by e-mail
// (appeal routes, reason for refusal): that of the deployment's notifications (English by default).
func NotificationLang(configured string) string {
	if l := strings.ToLower(strings.TrimSpace(configured)); i18n.Supported(l) {
		return l
	}
	return i18n.Source
}

// RefusalReason is the reason recorded with a refusal: the operator's text followed by the means
// and deadlines for appeal, in the notification language.
func RefusalReason(lang, reason, appeals string) string {
	return i18n.T(lang, "server.decision.reason_with_appeals", reason, appeals)
}

// DeclarantEmail returns the address of the declarant of a request: the e-mail of the account that
// filed it; empty when the account has none. The contact address of the declaration is typed in
// the form and nobody verified it, so it is never used here: these notices carry the message of
// the operator, for instance the reason for a refusal.
func DeclarantEmail(repo repository.Repository, req *model.Request) string {
	if u, err := repo.GetUser(req.SubmittedBy); err == nil && u != nil {
		return u.Email
	}
	return ""
}

// acceptedOutcomeKey is the catalogue key of the sentence that tells, in the notice of an
// acceptance, what the application issued; empty when the register holds no record of it.
func acceptedOutcomeKey(outcome string, underMeasure bool) string {
	switch outcome {
	case AppliedBoth:
		return "server.decision.accepted_issued_both"
	case AppliedWRPACOnly:
		return "server.decision.accepted_issued_wrpac"
	case AppliedWRPRCOnly:
		return "server.decision.accepted_issued_wrprc"
	case AppliedNone:
		if underMeasure {
			return "server.decision.accepted_nothing_measure"
		}
		return "server.decision.accepted_nothing"
	}
	return ""
}

// NotifyDecision queues the notices of an accepted or refused request: the new status of the
// request and, for an acceptance that issued a certificate, the notice that certificates are
// available (comment is the reason of a refusal, with the appeal routes). What an acceptance
// issued is read from the record that the application wrote, the one the banner of the operator
// reads: the message of the status notice says it, in lang, and an acceptance that issued nothing,
// or that has no record, queues no notice of certificates. A notice that cannot be queued is
// logged; the decision stands. It returns whether the notice of the new status was queued.
func NotifyDecision(ctx context.Context, repo repository.Repository, n DecisionNotifier, req *model.Request, prevStatus model.RequestStatus, lang, comment string) bool {
	if n == nil {
		return false
	}
	to := DeclarantEmail(repo, req)
	if to == "" {
		log.Printf("[WARN] No e-mail was queued for request %s: the account that filed it has no e-mail address", req.RequestID)
		return false
	}
	logQueueError := func(what string, err error) {
		if err != nil {
			log.Printf("[ERROR] The %s e-mail could not be queued: %v", what, err)
		}
	}
	issued := false
	if req.Status == model.ReqStatusApplied {
		outcome, underMeasure := AppliedRecord(repo, req)
		issued = outcome == AppliedBoth || outcome == AppliedWRPACOnly || outcome == AppliedWRPRCOnly
		if key := acceptedOutcomeKey(outcome, underMeasure); key != "" {
			comment += "\n" + i18n.T(lang, key)
		}
	}
	statusErr := n.NotifyRequestStatus(ctx, req, prevStatus, req.Status, comment, to)
	logQueueError("request status", statusErr)
	if issued {
		logQueueError("certificates ready", n.NotifyCertificatesReady(ctx, &req.Proposed, to))
	}
	return statusErr == nil
}
