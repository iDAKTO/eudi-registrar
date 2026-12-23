// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/workflow"
)

// noticeAlertThreshold is the age after which a legal notice that is still pending
// is reported as overdue. The regulation allows 24 hours; the alert comes earlier
// so that someone can act in time. A notice that was refused, that has no usable
// address or that failed is reported at once, whatever its age.
const noticeAlertThreshold = 20 * time.Hour

// maxAcknowledgeReasonLength bounds the reason an operator gives to acknowledge a notice.
const maxAcknowledgeReasonLength = 500

// noticeActionTimeout bounds the work of an operator action on a notice.
const noticeActionTimeout = 15 * time.Second

// NoticeAlert is one undelivered legal notice, as shown to an operator. Every text
// that comes from outside (an address, the error of a mail server, a name) is data:
// the templates escape it.
type NoticeAlert struct {
	ID               string
	Organisation     string // identifier of the organisation
	OrganisationName string
	Category         string // label of the category of recipient
	Recipient        string // the address, or a text that says there is none
	HasRecipient     bool
	State            string // label of the state
	Status           string // the code: PENDING, REFUSED, NOT_SENT, FAILED
	LastError        string
	CreatedAt        time.Time
	ConfigFault      bool // held back by a fault of the mail configuration
	CanResend        bool // the notice reached a final state: it can be sent again
}

// NoticeAlerts is what the queue page shows about undelivered legal notices.
type NoticeAlerts struct {
	Items []NoticeAlert
	// ReadFailed is set when the alerts could not be read: the page then says so,
	// instead of showing nothing, which would look like "no alert".
	ReadFailed bool
	// Flash is the message of the action that brought the operator back to the page.
	Flash string
}

// noticeFlash lists the results an operator action hands to the page in ?notice=.
var noticeFlash = map[string]string{
	"resent":       "operator.notices.flash_resent",
	"resent_part":  "operator.notices.flash_resent_partial",
	"acknowledged": "operator.notices.flash_acknowledged",
	"already":      "operator.notices.flash_already",
}

// noticeAlerts reads the undelivered legal notices for the queue page. A read error
// is logged and reported by ReadFailed, never dropped.
func (h *UIHandler) noticeAlerts(r *http.Request, lang string) NoticeAlerts {
	out := NoticeAlerts{}
	if key, ok := noticeFlash[r.URL.Query().Get("notice")]; ok {
		out.Flash = i18n.T(lang, key)
	}
	if h.notifier == nil {
		return out
	}
	items, err := h.notifier.GetOverdueAlerts(noticeAlertThreshold)
	if err != nil {
		log.Printf("[ERROR] reading the alerts for undelivered legal notices: %v", err)
		out.ReadFailed = true
		return out
	}
	for _, it := range items {
		var name string
		if wrp, err := h.repo.GetWRP(it.WRPIdentifier); err == nil && wrp != nil {
			name = wrp.LegalName
			// The history of the organisation says it was notified (the notice of another
			// contact was accepted, and the sent row may have been purged since).
			if it.Category == notify.CategoryLegalWRP && it.HistoryIndex >= 0 && it.HistoryIndex < len(wrp.StatusHistory) &&
				wrp.StatusHistory[it.HistoryIndex].NotifiedWRPAt != nil {
				continue
			}
		}
		out.Items = append(out.Items, h.noticeAlertView(lang, it, name))
	}
	return out
}

// noticeAlertView turns an outbox item into what the page shows.
func (h *UIHandler) noticeAlertView(lang string, it *notify.OutboxItem, orgName string) NoticeAlert {
	a := NoticeAlert{
		ID:               it.ID,
		Organisation:     it.WRPIdentifier,
		OrganisationName: orgName,
		Status:           it.Status,
		LastError:        it.LastError,
		CreatedAt:        it.CreatedAt,
		ConfigFault:      it.ConfigFault(),
		CanResend:        it.Status != notify.OutboxPending,
	}
	switch it.Category {
	case notify.CategoryLegalWRP:
		a.Category = i18n.T(lang, "operator.notices.category_wrp")
	case notify.CategoryLegalWRPACProvider:
		a.Category = i18n.T(lang, "operator.notices.category_wrpac")
	case notify.CategoryLegalWRPRCProvider:
		a.Category = i18n.T(lang, "operator.notices.category_wrprc")
	default:
		a.Category = it.Category
	}
	if len(it.Message.To) > 0 {
		a.Recipient = strings.Join(it.Message.To, ", ")
		a.HasRecipient = true
	} else {
		a.Recipient = i18n.T(lang, "operator.notices.no_address")
	}
	switch {
	case it.Status == notify.OutboxPending && a.ConfigFault:
		a.State = i18n.T(lang, "operator.notices.state_config_fault")
	case it.Status == notify.OutboxPending:
		a.State = i18n.T(lang, "operator.notices.state_pending")
	case it.Status == notify.OutboxRefused:
		a.State = i18n.T(lang, "operator.notices.state_refused")
	case it.Status == notify.OutboxNotSent:
		a.State = i18n.T(lang, "operator.notices.state_not_sent")
	case it.Status == notify.OutboxFailed:
		a.State = i18n.T(lang, "operator.notices.state_failed")
	default:
		a.State = it.Status
	}
	return a
}

// logNoticeQueueError logs the failure to queue a message. Queuing never fails the
// request it belongs to: the action was done, and the message is not mandatory.
func (h *UIHandler) logNoticeQueueError(what string, err error) {
	if err != nil {
		log.Printf("[ERROR] The %s e-mail could not be queued: %v", what, err)
	}
}

// declarantNoticeAddress is the address the notices on a request go to: that of the account that
// filed it (workflow.DeclarantEmail). Without one nothing is sent and a warning is logged: the
// contact address of the declaration is typed in the form and nobody verified it.
func (h *UIHandler) declarantNoticeAddress(req *model.Request) string {
	to := workflow.DeclarantEmail(h.repo, req)
	if to == "" {
		log.Printf("[WARN] No e-mail was queued for request %s: the account that filed it has no e-mail address", req.RequestID)
	}
	return to
}

// messageWording returns the wording of the messages of this deployment (the
// invitation e-mail is built with it).
func (h *UIHandler) messageWording() notify.Wording {
	if h.notifier != nil {
		return h.notifier.Wording()
	}
	return notify.DefaultWording()
}

// noticeAudit returns the audit row of an operator action on a notice. The target is
// the queued message; the organisation, the category of recipient, the address and
// the state of the notice are in the details.
func (h *UIHandler) noticeAudit(r *http.Request, user *model.User, action string, it *notify.OutboxItem, extra map[string]string) *model.AuditEntry {
	details := map[string]string{
		"organisation": it.WRPIdentifier,
		"category":     it.Category,
		"recipient":    strings.Join(it.Message.To, ", "),
		"status":       it.Status,
		"last_error":   it.LastError,
	}
	for k, v := range extra {
		details[k] = v
	}
	e := h.auditEntry(r, user, action, it.ID, details)
	e.TargetType = notify.AuditTargetNotice
	return e
}

// noticeHandled reports whether the notice was already acknowledged or sent again.
func (h *UIHandler) noticeHandled(id string) (bool, error) {
	entries, err := h.repo.ListAudit(repository.AuditFilter{TargetType: notify.AuditTargetNotice, TargetID: id, Limit: 20})
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if e.Action == notify.AuditNoticeAcknowledged || e.Action == notify.AuditNoticeResent {
			return true, nil
		}
	}
	return false, nil
}

// noticeActionJob is the name of the exclusion that serialises the operator actions on one notice.
func noticeActionJob(id string) string { return "notice-action:" + id }

// noticeActionPrelude checks what both operator actions on a notice have in common
// (a POST, an operator or administrator, a valid CSRF token) and returns the user and
// the undelivered notice. It answers the request itself when one check fails.
func (h *UIHandler) noticeActionPrelude(w http.ResponseWriter, r *http.Request) (*model.User, *notify.OutboxItem) {
	if r.Method != http.MethodPost {
		h.httpError(w, r, http.StatusMethodNotAllowed, "server.error.method_not_allowed")
		return nil, nil
	}
	user := h.requireOperator(w, r)
	if user == nil {
		return nil, nil
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return nil, nil
	}
	if h.notifier == nil {
		h.httpError(w, r, http.StatusNotFound, "server.error.not_found")
		return nil, nil
	}
	item, err := h.notifier.UndeliveredNotice(r.PathValue("id"))
	if err != nil {
		logInternalError("reading an undelivered notice", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.notice_error")
		return nil, nil
	}
	if item == nil {
		h.httpError(w, r, http.StatusNotFound, "server.operator.notice_not_found")
		return nil, nil
	}
	return user, item
}

// noticeRedirect sends the operator back to the queue with the result of the action.
func noticeRedirect(w http.ResponseWriter, r *http.Request, lang, result string) {
	http.Redirect(w, r, "/operator?lang="+url.QueryEscape(lang)+"&notice="+url.QueryEscape(result), http.StatusSeeOther)
}

// HandleNoticeResend serves POST /operator/notices/{id}/resend: after the address of
// the organisation was corrected in the register, the undelivered legal notice is
// queued again for the current addresses. The text of the notice is the one of the
// day of the decision; only the recipients change. A notice for a certificate
// provider goes to the address configured for it. The new messages and the audit row
// are saved in one transaction, and the first notice is then recorded as sent again,
// so that its alert goes away.
func (h *UIHandler) HandleNoticeResend(w http.ResponseWriter, r *http.Request) {
	user, item := h.noticeActionPrelude(w, r)
	if user == nil {
		return
	}
	lang := h.lang(r)

	var contacts []string
	if item.Category == notify.CategoryLegalWRP {
		wrp, err := h.repo.GetWRP(item.WRPIdentifier)
		if err != nil || wrp == nil {
			h.httpError(w, r, http.StatusNotFound, "server.operator.notice_org_not_found")
			return
		}
		contacts = h.lifecycleNoticeParams(wrp, "", "", "", item.HistoryIndex).WRPRecipients
	}

	ctx, cancel := context.WithTimeout(context.Background(), noticeActionTimeout)
	defer cancel()
	var skipped []string
	var already bool
	// The check "already handled" and the queuing are one step: a second operator who
	// acts on the same notice at the same moment is told it is handled, and one who acts
	// later finds the audit row of the first.
	ran, err := h.repo.RunExclusive(ctx, noticeActionJob(item.ID), func(ctx context.Context) error {
		handled, err := h.noticeHandled(item.ID)
		if err != nil {
			return err
		}
		if handled {
			already = true
			return nil
		}
		return h.repo.WithTx(ctx, func(tx repository.Repository) error {
			old, queued, left, err := h.notifier.ResendNotice(ctx, tx, item.ID, contacts)
			skipped = left
			if err != nil {
				return err
			}
			var ids, addrs []string
			for _, q := range queued {
				ids = append(ids, q.ID)
				addrs = append(addrs, strings.Join(q.Message.To, ", "))
			}
			details := map[string]string{
				"new_notice_ids": strings.Join(ids, ", "),
				"new_recipients": strings.Join(addrs, ", "),
			}
			if len(left) > 0 {
				// The contacts that cannot be written to are recorded, never dropped silently.
				details["skipped_recipients"] = strings.Join(left, "; ")
			}
			return repository.RecordAudit(tx, h.noticeAudit(r, user, notify.AuditNoticeResent, old, details))
		})
	})
	if err == nil && (!ran || already) {
		noticeRedirect(w, r, lang, "already")
		return
	}
	switch {
	case err == nil:
	case errors.Is(err, notify.ErrNoticeNotFound):
		h.httpError(w, r, http.StatusNotFound, "server.operator.notice_not_found")
		return
	case errors.Is(err, notify.ErrNoticePending):
		h.httpError(w, r, http.StatusConflict, "server.operator.notice_pending")
		return
	case errors.Is(err, notify.ErrNoRecipient):
		h.httpError(w, r, http.StatusBadRequest, "server.operator.notice_no_address")
		return
	default:
		logInternalError("sending a legal notice again", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.notice_error")
		return
	}
	h.notifier.WakeOutbox()
	if len(skipped) > 0 {
		noticeRedirect(w, r, lang, "resent_part")
		return
	}
	noticeRedirect(w, r, lang, "resent")
}

// HandleNoticeAcknowledge serves POST /operator/notices/{id}/acknowledge: the alert
// for an undelivered legal notice goes away. The notice stays recorded as undelivered
// (its row and its state are not changed); the audit row keeps the account that
// acknowledged it, the time and the reason, which is mandatory.
func (h *UIHandler) HandleNoticeAcknowledge(w http.ResponseWriter, r *http.Request) {
	user, item := h.noticeActionPrelude(w, r)
	if user == nil {
		return
	}
	lang := h.lang(r)
	reason := strings.TrimSpace(r.FormValue("reason"))
	if reason == "" {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.notice_reason_required")
		return
	}
	if utf8.RuneCountInString(reason) > maxAcknowledgeReasonLength {
		h.httpError(w, r, http.StatusBadRequest, "server.operator.notice_reason_too_long", maxAcknowledgeReasonLength)
		return
	}
	if key := singleLineRefusal(reason); key != "" {
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}
	// The check "already handled" and the audit row are one step (see HandleNoticeResend).
	ctx, cancel := context.WithTimeout(context.Background(), noticeActionTimeout)
	defer cancel()
	already := false
	ran, err := h.repo.RunExclusive(ctx, noticeActionJob(item.ID), func(ctx context.Context) error {
		handled, err := h.noticeHandled(item.ID)
		if err != nil {
			return err
		}
		if handled {
			already = true
			return nil
		}
		// The acknowledgement is a decision: without its audit row it does not happen.
		return repository.RecordAudit(h.repo, h.noticeAudit(r, user, notify.AuditNoticeAcknowledged, item, map[string]string{
			"reason": reason,
		}))
	})
	if err != nil {
		logInternalError("acknowledging a legal notice", err)
		h.httpError(w, r, http.StatusInternalServerError, "server.operator.notice_error")
		return
	}
	if !ran || already {
		noticeRedirect(w, r, lang, "already")
		return
	}
	noticeRedirect(w, r, lang, "acknowledged")
}
