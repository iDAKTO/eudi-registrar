// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
)

// canRespondToRequest tells the request page whether to offer the answer to a request for more
// information: the request waits for it and the user is a declarant of the organisation.
func canRespondToRequest(user *model.User, req *model.Request) bool {
	return user != nil && req != nil && req.Status == model.ReqStatusNeedsSupplement &&
		!auth.IsStaff(user) && auth.CanAccessRequest(user, req)
}

// HandleRequestRespond serves POST /declarant/requests/{id}/respond.
//
// The declarant answers the operator's request for more information with a message. The request
// goes back to UNDER_REVIEW, with the answer in its comments and its history, and an audit row
// (REQUEST_INFO_PROVIDED). The status is checked on the locked request, so an answer to a
// request that was withdrawn or closed meanwhile changes nothing (409).
func (h *UIHandler) HandleRequestRespond(w http.ResponseWriter, r *http.Request) {
	lang := h.lang(r)
	user := auth.UserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
		return
	}
	if h.authSvc != nil && !h.authSvc.ValidateRequestCSRF(r) {
		h.httpError(w, r, http.StatusForbidden, "server.error.csrf_invalid")
		return
	}
	reqID := r.PathValue("id")
	seen, err := h.repo.GetRequest(reqID)
	// The request of another organisation is answered like a missing request.
	if err != nil || seen == nil || !auth.CanAccessRequest(user, seen) {
		h.pageNotFound(w, r)
		return
	}
	// Staff review requests; the answer is the declarant's.
	if auth.IsStaff(user) {
		h.httpError(w, r, http.StatusForbidden, "server.declarant.respond_forbidden")
		return
	}
	msg := strings.TrimSpace(r.FormValue("response_message"))
	if msg == "" || commentRefusal(msg) != "" {
		key := "server.declarant.respond_invalid"
		if commentRefusal(msg) == "server.operator.comment_invisible_characters" {
			key = "server.operator.comment_invisible_characters"
		}
		h.httpError(w, r, http.StatusBadRequest, key)
		return
	}

	_, err = h.updateRequest(r.Context(), reqID, false,
		func(req *model.Request) bool { return req.Status == model.ReqStatusNeedsSupplement },
		func(req *model.Request) (*model.AuditEntry, error) {
			now := time.Now().UTC()
			req.Comments = append(req.Comments, model.CommentEntry{
				ID:      fmt.Sprintf("comm-%d", now.UnixNano()),
				At:      now,
				Author:  user.Username,
				Role:    user.Role,
				Message: msg,
			})
			req.History = append(req.History, model.RequestHistoryEntry{
				At:      now,
				By:      user.Username,
				From:    model.ReqStatusNeedsSupplement,
				To:      model.ReqStatusUnderReview,
				Comment: "Additional information provided by the declarant: " + msg,
			})
			req.Status = model.ReqStatusUnderReview
			req.UpdatedAt = now
			return h.auditEntry(r, user, "REQUEST_INFO_PROVIDED", req.RequestID, map[string]string{
				"wrp": req.WRPIdentifier,
			}), nil
		})
	if err != nil {
		switch {
		case isProcessed(err):
			h.httpError(w, r, http.StatusConflict, "server.declarant.respond_not_awaited")
		case isNotFound(err):
			h.pageNotFound(w, r)
		default:
			logInternalError("answering a request for more information", err)
			h.httpError(w, r, http.StatusInternalServerError, "server.declarant.saving_request_error")
		}
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/declarant/requests/%s?lang=%s", reqID, lang), http.StatusSeeOther)
}
