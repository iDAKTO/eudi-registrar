// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"context"
	"net/http"

	"eudi-registrar/pkg/i18n"
)

// retainedDecision is a refused text of the decision form (a refusal or a request for documents
// that is empty or too long): the page of the request is shown again, with the reason of the
// refusal and the text as it was typed, in the box it was typed in.
type retainedDecision struct {
	Message string
	Box     string // "supplement" or "refusal"
	Text    string
}

type retainedDecisionKey struct{}

// retainedDecisionOf returns the refusal that the request carries, nil for none.
func retainedDecisionOf(ctx context.Context) *retainedDecision {
	d, _ := ctx.Value(retainedDecisionKey{}).(*retainedDecision)
	return d
}

// refuseDecisionText answers a decision whose text is refused with the review page, status 400.
func (h *UIHandler) refuseDecisionText(w http.ResponseWriter, r *http.Request, box, text, key string) {
	d := &retainedDecision{Message: i18n.T(h.lang(r), key), Box: box, Text: text}
	page := r.Clone(context.WithValue(r.Context(), retainedDecisionKey{}, d))
	page.Method, page.Body, page.ContentLength = http.MethodGet, http.NoBody, 0
	h.HandleOperatorInstruction(w, page)
}
