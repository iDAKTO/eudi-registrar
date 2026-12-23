// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// listRequestsCounting lists the requests that match the filter and leaves out the stored rows
// that cannot be read, with their number: a page that shows the list says that some are missing.
// The number is exact for a filter without Limit and Offset, which is how the pages call it.
func (h *UIHandler) listRequestsCounting(f repository.RequestFilter) (requests []*model.Request, unreadable int, err error) {
	f.SkipUnreadable = true
	requests, total, err := h.repo.ListRequests(f)
	if err != nil {
		return requests, 0, err
	}
	if f.Limit == 0 && f.Offset == 0 && total > len(requests) {
		unreadable = total - len(requests)
	}
	return requests, unreadable, nil
}

// unreadableRequestsNotice is the line a page shows when some requests could not be read; it is
// empty when none was left out.
func unreadableRequestsNotice(lang string, unreadable int) string {
	if unreadable <= 0 {
		return ""
	}
	return i18n.T(lang, "operator.requests_unreadable", unreadable)
}
