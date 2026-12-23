// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"strings"
	"time"

	"eudi-registrar/pkg/model"
)

// undeliveredOutboxStatus reports whether a message in this status will never be sent
// (refused for good, failed, or without a valid recipient).
func undeliveredOutboxStatus(status string) bool {
	return status == "REFUSED" || status == "FAILED" || status == "NOT_SENT"
}

// outboxLastActivity is the time of the last attempt to send a message, or of its creation
// when it was never attempted.
func outboxLastActivity(m *model.OutboxMessage) time.Time {
	if m.LastAttemptAt != nil {
		return *m.LastAttemptAt
	}
	return m.CreatedAt
}

// normalizeOutboxRecipients gives a message read from the queue its recipient
// list. Rows written before the list existed (and messages queued with an
// address in ToEmail only, such as an account invitation) have an empty list:
// their address is taken from ToEmail, which may hold several addresses
// separated by commas. A message that has a list is left unchanged.
func normalizeOutboxRecipients(m *model.OutboxMessage) {
	if len(m.Recipients) > 0 {
		return
	}
	for _, addr := range strings.Split(m.ToEmail, ",") {
		if addr = strings.TrimSpace(addr); addr != "" {
			m.Recipients = append(m.Recipients, addr)
		}
	}
}
