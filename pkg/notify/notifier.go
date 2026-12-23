// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"time"

	"eudi-registrar/pkg/model"
)

// EmailMessage represents an email to be sent.
type EmailMessage struct {
	To          []string          `json:"to"`
	From        string            `json:"from"`
	Subject     string            `json:"subject"`
	TextBody    string            `json:"text_body"`
	HTMLBody    string            `json:"html_body"`
	Date        time.Time         `json:"date"`
	Headers     map[string]string `json:"headers,omitempty"`
	Category    string            `json:"category"`     // CategoryLegal… (Article 9(5)), "request_status", etc.
	IsMandatory bool              `json:"is_mandatory"` // True for Article 9(5) mandatory notifications
	// OutboxID is the identifier of the queued message this one is sent for. It gives
	// the message a Message-ID that is the same on every attempt. Not stored.
	OutboxID string `json:"-"`
}

// LegalStatusChangeParams groups parameters for Article 9(5) notifications.
type LegalStatusChangeParams struct {
	WRP           *model.WRP
	PrevStatus    model.WRPStatus
	NewStatus     model.WRPStatus
	Origin        string
	Reason        string
	Appeals       string
	HistoryIndex  int
	RevokedCerts  []string // formatted strings for WRP display
	WRPACSerials  []string // serial numbers in hex for CRL
	WRPRCIDs      []string // WRPRC IDs for Token Status List
	WRPRecipients []string
}

// Notifier defines the notification contract for the EUDI Registrar. No method
// waits for a mail server: a message is queued in the outbox and the delivery
// worker sends it, with retries.
type Notifier interface {
	// Mandatory notifications (Article 9(5) within 24 hours):
	// QueueWRPStatusChange queues the notices of a suspension, a cancellation or a
	// reinstatement (to the organisation and to the certificate providers) through
	// tx, the repository of the transaction that saves the status change, so that
	// they exist if and only if the change does. It sends nothing and never waits
	// for a mail server: call WakeOutbox after the commit.
	QueueWRPStatusChange(ctx context.Context, tx OutboxRepository, params LegalStatusChangeParams) error
	// WakeOutbox makes the delivery worker look at the queue now. It never blocks.
	WakeOutbox()

	// Comfort notifications for declarants. Each queues one message (not mandatory,
	// with its own category) and wakes the worker; the error is that of queuing
	// (a message that cannot be built or saved), never that of a mail server.
	NotifyRequestStatus(ctx context.Context, req *model.RegistrationRequest, prevStatus, newStatus model.RequestStatus, comment string, recipient string) error
	NotifyCertificatesReady(ctx context.Context, wrp *model.WRP, recipient string) error
	NotifyKeyDownloaded(ctx context.Context, wrp *model.WRP, format string, recipient string) error

	// Outbox & reliability:
	// GetOverdueAlerts returns the legal notices that need an operator: the ones
	// refused, unsendable or failed at once, the pending ones once older than the
	// threshold.
	GetOverdueAlerts(threshold time.Duration) ([]*OutboxItem, error)
	// ResendNotice queues, through tx, a copy of the undelivered legal notice id
	// addressed to the current recipients (orgContacts for a notice to the
	// organisation, the configured address for a provider). It returns the notice
	// and the new messages, and the recipients that were left out because their
	// address is not valid (with the reason).
	ResendNotice(ctx context.Context, tx OutboxRepository, id string, orgContacts []string) (*OutboxItem, []*OutboxItem, []string, error)
	// UndeliveredNotice returns the undelivered legal notice with the identifier, or
	// nil if there is none.
	UndeliveredNotice(id string) (*OutboxItem, error)
	ProcessOutbox(ctx context.Context) error

	// Wording returns what the messages of this deployment say (language,
	// organisation name, demonstrator wording, public URL), for the messages that
	// other packages queue themselves, such as an account invitation.
	Wording() Wording
}
