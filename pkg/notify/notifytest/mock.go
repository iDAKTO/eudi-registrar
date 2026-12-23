// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Package notifytest provides a test double for notify.Notifier: a notifier that
// sends nothing and records the messages in memory, for the tests of the packages
// that call the notifier. It is not linked into the registrar.
package notifytest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
)

// Mock records the messages it is asked to send. The messages are built exactly as
// the real notifier builds them. It is also a notify.Sender, so that it can be the
// transport of an OutboxManager: set OutboxMgr to deliver the queued notices through
// it (WakeOutbox then delivers them at once, so that tests are deterministic).
type Mock struct {
	mu           sync.RWMutex
	messages     []notify.EmailMessage
	builder      *notify.SMTPNotifier
	FailNextCall bool
	OutboxMgr    *notify.OutboxManager
}

var _ notify.Notifier = (*Mock)(nil)
var _ notify.Sender = (*Mock)(nil)

// New creates a Mock with the demonstrator wording, in English.
func New() *Mock {
	b := notify.NewSMTPNotifier(config.SMTPConfig{
		From:               "no-reply@example.org",
		OrgName:            config.DefaultNoticeOrgName,
		WRPACProviderEmail: "provider-wrpac@example.org",
		WRPRCProviderEmail: "provider-wrprc@example.org",
	}, "", nil)
	b.SetPublicBaseURL("http://localhost:8080")
	return &Mock{builder: b, messages: make([]notify.EmailMessage, 0)}
}

// SetPublicBaseURL configures the base URL for links in e-mails.
func (m *Mock) SetPublicBaseURL(url string) { m.builder.SetPublicBaseURL(url) }

// SetLanguage sets the e-mail language.
func (m *Mock) SetLanguage(lang string) { m.builder.SetLanguage(lang) }

// Send records the message, or returns an error if FailNextCall is set.
func (m *Mock) Send(ctx context.Context, msg notify.EmailMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailNextCall {
		return fmt.Errorf("simulated smtp outage")
	}
	m.messages = append(m.messages, msg)
	return nil
}

// QueueWRPStatusChange queues the mandatory notices in OutboxMgr (through tx) or, without
// an outbox, records them.
func (m *Mock) QueueWRPStatusChange(ctx context.Context, tx notify.OutboxRepository, params notify.LegalStatusChangeParams) error {
	items := m.builder.LegalNotices(params)
	if m.OutboxMgr != nil {
		return m.OutboxMgr.EnqueueIn(ctx, tx, items...)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailNextCall {
		return fmt.Errorf("simulated smtp outage")
	}
	for _, it := range items {
		m.messages = append(m.messages, it.Message)
	}
	return nil
}

// WakeOutbox delivers the queued items at once (the mock has no worker), so that tests are deterministic.
func (m *Mock) WakeOutbox() {
	if m.OutboxMgr != nil {
		_ = m.OutboxMgr.ProcessOutbox(context.Background())
	}
}

// NotifyRequestStatus records the request progress message.
func (m *Mock) NotifyRequestStatus(ctx context.Context, req *model.RegistrationRequest, prevStatus, newStatus model.RequestStatus, comment string, recipient string) error {
	if recipient == "" {
		return nil
	}
	msg, err := m.builder.RequestStatusMessage(req, prevStatus, newStatus, comment, recipient)
	if err != nil {
		return err
	}
	m.record(msg)
	return nil
}

// NotifyCertificatesReady records the certificate issuance message.
func (m *Mock) NotifyCertificatesReady(ctx context.Context, wrp *model.WRP, recipient string) error {
	if recipient == "" {
		return nil
	}
	msg, err := m.builder.CertificatesReadyMessage(wrp, recipient)
	if err != nil {
		return err
	}
	m.record(msg)
	return nil
}

// NotifyKeyDownloaded records the key download message.
func (m *Mock) NotifyKeyDownloaded(ctx context.Context, wrp *model.WRP, format string, recipient string) error {
	if recipient == "" {
		return nil
	}
	m.record(m.builder.KeyDownloadedMessage(wrp, format, recipient))
	return nil
}

func (m *Mock) record(msg notify.EmailMessage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = append(m.messages, msg)
}

// GetOverdueAlerts returns the overdue alerts of OutboxMgr if there is one.
func (m *Mock) GetOverdueAlerts(threshold time.Duration) ([]*notify.OutboxItem, error) {
	if m.OutboxMgr != nil {
		return m.OutboxMgr.GetOverdueLegalAlerts(threshold)
	}
	return nil, nil
}

// ResendNotice is not supported by the mock: the tests of the operator action use the real notifier.
func (m *Mock) ResendNotice(ctx context.Context, tx notify.OutboxRepository, id string, orgContacts []string) (*notify.OutboxItem, []*notify.OutboxItem, []string, error) {
	return nil, nil, nil, errors.New("notifytest.Mock does not send notices again")
}

// UndeliveredNotice returns the undelivered legal notice of OutboxMgr with the identifier, or nil.
func (m *Mock) UndeliveredNotice(id string) (*notify.OutboxItem, error) {
	if m.OutboxMgr != nil {
		return m.OutboxMgr.Undelivered(id)
	}
	return nil, nil
}

// Wording returns the wording of the messages of the mock.
func (m *Mock) Wording() notify.Wording { return m.builder.Wording() }

// ProcessOutbox flushes the pending items of OutboxMgr.
func (m *Mock) ProcessOutbox(ctx context.Context) error {
	if m.OutboxMgr != nil {
		return m.OutboxMgr.ProcessOutbox(ctx)
	}
	return nil
}

// GetMessages returns a snapshot of all messages sent.
func (m *Mock) GetMessages() []notify.EmailMessage {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := make([]notify.EmailMessage, len(m.messages))
	copy(cp, m.messages)
	return cp
}

// LastMessage returns the most recent message sent, or nil.
func (m *Mock) LastMessage() *notify.EmailMessage {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.messages) == 0 {
		return nil
	}
	msg := m.messages[len(m.messages)-1]
	return &msg
}

// Reset clears the recorded messages.
func (m *Mock) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.messages = make([]notify.EmailMessage, 0)
}
