// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"fmt"
	"sync"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
)

// recorder is the test double of the tests of this package: a Sender that records the
// messages it is given (or fails while FailNextCall is set), with the entry points
// that build the messages the way the notifier does. The tests of other packages use
// notifytest.Mock.
type recorder struct {
	mu           sync.Mutex
	messages     []EmailMessage
	builder      *SMTPNotifier
	FailNextCall bool
	OutboxMgr    *OutboxManager
}

func newRecorder() *recorder {
	b := newSMTPNotifier(config.SMTPConfig{
		From:               "no-reply@example.org",
		OrgName:            config.DefaultNoticeOrgName,
		WRPACProviderEmail: "provider-wrpac@example.org",
		WRPRCProviderEmail: "provider-wrprc@example.org",
	})
	b.SetPublicBaseURL("http://localhost:8080")
	return &recorder{builder: b}
}

func (r *recorder) SetLanguage(lang string) { r.builder.SetLanguage(lang) }

func (r *recorder) Send(ctx context.Context, msg EmailMessage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.FailNextCall {
		return fmt.Errorf("simulated smtp outage")
	}
	r.messages = append(r.messages, msg)
	return nil
}

// NotifyWRPStatusChange queues the notices of a status change in OutboxMgr (or records
// them without one) and delivers them.
func (r *recorder) NotifyWRPStatusChange(ctx context.Context, params LegalStatusChangeParams) error {
	items := r.builder.LegalNotices(params)
	if r.OutboxMgr == nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.FailNextCall {
			return fmt.Errorf("simulated smtp outage")
		}
		for _, it := range items {
			r.messages = append(r.messages, it.Message)
		}
		return nil
	}
	if err := r.OutboxMgr.EnqueueIn(ctx, nil, items...); err != nil {
		return err
	}
	return r.OutboxMgr.ProcessOutbox(ctx)
}

func (r *recorder) NotifyRequestStatus(ctx context.Context, req *model.RegistrationRequest, prev, next model.RequestStatus, comment, recipient string) error {
	msg, err := r.builder.RequestStatusMessage(req, prev, next, comment, recipient)
	if err != nil {
		return err
	}
	r.record(msg)
	return nil
}

func (r *recorder) NotifyCertificatesReady(ctx context.Context, wrp *model.WRP, recipient string) error {
	msg, err := r.builder.CertificatesReadyMessage(wrp, recipient)
	if err != nil {
		return err
	}
	r.record(msg)
	return nil
}

func (r *recorder) NotifyKeyDownloaded(ctx context.Context, wrp *model.WRP, format, recipient string) error {
	r.record(r.builder.KeyDownloadedMessage(wrp, format, recipient))
	return nil
}

func (r *recorder) record(msg EmailMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.messages = append(r.messages, msg)
}

func (r *recorder) GetMessages() []EmailMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]EmailMessage(nil), r.messages...)
}

// queueAndDeliver queues the notices of a status change in the outbox of n and runs
// one delivery pass, like the request (which queues) followed by the worker.
func queueAndDeliver(n *SMTPNotifier, ctx context.Context, params LegalStatusChangeParams) error {
	if err := n.QueueWRPStatusChange(ctx, nil, params); err != nil {
		return err
	}
	return n.ProcessOutbox(ctx)
}
