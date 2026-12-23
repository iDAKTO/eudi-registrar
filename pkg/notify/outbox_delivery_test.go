// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func statusParams(recipients []string) LegalStatusChangeParams {
	return LegalStatusChangeParams{
		WRP:           &model.WRP{Identifier: "FR-SIREN-912345678", LegalName: "Test WRP"},
		PrevStatus:    model.WRPStatusRegistered,
		NewStatus:     model.WRPStatusSuspended,
		Origin:        "Supervision",
		Reason:        "Security defect",
		HistoryIndex:  2,
		WRPRecipients: recipients,
	}
}

func smtpConfig(f *fakeSMTP, enabled bool) config.SMTPConfig {
	host, portStr, _ := net.SplitHostPort(f.ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return config.SMTPConfig{
		Enabled: enabled, Host: host, Port: port, From: "registrar@registrar.test.invalid",
		WRPACProviderEmail: "wrpac@ca-provider.internal", WRPRCProviderEmail: "wrprc@ca-provider.internal",
	}
}

// Mandatory notices are queued in the database repository, with a recorded status, and
// a disabled mail server leaves them pending: they are never reported as sent.
func TestRepositoryOutbox_DisabledSMTPLeavesMandatoryNoticesPending(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeSMTP(t, false)
	var mu sync.Mutex
	var notified []string
	n := NewSMTPNotifierWithRepository(smtpConfig(f, false), repo, func(ctx context.Context, item *OutboxItem) error {
		mu.Lock()
		defer mu.Unlock()
		notified = append(notified, item.Category)
		return nil
	})
	defer n.Close()

	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"contact@wrp.test.invalid"})); err != nil {
		t.Fatalf("NotifyWRPStatusChange: %v", err)
	}

	undelivered, _ := repo.ListUndeliveredMandatoryOutbox()
	if len(undelivered) != 3 {
		t.Fatalf("expected the 3 mandatory notices to be recorded as undelivered, got %d", len(undelivered))
	}
	for _, m := range undelivered {
		if m.Status != OutboxPending {
			t.Errorf("a disabled SMTP gateway must leave the notice PENDING, got %s", m.Status)
		}
		if m.Attempts != 0 || !strings.Contains(m.ErrorMessage, "disabled") {
			t.Errorf("no attempt is counted and the reason is recorded: attempts=%d error=%q", m.Attempts, m.ErrorMessage)
		}
		if !m.IsMandatory || m.WRPIdentifier != "FR-SIREN-912345678" || m.HistoryIndex != 2 || len(m.Recipients) == 0 {
			t.Errorf("the notice must keep its context: %+v", m)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(notified) != 0 {
		t.Fatalf("no notification timestamp may be recorded for a notice that was not sent: %v", notified)
	}
	if alerts, _ := n.GetOverdueAlerts(0); len(alerts) != 3 {
		t.Fatalf("undelivered notices must be reported as overdue, got %d", len(alerts))
	}
	if f.dataCount != 0 {
		t.Fatal("nothing may reach the mail server")
	}
}

// A mail server that fails is retried with a backoff and the attempts are recorded; once it
// works the notices are sent and the success callback records the delivery.
func TestRepositoryOutbox_RetryThenDelivery(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	down := newFakeSMTPReply(t, false, "451 try again later", "contact@wrp.test.invalid", "wrpac@ca-provider.internal", "wrprc@ca-provider.internal")

	delivered := map[string]bool{}
	var mu sync.Mutex
	n := NewSMTPNotifierWithRepository(smtpConfig(down, true), repo, func(ctx context.Context, item *OutboxItem) error {
		mu.Lock()
		defer mu.Unlock()
		delivered[item.Category] = item.SentAt != nil
		return nil
	})
	defer n.Close()

	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"contact@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	// The failed attempts are rescheduled: none is due, all are still pending.
	if due, _ := repo.FetchDueOutbox(10); len(due) != 0 {
		t.Fatalf("a rescheduled notice must not be due, got %d due", len(due))
	}
	pending, _ := repo.ListUndeliveredMandatoryOutbox()
	if len(pending) != 3 {
		t.Fatalf("expected 3 pending notices after a failed delivery, got %d", len(pending))
	}
	for _, m := range pending {
		if m.Attempts != 1 || m.ErrorMessage == "" || !m.NextAttemptAt.After(time.Now()) {
			t.Errorf("the failed attempt must be recorded with a later retry: %+v", m)
		}
	}

	// The first notifier is stopped before the items become due again: its worker still talks to
	// the failing mail server and would otherwise claim an item and postpone it.
	n.Close()

	// The mail server recovers: a fresh notifier on the same repository delivers what is pending.
	up := newFakeSMTP(t, false)
	for _, m := range pending {
		m.NextAttemptAt = time.Now().Add(-time.Second)
		if err := repo.SaveOutbox(m); err != nil {
			t.Fatal(err)
		}
	}
	n2 := NewSMTPNotifierWithRepository(smtpConfig(up, true), repo, func(ctx context.Context, item *OutboxItem) error {
		mu.Lock()
		defer mu.Unlock()
		delivered[item.Category] = item.SentAt != nil
		return nil
	})
	defer n2.Close()
	if err := n2.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The background worker of n2 may be delivering one of the items (it claimed it first).
	deadline := time.Now().Add(5 * time.Second)
	for {
		left, _ := repo.ListUndeliveredMandatoryOutbox()
		if len(left) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected every notice delivered, %d left", len(left))
		}
		time.Sleep(20 * time.Millisecond)
	}
	for time.Now().Before(deadline) {
		mu.Lock()
		both := delivered[CategoryLegalWRP] && delivered[CategoryLegalWRPACProvider] && delivered[CategoryLegalWRPRCProvider]
		mu.Unlock()
		if both {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if !delivered[CategoryLegalWRP] || !delivered[CategoryLegalWRPACProvider] || !delivered[CategoryLegalWRPRCProvider] {
		t.Fatalf("the success callback must record every delivery: %v", delivered)
	}
	up.mu.Lock()
	defer up.mu.Unlock()
	if up.dataCount != 3 {
		t.Fatalf("expected 3 messages sent, got %d", up.dataCount)
	}
}

// File storage follows the same rule: a disabled gateway never marks an item SENT.
func TestFileOutbox_DisabledSMTPNeverMarksSent(t *testing.T) {
	f := newFakeSMTP(t, false)
	n := NewSMTPNotifier(smtpConfig(f, false), t.TempDir(), nil)
	defer n.Close()
	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"contact@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	items, _ := n.outbox.LoadAllItems()
	if len(items) != 3 {
		t.Fatalf("expected 3 items, got %d", len(items))
	}
	for _, it := range items {
		if it.Status != OutboxPending || it.SentAt != nil {
			t.Errorf("item %s: status %s sentAt %v, want PENDING and no sent time", it.ID, it.Status, it.SentAt)
		}
	}
}

// A mandatory notice without any valid recipient is recorded as not sent, not as sent.
func TestOutbox_NoValidRecipientIsNotSent(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	f := newFakeSMTP(t, false)
	cfg := smtpConfig(f, true)
	n := NewSMTPNotifierWithRepository(cfg, repo, func(ctx context.Context, item *OutboxItem) error {
		if item.Category == CategoryLegalWRP {
			t.Errorf("the delivery of the WRP notice must not be recorded")
		}
		return nil
	})
	defer n.Close()
	bad := []string{"", "not-an-address", "a@b.internal, c@d.internal", "x@y.internal\r\nBcc: z@y.internal"}
	if err := queueAndDeliver(n, context.Background(), statusParams(bad)); err != nil {
		t.Fatal(err)
	}
	var wrpItem *model.OutboxMessage
	all, _ := repo.ListUndeliveredMandatoryOutbox()
	for _, m := range all {
		if m.Category == CategoryLegalWRP {
			wrpItem = m
		}
	}
	if wrpItem == nil || wrpItem.Status != OutboxNotSent || !strings.Contains(wrpItem.ErrorMessage, "no valid recipient") {
		t.Fatalf("the WRP notice must be NOT_SENT, got %+v", wrpItem)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rcptOK) != 2 { // the two providers only
		t.Fatalf("only the provider addresses may be used, got %v", f.rcptOK)
	}
}

// A recipient that carries a line break or a second address never reaches the SMTP dialogue.
func TestSend_InvalidRecipientsAreRefused(t *testing.T) {
	f := newFakeSMTP(t, false)
	n := NewSMTPNotifier(smtpConfig(f, true), "", nil)
	for _, rcpt := range []string{
		"victim@x.test.invalid\r\nRCPT TO:<other@x.test.invalid>",
		"victim@x.test.invalid\nBcc: other@x.test.invalid",
		"a@x.test.invalid, b@x.test.invalid",
		"Name <a@x.test.invalid>",
		"",
	} {
		err := n.Send(context.Background(), EmailMessage{To: []string{rcpt}, Subject: "s", TextBody: "t", HTMLBody: "t"})
		if !errors.Is(err, ErrNoRecipient) {
			t.Errorf("recipient %q: expected ErrNoRecipient, got %v", rcpt, err)
		}
	}
	// One valid address among invalid ones is used alone.
	err := n.Send(context.Background(), EmailMessage{To: []string{"bad address@x.test.invalid", "ok@x.test.invalid"}, Subject: "s", TextBody: "t", HTMLBody: "t"})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rcptOK) != 1 || f.rcptOK[0] != "ok@x.test.invalid" || f.dataCount != 1 {
		t.Fatalf("accepted=%v data=%d", f.rcptOK, f.dataCount)
	}
}

// The default provider recipients are no longer built in: an empty setting is skipped.
func TestNotifyWRPStatusChange_NoPlaceholderProviderFallback(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	f := newFakeSMTP(t, false)
	cfg := smtpConfig(f, false)
	cfg.WRPACProviderEmail, cfg.WRPRCProviderEmail = "", ""
	n := NewSMTPNotifierWithRepository(cfg, repo, nil)
	defer n.Close()
	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"contact@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	all, _ := repo.ListUndeliveredMandatoryOutbox()
	for _, m := range all {
		for _, r := range m.Recipients {
			if strings.Contains(r, "example.org") {
				t.Errorf("a placeholder recipient was added: %v", m.Recipients)
			}
		}
		if (m.Category == CategoryLegalWRPACProvider || m.Category == CategoryLegalWRPRCProvider) && (m.Status != OutboxNotSent || len(m.Recipients) != 0) {
			t.Errorf("provider notice without configured address must be NOT_SENT: %+v", m)
		}
	}
}

// Stop can be called twice and ends the worker.
func TestOutboxManager_StopIsIdempotent(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	n := NewSMTPNotifierWithRepository(config.SMTPConfig{From: "r@registrar.test.invalid"}, repo, nil)
	n.Close()
	n.Close()
}

// After an operator sent a refused provider notice again, the new notice that the mail server
// accepts completes the notification of the providers: the replaced row no longer counts as
// undelivered, so the date can be recorded.
func TestProvidersNotifiedAfterSendAgain(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	f := newFakeSMTP(t, false, "wrprc@ca-provider.internal")
	n := NewSMTPNotifierWithRepository(smtpConfig(f, true), repo, nil)
	defer n.Close()
	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"contact@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	var sentProvider, refused *OutboxItem
	undelivered, _ := repo.ListUndeliveredMandatoryOutbox()
	sent, _ := repo.ListSentMandatoryOutbox()
	var items []*OutboxItem
	for _, m := range append(undelivered, sent...) {
		items = append(items, fromOutboxMessage(m))
	}
	for _, it := range items {
		switch {
		case it.Category == CategoryLegalWRPACProvider && it.Status == OutboxSent:
			sentProvider = it
		case it.Category == CategoryLegalWRPRCProvider && it.Status == OutboxRefused:
			refused = it
		}
	}
	if sentProvider == nil || refused == nil {
		t.Fatalf("expected one accepted and one refused provider notice: %+v", items)
	}
	if all, err := n.ProvidersNotified(sentProvider); err != nil || all {
		t.Fatalf("with a refused notice the providers are not notified: %v %v", all, err)
	}

	// The operator corrects the provider address and sends the notice again.
	f2 := newFakeSMTP(t, false)
	n2 := NewSMTPNotifierWithRepository(smtpConfig(f2, true), repo, nil)
	defer n2.Close()
	_, queued, _, err := n2.ResendNotice(context.Background(), repo, refused.ID, nil)
	if err != nil || len(queued) != 1 {
		t.Fatalf("resend: %v %v", err, queued)
	}
	if err := repository.RecordAudit(repo, &model.AuditEntry{
		Timestamp: time.Now().UTC(), Actor: "operator", Action: AuditNoticeResent,
		TargetType: AuditTargetNotice, TargetID: refused.ID, Result: "success",
	}); err != nil {
		t.Fatal(err)
	}
	if err := n2.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	done, _ := n2.outbox.store.mandatoryOf(refused.WRPIdentifier)
	for _, it := range done {
		if it.ID == queued[0].ID && it.Status != OutboxSent {
			t.Fatalf("the new notice was not sent: %+v", it)
		}
	}
	if all, err := n2.ProvidersNotified(queued[0]); err != nil || !all {
		t.Fatalf("after the new notice was accepted the providers are notified: %v %v", all, err)
	}
}
