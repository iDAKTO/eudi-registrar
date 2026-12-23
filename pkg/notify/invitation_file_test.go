// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"errors"
	"testing"
	"time"

	"eudi-registrar/pkg/repository"
)

// With file storage an account invitation is saved through the repository; the worker
// takes it over into the files of the outbox and sends it, like with PostgreSQL.
func TestFileStorageInvitationIsSent(t *testing.T) {
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeSMTP(t, false)
	n := NewSMTPNotifier(smtpConfig(f, true), t.TempDir(), nil)
	n.SetAuditLog(repo)
	n.SetQueueSource(repo)
	defer n.Close()

	msg := InvitationMessage(DefaultWording(), "inv-user-1", "new.user@example.test", "operator", time.Now().UTC())
	if err := repo.SaveOutbox(msg); err != nil {
		t.Fatal(err)
	}
	if err := n.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	got := append([]string(nil), f.rcptOK...)
	f.mu.Unlock()
	if len(got) != 1 || got[0] != "new.user@example.test" {
		t.Fatalf("the invitation must be sent to the invited address, got %v", got)
	}
	if due, _ := repo.FetchDueOutbox(10); len(due) != 0 {
		t.Fatalf("the repository queue must be empty after the takeover, got %d", len(due))
	}
	// A second pass does not send it again.
	if err := n.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	again := len(f.rcptOK)
	f.mu.Unlock()
	if again != 1 {
		t.Fatalf("the invitation was sent %d times", again)
	}
}

// Sending uses the registration rule: an apostrophe in the local part is sent, an
// internationalised domain is sent in its ASCII form, an address literal is refused.
func TestSendAddressRule(t *testing.T) {
	f := newFakeSMTP(t, false)
	n := NewSMTPNotifier(smtpConfig(f, true), "", nil)
	msg := EmailMessage{To: []string{"o'brien@café.example"}, Subject: "s", TextBody: "b"}
	if err := n.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	got := append([]string(nil), f.rcptOK...)
	f.mu.Unlock()
	if len(got) != 1 || got[0] != "o'brien@xn--caf-dma.example" {
		t.Fatalf("recipients %q", got)
	}
	msg.To = []string{"a@[192.0.2.1]"}
	if err := n.Send(context.Background(), msg); !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("an address literal must be refused, got %v", err)
	}
}
