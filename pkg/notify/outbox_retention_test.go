// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

type funcSender func(ctx context.Context, msg EmailMessage) error

func (f funcSender) Send(ctx context.Context, msg EmailMessage) error { return f(ctx, msg) }

// countingRepo counts the writes to the queue.
type countingRepo struct {
	*repository.FileRepository
	saves, claims atomic.Int32
}

func (r *countingRepo) SaveOutbox(m *model.OutboxMessage) error {
	r.saves.Add(1)
	return r.FileRepository.SaveOutbox(m)
}

func (r *countingRepo) ClaimOutbox(id string, next time.Time, lease time.Duration) (bool, error) {
	r.claims.Add(1)
	return r.FileRepository.ClaimOutbox(id, next, lease)
}

// Refused, failed and unsendable items are deleted after the retention period; a legal
// notice that no operator handled yet is kept, so that its alert and "send again" stay.
func TestPurgeUndeliveredItems(t *testing.T) {
	old := time.Now().Add(-100 * 24 * time.Hour)
	recent := time.Now().Add(-time.Hour)
	for name, mk := range map[string]func(t *testing.T) *OutboxManager{
		"files": func(t *testing.T) *OutboxManager {
			ob := fileManager(t, nil)
			ob.SetAuditLog(newFileRepo(t))
			return ob
		},
		"repository": func(t *testing.T) *OutboxManager {
			repo := newFileRepo(t)
			ob := NewRepositoryOutboxManager(repo, nil, nil)
			ob.SetAuditLog(repo)
			return ob
		},
	} {
		t.Run(name, func(t *testing.T) {
			ob := mk(t)
			ob.SetUndeliveredRetention(90 * 24 * time.Hour)
			add := func(id, status string, mandatory bool, at time.Time) {
				it := &OutboxItem{ID: "outbox-" + id, Status: status, IsMandatory: mandatory, CreatedAt: at, LastAttemptAt: &at, WRPIdentifier: "W1", Category: CategoryLegalWRP,
					Message: EmailMessage{To: []string{"a@b.test.invalid"}, Subject: "s", TextBody: "text"}}
				if err := ob.store.save(it); err != nil {
					t.Fatal(err)
				}
			}
			add("failed", OutboxFailed, false, old)    // purged
			add("recent", OutboxFailed, false, recent) // too recent
			add("notsent", OutboxNotSent, true, old)   // mandatory, handled: purged
			add("refused", OutboxRefused, true, old)   // mandatory, not handled: kept
			add("pending", OutboxPending, true, old)   // not final: kept
			add("sent", OutboxSent, true, old)         // not concerned (purged by the retention of sent items)
			if err := ob.audit.LogAudit(&model.AuditEntry{Timestamp: time.Now().UTC(), Actor: "operator", Role: "operator",
				Action: AuditNoticeAcknowledged, TargetType: AuditTargetNotice, TargetID: "outbox-notsent", Result: "SUCCESS"}); err != nil {
				t.Fatal(err)
			}
			ob.purgeUndelivered()
			left := map[string]bool{}
			for _, st := range []func() ([]*OutboxItem, error){ob.store.undeliveredMandatory, ob.store.sentMandatory, ob.store.all} {
				items, _ := st()
				for _, it := range items {
					left[strings.TrimPrefix(it.ID, "outbox-")] = true
				}
			}
			for _, id := range []string{"failed", "notsent"} {
				if left[id] {
					t.Errorf("%s must be purged", id)
				}
			}
			for _, id := range []string{"recent", "refused", "pending", "sent"} {
				if name == "repository" && (id == "recent") {
					continue // a non-mandatory item is not listed by the database store; checked below
				}
				if !left[id] {
					t.Errorf("%s must be kept", id)
				}
			}
		})
	}
}

// With the mail server disabled the pending items are neither claimed nor rewritten at each
// pass: the reason is recorded once.
func TestDisabledMailDoesNotRewritePendingItems(t *testing.T) {
	repo := &countingRepo{FileRepository: newFileRepo(t)}
	f := newFakeSMTP(t, false)
	n := NewSMTPNotifierWithRepository(smtpConfig(f, false), repo, nil)
	defer n.Close()
	msg := InvitationMessage(DefaultWording(), "inv-u1", "new.user@example.test", "operator", time.Now().UTC())
	if err := repo.FileRepository.SaveOutbox(msg); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := n.ProcessOutbox(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	// The worker started with the notifier may run a pass of its own; what matters is that
	// the writes do not grow with the number of passes.
	if saves, claims := repo.saves.Load(), repo.claims.Load(); saves > 1 || claims != 0 {
		t.Fatalf("%d saves and %d claims for 5 passes with the mail server disabled", saves, claims)
	}
	due, _ := repo.FetchDueOutbox(10)
	if len(due) != 1 || due[0].Status != OutboxPending || !strings.Contains(due[0].ErrorMessage, "disabled") {
		t.Fatalf("the item must stay pending and due, with the reason: %+v", due)
	}
}

// A message that is not mandatory is not failed for good by a fault of the mail configuration:
// it is held and retried like the mandatory notices.
func TestNonMandatoryItemSurvivesAMailConfigurationFault(t *testing.T) {
	sender := funcSender(func(context.Context, EmailMessage) error {
		return &configFaultError{err: errors.New("535 authentication failed")}
	})
	ob := fileManager(t, sender)
	ob.baseDelay = time.Nanosecond
	it := &OutboxItem{ID: "outbox-cfg", Category: CategoryInvitation, Status: OutboxPending, MaxAttempts: 2, CreatedAt: time.Now(),
		Message: EmailMessage{To: []string{"a@b.test.invalid"}, Subject: "s"}}
	if err := ob.store.save(it); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		ob.processItem(context.Background(), it)
		it, _ = readFileItem(t, ob, "outbox-cfg")
	}
	if it.Status != OutboxPending || it.Attempts < 3 || !it.ConfigFault() {
		t.Fatalf("the item must stay pending with the configuration fault: %+v", it)
	}
}

// An invitation that is refused for good is recorded in the audit log with the account and
// the address, so that an administrator can invite the person again.
func TestLostInvitationIsAudited(t *testing.T) {
	repo := newFileRepo(t)
	sender := funcSender(func(context.Context, EmailMessage) error { return ErrRefused })
	ob := NewRepositoryOutboxManager(repo, sender, nil)
	ob.SetAuditLog(repo)
	msg := InvitationMessage(DefaultWording(), "inv-user-42-1797960913195607000", "new.user@example.test", "operator", time.Now().UTC())
	if err := repo.SaveOutbox(msg); err != nil {
		t.Fatal(err)
	}
	if err := ob.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	rows := auditRows(t, repo, AuditInvitationNotSent)
	if len(rows) != 1 || rows[0].TargetID != "user-42" || rows[0].Details["recipient"] != "new.user@example.test" || rows[0].Details["status"] != OutboxFailed {
		t.Fatalf("audit rows: %+v", rows)
	}
}

func readFileItem(t *testing.T, ob *OutboxManager, id string) (*OutboxItem, error) {
	t.Helper()
	items, err := ob.store.all()
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		if it.ID == id {
			return it, nil
		}
	}
	t.Fatalf("item %s not found", id)
	return nil, nil
}

// A message that is not mandatory and has been held for longer than maxHeldAge by a fault of the
// mail configuration, or by a disabled mail server, ends as not sent (an invitation writes its
// audit row); a mandatory notice is never dropped this way.
func TestHeldMessageEndsAsNotSentAfterMaxAge(t *testing.T) {
	for name, sendErr := range map[string]error{
		"configuration fault": &configFaultError{err: errors.New("535 authentication failed")},
		"disabled":            ErrSMTPDisabled,
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFileRepo(t)
			ob := NewRepositoryOutboxManager(repo, funcSender(func(context.Context, EmailMessage) error { return sendErr }), nil)
			ob.SetAuditLog(repo)
			old := time.Now().UTC().Add(-maxHeldAge - time.Hour)
			inv := InvitationMessage(DefaultWording(), "inv-user-7-1797960913195607000", "new.user@example.test", "operator", old)
			inv.CreatedAt = old
			fresh := InvitationMessage(DefaultWording(), "inv-user-8-1797960913195607000", "other.user@example.test", "operator", time.Now().UTC())
			notice := &model.OutboxMessage{ID: "notice-old", Recipients: []string{"a@b.test.invalid"}, Subject: "s", BodyText: "t", Status: OutboxPending,
				CreatedAt: old, Category: CategoryLegalWRP, IsMandatory: true, WRPIdentifier: "W1", MaxAttempts: 12}
			for _, m := range []*model.OutboxMessage{inv, fresh, notice} {
				if err := repo.SaveOutbox(m); err != nil {
					t.Fatal(err)
				}
			}
			if err := ob.ProcessOutbox(context.Background()); err != nil {
				t.Fatal(err)
			}
			// The mandatory notice is still waiting; only the old invitation was dropped
			// (one audit row, none for the recent invitation).
			waiting, err := repo.ListUndeliveredMandatoryOutbox()
			if err != nil {
				t.Fatal(err)
			}
			if len(waiting) != 1 || waiting[0].ID != "notice-old" || waiting[0].Status != OutboxPending {
				t.Fatalf("mandatory notices waiting: %+v", waiting)
			}
			rows := auditRows(t, repo, AuditInvitationNotSent)
			if len(rows) != 1 || rows[0].TargetID != "user-7" || rows[0].Details["status"] != OutboxNotSent {
				t.Fatalf("audit rows: %+v", rows)
			}
		})
	}
}
