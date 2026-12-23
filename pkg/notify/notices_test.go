// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

func newFileRepo(t *testing.T) *repository.FileRepository {
	t.Helper()
	repo, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

func auditRows(t *testing.T, repo repository.Repository, action string) []*model.AuditEntry {
	t.Helper()
	rows, err := repo.ListAudit(repository.AuditFilter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// Every legal notice that the mail server accepted, refused for good, or that had no
// valid recipient is recorded in the audit log, with the organisation, the category of
// recipient, the address, the message identifier, the time and the state, and never
// the text of the message. The audit log outlives the purge of the queue.
func TestAudit_LegalNoticeAcceptedRefusedAndUnsendable(t *testing.T) {
	repo := newFileRepo(t)
	f := newFakeSMTP(t, false, "bad@wrp.test.invalid")
	n := NewSMTPNotifierWithRepository(smtpConfig(f, true), repo, nil)
	defer n.Close()

	params := statusParams([]string{"good@wrp.test.invalid", "bad@wrp.test.invalid", "jörg@wrp.test.invalid"})
	if err := queueAndDeliver(n, context.Background(), params); err != nil {
		t.Fatal(err)
	}

	sent := auditRows(t, repo, AuditNoticeSent)
	if len(sent) != 3 { // the accepted contact and the two providers
		t.Fatalf("%d sent rows, want 3: %+v", len(sent), sent)
	}
	refused := auditRows(t, repo, AuditNoticeRefused)
	unsendable := auditRows(t, repo, AuditNoticeNotSent)
	if len(refused) != 1 || len(unsendable) != 1 {
		t.Fatalf("%d refused rows and %d not-sent rows, want 1 and 1", len(refused), len(unsendable))
	}

	byRecipient := map[string]*model.AuditEntry{}
	for _, row := range append(append(sent, refused...), unsendable...) {
		byRecipient[row.Details["recipient"]] = row
		if row.TargetType != "WRP" || row.TargetID != "FR-SIREN-912345678" || row.Actor != "system" {
			t.Errorf("target or actor of %+v", row)
		}
		for key, value := range row.Details {
			if strings.Contains(value, "Security defect") || strings.Contains(value, "Test WRP") {
				t.Errorf("the audit row carries the text of the message (%s=%q)", key, value)
			}
		}
		if _, err := time.Parse(time.RFC3339, row.Details["at"]); err != nil {
			t.Errorf("time of the row: %v", err)
		}
		if row.Details["organisation"] != "FR-SIREN-912345678" || row.Details["category"] == "" || row.Details["notice_id"] == "" {
			t.Errorf("missing detail in %+v", row.Details)
		}
	}
	good := byRecipient["good@wrp.test.invalid"]
	if good == nil || good.Details["status"] != OutboxSent || good.Details["category"] != CategoryLegalWRP || good.Result != "SUCCESS" {
		t.Fatalf("row of the accepted contact: %+v", good)
	}
	if !regexp.MustCompile(`^<outbox-[0-9a-f-]+@registrar\.test\.invalid>$`).MatchString(good.Details["message_id"]) {
		t.Errorf("message identifier %q", good.Details["message_id"])
	}
	// The identifier of the row is the Message-ID the server received.
	f.mu.Lock()
	found := false
	for _, body := range f.bodies {
		if strings.Contains(body, "Message-ID: "+good.Details["message_id"]) {
			found = true
		}
	}
	f.mu.Unlock()
	if !found {
		t.Errorf("no message received with the Message-ID %s", good.Details["message_id"])
	}
	if bad := byRecipient["bad@wrp.test.invalid"]; bad == nil || bad.Details["status"] != OutboxRefused || bad.Result != "FAILURE" || !strings.Contains(bad.Details["error"], "550") {
		t.Errorf("row of the refused contact: %+v", bad)
	}
	if bad := byRecipient["jörg@wrp.test.invalid"]; bad == nil || bad.Details["status"] != OutboxNotSent {
		t.Errorf("row of the unsendable contact: %+v", bad)
	}
	if byRecipient["wrpac@ca-provider.internal"] == nil || byRecipient["wrprc@ca-provider.internal"] == nil {
		t.Errorf("the notices to the providers are not recorded")
	}

	// A message that is not a legal notice leaves no audit row.
	if err := n.NotifyKeyDownloaded(context.Background(), &model.WRP{Identifier: "W", LegalName: "W"}, "p12", "someone@wrp.test.invalid"); err != nil {
		t.Fatal(err)
	}
	if err := n.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := len(auditRows(t, repo, AuditNoticeSent)); got != 3 {
		t.Errorf("a comfort message wrote an audit row (%d sent rows)", got)
	}
}

// With file storage the manager writes the audit rows to the audit log it was given.
func TestAudit_FileStorageNoticesAreRecorded(t *testing.T) {
	repo := newFileRepo(t)
	f := newFakeSMTP(t, false)
	n := NewSMTPNotifier(smtpConfig(f, true), t.TempDir(), nil)
	n.SetAuditLog(repo)
	defer n.Close()
	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"a@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	if got := len(auditRows(t, repo, AuditNoticeSent)); got != 3 {
		t.Fatalf("%d audit rows, want 3", got)
	}
}

// failingSentRepo cannot save a message as SENT.
type failingSentRepo struct{ *repository.FileRepository }

func (r failingSentRepo) SaveOutbox(m *model.OutboxMessage) error {
	if m.Status == OutboxSent {
		return errors.New("disk full")
	}
	return r.FileRepository.SaveOutbox(m)
}

func (r failingSentRepo) WithTx(ctx context.Context, fn func(repository.Repository) error) error {
	return fn(r)
}

// The success callback runs only when the SENT state was saved: otherwise the date
// would be recorded for a notice the queue still shows as pending, and that is sent
// again once its lease ends.
func TestCallback_RunsOnlyWhenTheSentStateWasSaved(t *testing.T) {
	for _, tc := range []struct {
		name      string
		repo      func(*repository.FileRepository) OutboxRepository
		wantCalls int32
	}{
		{"saved", func(r *repository.FileRepository) OutboxRepository { return r }, 3},
		{"not saved", func(r *repository.FileRepository) OutboxRepository { return failingSentRepo{r} }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFileRepo(t)
			var calls atomic.Int32
			f := newFakeSMTP(t, false)
			n := NewSMTPNotifierWithRepository(smtpConfig(f, true), tc.repo(repo), func(context.Context, *OutboxItem) error {
				calls.Add(1)
				return nil
			})
			defer n.Close()
			if err := queueAndDeliver(n, context.Background(), statusParams([]string{"a@wrp.test.invalid"})); err != nil {
				t.Fatal(err)
			}
			if got := calls.Load(); got != tc.wantCalls {
				t.Fatalf("callback ran %d times, want %d", got, tc.wantCalls)
			}
			if tc.wantCalls == 0 {
				if len(auditRows(t, repo, AuditNoticeSent)) != 0 {
					t.Errorf("an audit row says the notice was sent although its state was not saved")
				}
			}
		})
	}
}

// A sent legal notice whose date is missing in the history (a crash between the saved
// state and the callback) is repaired: the callback runs again for the sent notices,
// at start-up and in the periodic pass.
func TestRepair_SentNoticesGetTheirDateAgain(t *testing.T) {
	var mu sync.Mutex
	var repaired []string
	ob := fileManager(t, senderFunc(func(context.Context, EmailMessage) error { return nil }))
	ob.onSuccess = func(_ context.Context, item *OutboxItem) error {
		mu.Lock()
		defer mu.Unlock()
		repaired = append(repaired, item.ID)
		return nil
	}
	now := time.Now().UTC()
	legal := pendingItem(CategoryLegalWRP)
	legal.ID, legal.Status, legal.SentAt = "outbox-legal-sent", OutboxSent, &now
	comfort := &OutboxItem{ID: "outbox-comfort-sent", Category: CategoryKeyDownloaded, Status: OutboxSent, SentAt: &now, Message: EmailMessage{To: []string{"a@b.test.invalid"}}}
	pending := pendingItem(CategoryLegalWRP)
	pending.ID = "outbox-legal-pending"
	for _, it := range []*OutboxItem{legal, comfort, pending} {
		if err := ob.store.save(it); err != nil {
			t.Fatal(err)
		}
	}

	ob.StartWorker(context.Background(), time.Hour)
	defer ob.Stop()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := append([]string(nil), repaired...)
		mu.Unlock()
		if len(got) > 0 {
			if len(got) != 1 || got[0] != "outbox-legal-sent" {
				t.Fatalf("repaired %v, want only the sent legal notice", got)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the first pass of the worker did not repair the sent notice")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The time of the acceptance is the time after the send, not the time before it.
func TestSentAt_IsTakenAfterTheSend(t *testing.T) {
	ob := fileManager(t, senderFunc(func(context.Context, EmailMessage) error {
		time.Sleep(150 * time.Millisecond)
		return nil
	}))
	start := time.Now()
	item := pendingItem(CategoryLegalWRP)
	if err := ob.Enqueue(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	if err := ob.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	items, _ := ob.store.sentMandatory()
	if len(items) != 1 || items[0].SentAt == nil {
		t.Fatalf("items: %+v", items)
	}
	if items[0].SentAt.Sub(start) < 150*time.Millisecond {
		t.Errorf("SentAt %s is before the end of the send (%s after the start)", items[0].SentAt, items[0].SentAt.Sub(start))
	}
	if items[0].LastAttemptAt == nil || !items[0].LastAttemptAt.Before(*items[0].SentAt) {
		t.Errorf("the attempt starts before the acceptance: %v / %v", items[0].LastAttemptAt, items[0].SentAt)
	}
}

// A backlog of other messages never delays a legal notice: the mandatory ones are read
// and delivered first, whichever is older.
func TestProcessOutbox_MandatoryNoticesFirst(t *testing.T) {
	var mu sync.Mutex
	var order []string
	ob := fileManager(t, senderFunc(func(_ context.Context, msg EmailMessage) error {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, msg.Subject)
		return nil
	}))
	old := time.Now().Add(-time.Hour)
	for i, subject := range []string{"comfort-1", "comfort-2"} {
		it := &OutboxItem{ID: "outbox-c" + strconv.Itoa(i), Category: CategoryRequestStatus, CreatedAt: old, NextAttemptAt: old, Message: EmailMessage{To: []string{"a@b.test.invalid"}, Subject: subject}}
		if err := ob.Enqueue(context.Background(), it); err != nil {
			t.Fatal(err)
		}
	}
	legal := pendingItem(CategoryLegalWRP)
	legal.Message.Subject = "legal"
	legal.NextAttemptAt = time.Now().Add(-time.Minute)
	if err := ob.Enqueue(context.Background(), legal); err != nil {
		t.Fatal(err)
	}
	if err := ob.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(order) != 3 || order[0] != "legal" {
		t.Fatalf("delivery order %v: the legal notice must come first", order)
	}
}

func notice(id, category, status string, created time.Time, to ...string) *OutboxItem {
	return &OutboxItem{ID: id, Category: category, IsMandatory: true, WRPIdentifier: "W1", HistoryIndex: 0, Status: status, CreatedAt: created,
		Message: EmailMessage{To: to, Subject: "s"}}
}

func alertIDs(t *testing.T, ob *OutboxManager) map[string]bool {
	t.Helper()
	items, err := ob.GetOverdueLegalAlerts(20 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, it := range items {
		ids[it.ID] = true
	}
	return ids
}

// A notice that was refused, that has no usable address or that failed is reported at
// once; a pending one only after the threshold, unless a fault of the mail
// configuration holds it back.
func TestAlerts_FinalStatesAtOnceAndPendingAfterTheThreshold(t *testing.T) {
	ob := fileManager(t, senderFunc(func(context.Context, EmailMessage) error { return nil }))
	now := time.Now()
	faulty := notice("outbox-fault", CategoryLegalWRPACProvider, OutboxPending, now, "p@b.test.invalid")
	faulty.LastError = configFaultPrefix + "535 bad credentials"
	for _, it := range []*OutboxItem{
		notice("outbox-refused", CategoryLegalWRPACProvider, OutboxRefused, now, "a@b.test.invalid"),
		notice("outbox-notsent", CategoryLegalWRPRCProvider, OutboxNotSent, now),
		notice("outbox-failed", CategoryLegalWRPRCProvider, OutboxFailed, now, "a@b.test.invalid"),
		notice("outbox-young", CategoryLegalWRPACProvider, OutboxPending, now, "a@b.test.invalid"),
		notice("outbox-old", CategoryLegalWRPACProvider, OutboxPending, now.Add(-21*time.Hour), "a@b.test.invalid"),
		notice("outbox-sent", CategoryLegalWRPACProvider, OutboxSent, now.Add(-48*time.Hour), "a@b.test.invalid"),
		faulty,
	} {
		if err := ob.store.save(it); err != nil {
			t.Fatal(err)
		}
	}
	got := alertIDs(t, ob)
	for _, id := range []string{"outbox-refused", "outbox-notsent", "outbox-failed", "outbox-old", "outbox-fault"} {
		if !got[id] {
			t.Errorf("%s must be reported", id)
		}
	}
	for _, id := range []string{"outbox-young", "outbox-sent"} {
		if got[id] {
			t.Errorf("%s must not be reported", id)
		}
	}
}

// A refused contact of an organisation is not reported when another contact of the same
// organisation accepted the same notice; a refused provider notice, another notice and
// another organisation still are.
func TestAlerts_OrganisationReachedThroughAnotherContact(t *testing.T) {
	ob := fileManager(t, senderFunc(func(context.Context, EmailMessage) error { return nil }))
	now := time.Now()
	other := notice("outbox-other-org", CategoryLegalWRP, OutboxRefused, now, "x@b.test.invalid")
	other.WRPIdentifier = "W2"
	otherDecision := notice("outbox-other-decision", CategoryLegalWRP, OutboxRefused, now, "x@b.test.invalid")
	otherDecision.HistoryIndex = 1
	for _, it := range []*OutboxItem{
		notice("outbox-accepted", CategoryLegalWRP, OutboxSent, now, "a@b.test.invalid"),
		notice("outbox-typo", CategoryLegalWRP, OutboxRefused, now, "typo@b.test.invalid"),
		notice("outbox-provider", CategoryLegalWRPACProvider, OutboxRefused, now, "p@b.test.invalid"),
		other, otherDecision,
	} {
		if err := ob.store.save(it); err != nil {
			t.Fatal(err)
		}
	}
	got := alertIDs(t, ob)
	if got["outbox-typo"] {
		t.Error("a refused contact is reported although another contact accepted the notice")
	}
	for _, id := range []string{"outbox-provider", "outbox-other-org", "outbox-other-decision"} {
		if !got[id] {
			t.Errorf("%s must still be reported", id)
		}
	}
}

// A read error is returned, never dropped (the page then says the alerts could not be
// read), whether it comes from the queue or from the audit log.
func TestAlerts_ReadErrorsAreReturned(t *testing.T) {
	dir := t.TempDir()
	ob, err := NewOutboxManager(dir, senderFunc(func(context.Context, EmailMessage) error { return nil }), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := ob.GetOverdueLegalAlerts(time.Hour); err == nil {
		t.Error("the error of reading the queue was dropped")
	}

	ob = fileManager(t, senderFunc(func(context.Context, EmailMessage) error { return nil }))
	_ = ob.store.save(notice("outbox-refused", CategoryLegalWRPACProvider, OutboxRefused, time.Now(), "a@b.test.invalid"))
	ob.SetAuditLog(brokenAudit{})
	if _, err := ob.GetOverdueLegalAlerts(time.Hour); err == nil {
		t.Error("the error of reading the audit log was dropped")
	}
}

type brokenAudit struct{}

func (brokenAudit) LogAudit(*model.AuditEntry) error { return errors.New("audit unavailable") }
func (brokenAudit) ListAudit(repository.AuditFilter) ([]*model.AuditEntry, error) {
	return nil, errors.New("audit unavailable")
}

// A notice an operator acknowledged or sent again is no longer reported; it stays
// recorded as undelivered.
func TestAlerts_AcknowledgedAndResentNoticesAreHidden(t *testing.T) {
	repo := newFileRepo(t)
	ob := fileManager(t, senderFunc(func(context.Context, EmailMessage) error { return nil }))
	ob.SetAuditLog(repo)
	now := time.Now()
	for _, id := range []string{"outbox-acked", "outbox-resent", "outbox-open"} {
		if err := ob.store.save(notice(id, CategoryLegalWRPACProvider, OutboxRefused, now, "a@b.test.invalid")); err != nil {
			t.Fatal(err)
		}
	}
	for id, action := range map[string]string{"outbox-acked": AuditNoticeAcknowledged, "outbox-resent": AuditNoticeResent} {
		if err := repo.LogAudit(&model.AuditEntry{Actor: "oscar", Role: "operator", Action: action, TargetType: AuditTargetNotice, TargetID: id}); err != nil {
			t.Fatal(err)
		}
	}
	got := alertIDs(t, ob)
	if got["outbox-acked"] || got["outbox-resent"] || !got["outbox-open"] {
		t.Fatalf("alerts %v", got)
	}
	undelivered, _ := ob.store.undeliveredMandatory()
	if len(undelivered) != 3 {
		t.Errorf("the acknowledged notices must stay recorded as undelivered, %d listed", len(undelivered))
	}
}

// A permanent answer to the greeting, to the authentication or to MAIL FROM is a fault of
// the mail configuration: it is not a refusal of the message (the notice is not final),
// and a temporary answer is neither.
func TestSend_PermanentAnswersToGreetingAuthAndMailFromAreConfigurationFaults(t *testing.T) {
	msg := EmailMessage{To: []string{"a@wrp.test.invalid"}, Subject: "s", TextBody: "t", IsMandatory: true}
	for _, tc := range []struct {
		name  string
		setup func(f *fakeSMTP, cfg *config.SMTPConfig)
		fault bool
	}{
		{"greeting 554", func(f *fakeSMTP, _ *config.SMTPConfig) { f.greeting = "554 no SMTP service here" }, true},
		{"EHLO and HELO 5xx", func(f *fakeSMTP, _ *config.SMTPConfig) {
			f.set("EHLO", "550 access denied")
			f.set("HELO", "550 access denied")
		}, true},
		{"auth 535", func(f *fakeSMTP, c *config.SMTPConfig) {
			f.set("AUTH", "535 5.7.8 bad credentials")
			c.User, c.Pass = "u", "p"
		}, true},
		{"mail from 553", func(f *fakeSMTP, _ *config.SMTPConfig) { f.set("MAIL FROM", "553 sender not allowed") }, true},
		{"mail from 451", func(f *fakeSMTP, _ *config.SMTPConfig) { f.set("MAIL FROM", "451 try later") }, false},
		{"auth 454", func(f *fakeSMTP, c *config.SMTPConfig) {
			f.set("AUTH", "454 temporary failure")
			c.User, c.Pass = "u", "p"
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeSMTP(t, false)
			cfg := smtpConfig(f, true)
			tc.setup(f, &cfg)
			err := newSMTPNotifier(cfg).Send(context.Background(), msg)
			if err == nil {
				t.Fatal("the send must fail")
			}
			if got := errors.Is(err, ErrMailConfiguration); got != tc.fault {
				t.Errorf("configuration fault = %v, want %v (%v)", got, tc.fault, err)
			}
			if errors.Is(err, ErrRefused) {
				t.Errorf("a configuration fault is not a refusal of the message: %v", err)
			}
		})
	}
}

// A configuration fault keeps the notice pending, retried with the backoff, logged as an
// error, and shown by the alert at once.
func TestOutbox_ConfigurationFaultIsRetriedAndAlertedAtOnce(t *testing.T) {
	f := newFakeSMTP(t, false)
	f.set("MAIL FROM", "553 sender not allowed")
	repo := newFileRepo(t)
	n := NewSMTPNotifierWithRepository(smtpConfig(f, true), repo, nil)
	defer n.Close()
	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"a@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	undelivered, _ := repo.ListUndeliveredMandatoryOutbox()
	if len(undelivered) != 3 {
		t.Fatalf("%d undelivered notices", len(undelivered))
	}
	for _, m := range undelivered {
		if m.Status != OutboxPending || m.Attempts != 1 || !strings.HasPrefix(m.ErrorMessage, configFaultPrefix) || !m.NextAttemptAt.After(time.Now()) {
			t.Errorf("the notice must stay pending, counted and scheduled: %+v", m)
		}
	}
	alerts, err := n.GetOverdueAlerts(20 * time.Hour)
	if err != nil || len(alerts) != 3 {
		t.Fatalf("the alert must show them at once: %d alerts, err %v", len(alerts), err)
	}
	for _, a := range alerts {
		if !a.ConfigFault() {
			t.Errorf("alert not marked as a configuration fault: %+v", a)
		}
	}

	// Once the configuration is corrected the notice is delivered (still retried).
	f.set("MAIL FROM", "")
	for _, m := range undelivered {
		m.NextAttemptAt = time.Now().Add(-time.Second)
		_ = repo.SaveOutbox(m)
	}
	if err := n.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rest, _ := repo.ListUndeliveredMandatoryOutbox(); len(rest) != 0 {
		t.Errorf("%d notices still undelivered after the correction", len(rest))
	}
}

func TestGreetingName(t *testing.T) {
	for _, tc := range []struct{ configured, url, want string }{
		{"", "https://registrar.example.org", "registrar.example.org"},
		{"", "https://registrar.example.org:8443/", "registrar.example.org"},
		{"mail.example.org", "https://registrar.example.org", "mail.example.org"},
		{"", "", "localhost"},
		{"", "not a url", "localhost"},
		{"", "http://127.0.0.1:8080", "[127.0.0.1]"},
		{"", "http://[::1]:8080", "[IPv6:::1]"},
		{"bad name", "", "localhost"},
	} {
		if got := greetingName(tc.configured, tc.url); got != tc.want {
			t.Errorf("greetingName(%q, %q) = %q, want %q", tc.configured, tc.url, got, tc.want)
		}
	}
}

// The greeting names the registrar by the host of its public URL, or by the configured name.
func TestSend_GreetingNameIsTheHostOfThePublicURL(t *testing.T) {
	msg := EmailMessage{To: []string{"a@wrp.test.invalid"}, Subject: "s", TextBody: "t"}
	f := newFakeSMTP(t, false)
	n := newSMTPNotifier(smtpConfig(f, true))
	n.SetPublicBaseURL("https://registrar.example.org/")
	if err := n.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	cfg := smtpConfig(f, true)
	cfg.HeloName = "mail.example.org"
	n2 := newSMTPNotifier(cfg)
	n2.SetPublicBaseURL("https://registrar.example.org/")
	if err := n2.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.helo) != 2 || f.helo[0] != "registrar.example.org" || f.helo[1] != "mail.example.org" {
		t.Fatalf("greeting names %v", f.helo)
	}
}

// A user name without a password would skip the authentication silently: the send is
// refused without a connection, as a configuration fault.
func TestSend_UserWithoutPasswordIsRefused(t *testing.T) {
	f := newFakeSMTP(t, false)
	cfg := smtpConfig(f, true)
	cfg.User = "registrar"
	err := newSMTPNotifier(cfg).Send(context.Background(), EmailMessage{To: []string{"a@wrp.test.invalid"}, Subject: "s", TextBody: "t"})
	if !errors.Is(err, ErrMailConfiguration) {
		t.Fatalf("got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.helo) != 0 {
		t.Error("the server was contacted")
	}
}

func TestValidateConfig(t *testing.T) {
	base := config.SMTPConfig{Enabled: true, Host: "smtp.example.org", Port: 587, User: "u", Pass: "p"}
	for _, tc := range []struct {
		name       string
		mutate     func(*config.SMTPConfig)
		production bool
		wantErr    string
	}{
		{"valid", func(*config.SMTPConfig) {}, true, ""},
		{"disabled is not checked", func(c *config.SMTPConfig) { c.Enabled, c.User, c.Pass, c.Port = false, "u", "", 465 }, true, ""},
		{"user without password", func(c *config.SMTPConfig) { c.Pass = "" }, false, "REGISTRAR_SMTP_USER"},
		{"password without user", func(c *config.SMTPConfig) { c.User = "" }, false, "REGISTRAR_SMTP_PASS"},
		{"no credentials", func(c *config.SMTPConfig) { c.User, c.Pass = "", "" }, true, ""},
		{"port 465", func(c *config.SMTPConfig) { c.Port = 465 }, false, "implicit TLS"},
		{"production without host", func(c *config.SMTPConfig) { c.Host = " " }, true, "REGISTRAR_SMTP_HOST"},
		{"development without host", func(c *config.SMTPConfig) { c.Host = "" }, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			err := ValidateConfig(cfg, tc.production)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error %v, want one that mentions %q", err, tc.wantErr)
			}
		})
	}
}

func decodedParts(t *testing.T, raw string) (headers string, bodies []string) {
	t.Helper()
	headers, rest, _ := strings.Cut(raw, "\r\n\r\n")
	for _, chunk := range strings.Split(rest, "\r\n\r\n") {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" || strings.HasPrefix(chunk, "--") && !strings.Contains(chunk, "\r\n") {
			continue
		}
		var b64 []string
		for _, line := range strings.Split(chunk, "\r\n") {
			if line == "" || strings.HasPrefix(line, "--") || strings.Contains(line, ":") {
				continue
			}
			b64 = append(b64, line)
		}
		if len(b64) == 0 {
			continue
		}
		dec, err := base64.StdEncoding.DecodeString(strings.Join(b64, ""))
		if err != nil {
			t.Fatalf("decoding a part: %v", err)
		}
		bodies = append(bodies, string(dec))
	}
	return headers, bodies
}

// A message without an HTML body is a single text part: no empty text/html part, which mail
// clients prefer to the text part.
func TestRawMessage_NoEmptyHTMLPart(t *testing.T) {
	n := newSMTPNotifier(config.SMTPConfig{From: "reg@registrar.test.invalid"})
	raw := string(n.rawMessage(EmailMessage{To: []string{"a@b.test.invalid"}, Subject: "s", TextBody: "plain text"}))
	if strings.Contains(raw, "text/html") || strings.Contains(raw, "multipart") {
		t.Fatalf("a text-only message must be a single text/plain part:\n%s", raw)
	}
	_, bodies := decodedParts(t, raw)
	if len(bodies) != 1 || bodies[0] != "plain text" {
		t.Fatalf("bodies %q", bodies)
	}

	raw = string(n.rawMessage(EmailMessage{To: []string{"a@b.test.invalid"}, Subject: "s", TextBody: "plain text", HTMLBody: "<p>html</p>"}))
	if !strings.Contains(raw, "multipart/alternative") || !strings.Contains(raw, "text/html") {
		t.Fatalf("a message with an HTML body keeps both parts:\n%s", raw)
	}
}

// An internationalised domain is sent to in its ASCII form when the local part is ASCII; a
// local part that is not ASCII is refused.
func TestSend_InternationalisedDomainIsConvertedToASCII(t *testing.T) {
	f := newFakeSMTP(t, false)
	n := newSMTPNotifier(smtpConfig(f, true))
	if err := n.Send(context.Background(), EmailMessage{To: []string{"user@bücher.example"}, Subject: "s", TextBody: "t"}); err != nil {
		t.Fatalf("send: %v", err)
	}
	f.mu.Lock()
	got := append([]string(nil), f.rcptOK...)
	f.mu.Unlock()
	if len(got) != 1 || got[0] != "user@xn--bcher-kva.example" {
		t.Fatalf("recipients %v", got)
	}
	err := n.Send(context.Background(), EmailMessage{To: []string{"jörg@bücher.example"}, Subject: "s", TextBody: "t"})
	if !errors.Is(err, ErrNoRecipient) {
		t.Fatalf("a local part that is not ASCII must be refused: %v", err)
	}
}

// The Message-ID of a queued message is the same on every attempt; a message that is not
// queued gets a random one.
func TestMessageID_IsStablePerQueuedMessage(t *testing.T) {
	n := newSMTPNotifier(config.SMTPConfig{From: "reg@registrar.test.invalid"})
	msg := EmailMessage{To: []string{"a@b.test.invalid"}, Subject: "s", TextBody: "t", OutboxID: "outbox-123-abc"}
	if a, b := n.MessageID(msg), n.MessageID(msg); a != b || a != "<outbox-123-abc@registrar.test.invalid>" {
		t.Fatalf("%q %q", a, b)
	}
	msg.OutboxID = ""
	if n.MessageID(msg) == n.MessageID(msg) {
		t.Error("random identifiers must differ")
	}
	msg.OutboxID = "x>\r\nBcc: evil@x"
	if id := n.MessageID(msg); strings.ContainsAny(id, "\r\n ") || strings.Count(id, "@") != 1 {
		t.Errorf("unsafe identifier %q", id)
	}
}

// The messages for the declarants are queued in the outbox, with their own category, the
// right recipient and no mail server involved: the call returns at once even if the mail
// server never answers.
func TestComfortMessages_AreQueuedNotSent(t *testing.T) {
	cfg, accepted := silentServer(t)
	n := NewSMTPNotifier(cfg, t.TempDir(), nil)
	n.SetPublicBaseURL("https://registrar.example.org")
	n.Start() // the worker runs and meets the silent server
	defer n.Close()

	wrp := &model.WRP{Identifier: "FR-SIREN-1", LegalName: "Acme"}
	req := &model.RegistrationRequest{RequestID: "req-1", Proposed: *wrp}
	start := time.Now()
	for _, call := range []func() error{
		func() error {
			return n.NotifyRequestStatus(context.Background(), req, model.ReqStatusUnderReview, model.ReqStatusRefused, "no", "declarant@acme.test.invalid")
		},
		func() error {
			return n.NotifyCertificatesReady(context.Background(), wrp, "declarant@acme.test.invalid")
		},
		func() error {
			return n.NotifyKeyDownloaded(context.Background(), wrp, "p12", "declarant@acme.test.invalid")
		},
	} {
		if err := call(); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("queuing took %s: a call waited for the mail server", d)
	}
	<-accepted // the worker did try the server, which stays silent

	items, err := n.outbox.LoadAllItems()
	if err != nil {
		t.Fatal(err)
	}
	byCategory := map[string]*OutboxItem{}
	for _, it := range items {
		byCategory[it.Category] = it
	}
	for _, category := range []string{CategoryRequestStatus, CategoryCertificatesReady, CategoryKeyDownloaded} {
		it := byCategory[category]
		if it == nil {
			t.Errorf("no queued message of category %s", category)
			continue
		}
		if it.IsMandatory || it.Status != OutboxPending || len(it.Message.To) != 1 || it.Message.To[0] != "declarant@acme.test.invalid" {
			t.Errorf("queued %s message: %+v", category, it)
		}
	}
	// Nothing is queued without a recipient.
	if err := n.NotifyKeyDownloaded(context.Background(), wrp, "p12", ""); err != nil {
		t.Fatal(err)
	}
	if again, _ := n.outbox.LoadAllItems(); len(again) != len(items) {
		t.Errorf("a message without recipient was queued")
	}
}

// A message that cannot be built is an error of queuing, never an attempt to send.
func TestComfortMessages_BuildErrorIsReturned(t *testing.T) {
	n := NewSMTPNotifier(config.SMTPConfig{From: "reg@registrar.test.invalid"}, t.TempDir(), nil) // no public URL
	req := &model.RegistrationRequest{RequestID: "req-1"}
	if err := n.NotifyRequestStatus(context.Background(), req, model.ReqStatusUnderReview, model.ReqStatusRefused, "no", "d@acme.test.invalid"); err == nil {
		t.Fatal("expected an error without a public URL")
	}
	if items, _ := n.outbox.LoadAllItems(); len(items) != 0 {
		t.Errorf("%d items queued", len(items))
	}
	// A notifier without an outbox cannot queue: it says so.
	bare := newSMTPNotifier(config.SMTPConfig{From: "reg@registrar.test.invalid"})
	bare.SetPublicBaseURL("https://registrar.example.org")
	if err := bare.NotifyKeyDownloaded(context.Background(), &model.WRP{Identifier: "W"}, "p12", "d@acme.test.invalid"); err == nil {
		t.Error("expected an error without an outbox")
	}
}

// ResendNotice queues a copy of an undelivered notice for the current addresses, with the
// same text; only a notice in a final state, with a valid address, is sent again.
func TestResendNotice(t *testing.T) {
	cfg := config.SMTPConfig{From: "reg@registrar.test.invalid", WRPACProviderEmail: "wrpac@ca-provider.internal", WRPRCProviderEmail: "wrprc@ca-provider.internal"}
	n := NewSMTPNotifier(cfg, t.TempDir(), nil)
	n.SetPublicBaseURL("https://registrar.example.org")
	ctx := context.Background()
	if err := n.QueueWRPStatusChange(ctx, nil, statusParams([]string{"typo@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	items, _ := n.outbox.LoadAllItems()
	byCategory := map[string]*OutboxItem{}
	for _, it := range items {
		byCategory[it.Category] = it
	}
	wrp, wrpac := byCategory[CategoryLegalWRP], byCategory[CategoryLegalWRPACProvider]

	// Still pending: it is retried, a copy would reach the recipient twice.
	if _, _, _, err := n.ResendNotice(ctx, nil, wrp.ID, []string{"fixed@wrp.test.invalid"}); !errors.Is(err, ErrNoticePending) {
		t.Fatalf("pending notice: %v", err)
	}
	if _, _, _, err := n.ResendNotice(ctx, nil, "outbox-unknown", nil); !errors.Is(err, ErrNoticeNotFound) {
		t.Fatalf("unknown notice: %v", err)
	}

	for _, it := range []*OutboxItem{wrp, wrpac} {
		it.Status, it.LastError = OutboxRefused, "550 no such user"
		if err := n.outbox.store.save(it); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range [][]string{nil, {""}, {"not an address"}, {"a@[192.0.2.1]"}} {
		if _, _, _, err := n.ResendNotice(ctx, nil, wrp.ID, bad); !errors.Is(err, ErrNoRecipient) {
			t.Errorf("recipients %q: %v", bad, err)
		}
	}
	// One invalid contact does not stop the others: the valid ones get the notice (an
	// internationalised domain in its ASCII form) and the invalid one is reported.
	_, mixed, skipped, err := n.ResendNotice(ctx, nil, wrp.ID, []string{"jörg@wrp.test.invalid", "info@café.example", "a@[192.0.2.1]"})
	if err != nil || len(mixed) != 1 || mixed[0].Message.To[0] != "info@xn--caf-dma.example" || len(skipped) != 2 {
		t.Fatalf("mixed contacts: %v %+v skipped %q", err, mixed, skipped)
	}
	before, _ := n.outbox.LoadAllItems()

	old, queued, _, err := n.ResendNotice(ctx, nil, wrp.ID, []string{"fixed@wrp.test.invalid", "second@wrp.test.invalid"})
	if err != nil {
		t.Fatal(err)
	}
	if old.ID != wrp.ID || len(queued) != 2 {
		t.Fatalf("old %s, %d queued", old.ID, len(queued))
	}
	for i, want := range []string{"fixed@wrp.test.invalid", "second@wrp.test.invalid"} {
		q := queued[i]
		if q.ID == wrp.ID || q.Status != OutboxPending || !q.IsMandatory || q.Category != CategoryLegalWRP || q.WRPIdentifier != wrp.WRPIdentifier || q.HistoryIndex != wrp.HistoryIndex ||
			len(q.Message.To) != 1 || q.Message.To[0] != want || q.Message.TextBody != wrp.Message.TextBody || q.Message.Subject != wrp.Message.Subject {
			t.Errorf("queued copy %d: %+v", i, q)
		}
	}
	// A provider notice goes to the address configured for the provider, whatever the contacts.
	_, queued, _, err = n.ResendNotice(ctx, nil, wrpac.ID, []string{"ignored@wrp.test.invalid"})
	if err != nil || len(queued) != 1 || queued[0].Message.To[0] != "wrpac@ca-provider.internal" {
		t.Fatalf("provider copy: %v %+v", err, queued)
	}
	after, _ := n.outbox.LoadAllItems()
	if len(after) != len(before)+3 {
		t.Errorf("%d items after, want %d", len(after), len(before)+3)
	}
	// The first notices are left as they were (recorded as undelivered, with their error).
	if again, _ := n.outbox.Undelivered(wrp.ID); again == nil || again.Status != OutboxRefused || again.LastError == "" {
		t.Errorf("the original notice changed: %+v", again)
	}
}

// The invitation e-mail comes from the catalogue, in the language of the deployment, under
// the name of the organisation, with the wording setting and a link to the sign-in page of
// the public URL.
func TestInvitationMessage(t *testing.T) {
	now := time.Now()
	for _, lang := range i18n.Codes() {
		t.Run(lang, func(t *testing.T) {
			w := Wording{Lang: lang, OrgName: "Registre Test", PublicURL: "https://registrar.example.org/"}
			m := InvitationMessage(w, "inv-1", "person@example.org", model.RoleOperator, now)
			if m.ID != "inv-1" || len(m.Recipients) != 1 || m.Recipients[0] != "person@example.org" || m.Category != CategoryInvitation || m.IsMandatory {
				t.Fatalf("message %+v", m)
			}
			if !strings.HasPrefix(m.Subject, "[DEMO] ") || !strings.Contains(m.Subject, "Registre Test") {
				t.Errorf("subject %q", m.Subject)
			}
			if !strings.Contains(m.BodyText, "https://registrar.example.org/login?lang="+lang) || !strings.Contains(m.BodyText, i18n.T(lang, "admin.role.operator")) ||
				!strings.Contains(m.BodyText, i18n.T(lang, "notify.demo_tag")) || !strings.Contains(m.BodyText, "Registre Test") {
				t.Errorf("body %q", m.BodyText)
			}
			if m.BodyHTML != "" {
				t.Errorf("no HTML part is built")
			}
			if lang != i18n.Source && m.Subject == InvitationMessage(Wording{Lang: i18n.Source, OrgName: "Registre Test"}, "i", "a@b.internal", model.RoleOperator, now).Subject {
				t.Errorf("the subject is not translated")
			}

			// Production wording: no tag, no banner.
			w.Production = true
			p := InvitationMessage(w, "inv-2", "person@example.org", model.RoleDeclarant, now)
			if strings.Contains(p.Subject, "[DEMO]") || strings.Contains(p.BodyText, i18n.T(lang, "notify.demo_tag")) {
				t.Errorf("demonstrator wording in production: %q", p.Subject)
			}
		})
	}
	// No public URL: the sentence stays, with no link.
	m := InvitationMessage(DefaultWording(), "inv-3", "person@example.org", model.RoleAdmin, now)
	if strings.Contains(m.BodyText, "http") || !strings.Contains(m.BodyText, i18n.T(i18n.Source, "notify.invite.sign_in_no_link")) {
		t.Errorf("body without a public URL: %q", m.BodyText)
	}
	// An unknown language falls back to English.
	m = InvitationMessage(Wording{Lang: "xx", OrgName: "Registre Test"}, "inv-4", "person@example.org", model.RoleAdmin, now)
	if !strings.Contains(m.Subject, i18n.T(i18n.Source, "notify.invite.subject", "Registre Test")) {
		t.Errorf("subject %q", m.Subject)
	}
}
