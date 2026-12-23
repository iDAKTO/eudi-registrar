// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// silentServer accepts connections and never says a word. accepted receives a
// value for each connection.
func silentServer(t *testing.T) (cfg config.SMTPConfig, accepted chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	accepted = make(chan struct{}, 16)
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			accepted <- struct{}{}
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return config.SMTPConfig{Enabled: true, Host: host, Port: port, From: "registrar@registrar.test.invalid"}, accepted
}

func sendWithin(t *testing.T, limit time.Duration, send func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- send() }()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("the send did not return within %s: a silent mail server blocks the caller", limit)
		return nil
	}
}

var oneMessage = EmailMessage{To: []string{"someone@recipient.test.invalid"}, Subject: "s", TextBody: "t", HTMLBody: "<p>t</p>"}

// A server that accepts the connection and stays silent ends in a timeout.
func TestSend_SilentServerTimesOut(t *testing.T) {
	cfg, _ := silentServer(t)
	n := newSMTPNotifier(cfg)
	n.stepTimeout = 200 * time.Millisecond
	err := sendWithin(t, 20*time.Second, func() error { return n.Send(context.Background(), oneMessage) })
	if err == nil {
		t.Fatal("a silent server must make the send fail")
	}
	if errors.Is(err, ErrRefused) || errors.Is(err, ErrNoRecipient) {
		t.Fatalf("a timeout is temporary (retried), got %v", err)
	}
}

// The whole exchange is bounded even if each step stays within its own limit.
func TestSend_WholeExchangeIsBounded(t *testing.T) {
	cfg, _ := silentServer(t)
	n := newSMTPNotifier(cfg)
	n.stepTimeout = time.Hour
	n.sendTimeout = 300 * time.Millisecond
	if err := sendWithin(t, 20*time.Second, func() error { return n.Send(context.Background(), oneMessage) }); err == nil {
		t.Fatal("the exchange must end with an error when its time is over")
	}
}

// Cancelling the context (shutdown) aborts a send that waits for a silent server.
func TestSend_CancelAbortsBlockedExchange(t *testing.T) {
	cfg, accepted := silentServer(t)
	n := newSMTPNotifier(cfg)
	n.stepTimeout, n.sendTimeout = time.Hour, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-accepted // the server holds the connection and says nothing
		cancel()
	}()
	if err := sendWithin(t, 20*time.Second, func() error { return n.Send(ctx, oneMessage) }); err == nil {
		t.Fatal("a cancelled send must fail")
	}
}

// The lease on an item must outlast the longest send, or a second replica would send it again.
func TestClaimLeaseOutlastsTheSend(t *testing.T) {
	if claimLease <= sendTimeout {
		t.Fatalf("claim lease %s must be longer than the send time limit %s", claimLease, sendTimeout)
	}
	if stepTimeout > sendTimeout {
		t.Fatalf("a step (%s) cannot be longer than the exchange (%s)", stepTimeout, sendTimeout)
	}
}

// blockingSender blocks in Send until released, ignoring the context.
type blockingSender struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func newBlockingSender() *blockingSender {
	return &blockingSender{entered: make(chan struct{}, 8), release: make(chan struct{})}
}

func (b *blockingSender) Send(ctx context.Context, msg EmailMessage) error {
	b.calls.Add(1)
	b.entered <- struct{}{}
	<-b.release
	return nil
}

func fileManager(t *testing.T, s Sender) *OutboxManager {
	t.Helper()
	ob, err := NewOutboxManager(t.TempDir(), s, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ob
}

func pendingItem(category string) *OutboxItem {
	return &OutboxItem{Category: category, IsMandatory: true, WRPIdentifier: "W1", Message: EmailMessage{To: []string{"a@b.test.invalid"}, Subject: "s"}}
}

// While a send is in progress, queuing a notice and listing the overdue ones do not wait.
func TestOutbox_NothingWaitsForASend(t *testing.T) {
	sender := newBlockingSender()
	ob := fileManager(t, sender)
	if err := ob.Enqueue(context.Background(), pendingItem(CategoryLegalWRP)); err != nil {
		t.Fatal(err)
	}
	passDone := make(chan struct{})
	go func() {
		_ = ob.ProcessOutbox(context.Background())
		close(passDone)
	}()
	<-sender.entered // the send is in progress and blocked

	err := sendWithin(t, 10*time.Second, func() error {
		if err := ob.Enqueue(context.Background(), pendingItem(CategoryLegalWRPACProvider)); err != nil {
			return err
		}
		if _, err := ob.GetOverdueLegalAlerts(0); err != nil {
			return err
		}
		_, err := ob.LoadAllItems()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	close(sender.release)
	<-passDone
}

// The shutdown is bounded even if a send ignores its context.
func TestOutbox_StopIsBounded(t *testing.T) {
	sender := newBlockingSender()
	ob := fileManager(t, sender)
	ob.stopTimeout = 200 * time.Millisecond
	if err := ob.Enqueue(context.Background(), pendingItem(CategoryLegalWRP)); err != nil {
		t.Fatal(err)
	}
	ob.StartWorker(context.Background(), time.Hour)
	<-sender.entered
	err := sendWithin(t, 10*time.Second, func() error { ob.Stop(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	close(sender.release)
	ob.workerWg.Wait()
}

// An interrupted attempt (shutdown) is not counted as a failure: the item is due again at once.
func TestOutbox_InterruptedSendIsNotCounted(t *testing.T) {
	cfg, accepted := silentServer(t)
	n := NewSMTPNotifier(cfg, t.TempDir(), nil)
	n.stepTimeout, n.sendTimeout = time.Hour, time.Hour
	n.outbox.sendTimeout = time.Hour
	n.Start()
	if err := n.outbox.Enqueue(context.Background(), pendingItem(CategoryLegalWRP)); err != nil {
		t.Fatal(err)
	}
	n.WakeOutbox()
	<-accepted
	n.Close() // cancels the delivery in progress
	items, _ := n.outbox.LoadAllItems()
	for _, it := range items {
		if it.Status != OutboxPending || it.Attempts != 0 || it.NextAttemptAt.After(time.Now()) {
			t.Errorf("an interrupted attempt must leave the item pending and due: %+v", it)
		}
	}
}

// With file storage the worker and the request path never send the same item twice.
func TestFileOutbox_ConcurrentPassesSendOnce(t *testing.T) {
	var calls atomic.Int32
	sender := senderFunc(func(ctx context.Context, msg EmailMessage) error {
		calls.Add(1)
		time.Sleep(50 * time.Millisecond)
		return nil
	})
	ob := fileManager(t, sender)
	if err := ob.Enqueue(context.Background(), pendingItem(CategoryLegalWRP)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ob.ProcessOutbox(context.Background())
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("the item must be sent once, it was sent %d times", calls.Load())
	}
}

type senderFunc func(ctx context.Context, msg EmailMessage) error

func (f senderFunc) Send(ctx context.Context, msg EmailMessage) error { return f(ctx, msg) }

// Claiming is real with file storage: an item already claimed, or no longer pending, is lost.
func TestFileOutbox_ClaimIsReal(t *testing.T) {
	ob := fileManager(t, senderFunc(func(context.Context, EmailMessage) error { return nil }))
	item := pendingItem(CategoryLegalWRP)
	if err := ob.Enqueue(context.Background(), item); err != nil {
		t.Fatal(err)
	}
	first := *item
	second := *item
	if won, err := ob.store.claim(&first, time.Minute); err != nil || !won {
		t.Fatalf("first claim: won=%v err=%v", won, err)
	}
	if won, _ := ob.store.claim(&second, time.Minute); won {
		t.Fatal("an item that is claimed cannot be claimed again")
	}
	due, _ := ob.store.due(10)
	if len(due) != 0 {
		t.Fatal("a claimed item is not due")
	}
}

func recordedByCategory(t *testing.T, repo repository.Repository) map[string]*model.OutboxMessage {
	t.Helper()
	all, err := repo.ListUndeliveredMandatoryOutbox()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*model.OutboxMessage{}
	for _, m := range all {
		out[m.Category] = m
	}
	return out
}

// One message per legal recipient, each with its own state. A provider whose
// address is refused permanently does not make the others undelivered, and its notice is
// not reported as sent: it ends in a final state that the overdue alert shows.
func TestMandatoryNotices_RefusedRecipientIsVisibleAndOthersAreSent(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	f := newFakeSMTP(t, false, "wrprc@ca-provider.internal")
	delivered := map[string]bool{}
	var mu sync.Mutex
	n := NewSMTPNotifierWithRepository(smtpConfig(f, true), repo, func(ctx context.Context, item *OutboxItem) error {
		mu.Lock()
		defer mu.Unlock()
		delivered[item.Category] = true
		return nil
	})
	defer n.Close()
	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"contact@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	if !delivered[CategoryLegalWRP] || !delivered[CategoryLegalWRPACProvider] || delivered[CategoryLegalWRPRCProvider] {
		t.Fatalf("only the accepted recipients are recorded as notified: %v", delivered)
	}
	mu.Unlock()
	left := recordedByCategory(t, repo)
	if len(left) != 1 || left[CategoryLegalWRPRCProvider] == nil {
		t.Fatalf("only the refused notice is left undelivered, got %v", left)
	}
	if m := left[CategoryLegalWRPRCProvider]; m.Status != OutboxRefused || m.Attempts != 1 || m.ErrorMessage == "" {
		t.Fatalf("a permanent refusal is a final, visible state: %+v", m)
	}
	alerts, _ := n.GetOverdueAlerts(0)
	if len(alerts) != 1 || alerts[0].Category != CategoryLegalWRPRCProvider {
		t.Fatalf("the operator's alert must show the refused notice, got %v", alerts)
	}
	// It is not retried for ever.
	before := f.dataCount
	if err := n.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dataCount != before || before != 2 {
		t.Fatalf("2 messages sent and none more after the refusal, got %d then %d", before, f.dataCount)
	}
}

// A temporary refusal (4xx) is retried, not final.
func TestMandatoryNotices_TemporaryRefusalIsRetried(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	f := newFakeSMTPReply(t, false, "451 mailbox busy, try later", "wrprc@ca-provider.internal")
	n := NewSMTPNotifierWithRepository(smtpConfig(f, true), repo, nil)
	defer n.Close()
	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"contact@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	m := recordedByCategory(t, repo)[CategoryLegalWRPRCProvider]
	if m == nil || m.Status != OutboxPending || m.Attempts != 1 || !m.NextAttemptAt.After(time.Now()) {
		t.Fatalf("a temporary refusal leaves the notice pending with a later retry: %+v", m)
	}
}

// The organisation gets one message per contact: contacts do not see each other.
func TestMandatoryNotices_OneMessagePerContact(t *testing.T) {
	n := newSMTPNotifier(config.SMTPConfig{From: "r@registrar.test.invalid", WRPACProviderEmail: "a@p.test.invalid", WRPRCProviderEmail: "b@p.test.invalid"})
	items := n.LegalNotices(statusParams([]string{"one@wrp.test.invalid", "two@wrp.test.invalid"}))
	if len(items) != 4 {
		t.Fatalf("2 contacts and 2 providers make 4 messages, got %d", len(items))
	}
	seen := map[string]bool{}
	for _, it := range items {
		if len(it.Message.To) != 1 {
			t.Errorf("one recipient per message, got %v", it.Message.To)
		}
		for _, r := range it.Message.To {
			seen[r] = true
		}
		for _, other := range []string{"one@wrp.test.invalid", "two@wrp.test.invalid"} {
			if !strings.Contains(strings.Join(it.Message.To, ""), other) && strings.Contains(it.Message.TextBody, other) {
				t.Errorf("the notice for %v shows the address %s of another contact", it.Message.To, other)
			}
		}
	}
	if len(seen) != 4 {
		t.Fatalf("every recipient has its own message: %v", seen)
	}
}

// A mandatory message is sent only if every recipient accepts it.
func TestSend_MandatoryMessageIsAllOrNothing(t *testing.T) {
	f := newFakeSMTP(t, false, "bad@x.test.invalid")
	n := NewSMTPNotifier(smtpConfig(f, true), "", nil)
	msg := EmailMessage{To: []string{"good@x.test.invalid", "bad@x.test.invalid"}, Subject: "s", TextBody: "t", HTMLBody: "t", IsMandatory: true}
	err := n.Send(context.Background(), msg)
	if err == nil {
		t.Fatal("a mandatory notice with a refused recipient must fail")
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("a 5xx refusal is permanent, got %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dataCount != 0 {
		t.Fatal("nothing may be sent to the accepted recipient: the notice would be incomplete and sent again")
	}
}

// Items that are not due never keep newer ones from being read.
func TestOutbox_NotDueItemsDoNotBlockDueOnes(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	var sent atomic.Int32
	ob := NewRepositoryOutboxManager(repo, senderFunc(func(context.Context, EmailMessage) error { sent.Add(1); return nil }), nil)
	old := time.Now().UTC().Add(-48 * time.Hour)
	for i := 0; i < 150; i++ {
		if err := repo.SaveOutbox(&model.OutboxMessage{
			ID: "old-" + strconv.Itoa(i), Recipients: []string{"a@b.test.invalid"}, Subject: "s", Status: OutboxPending,
			IsMandatory: true, CreatedAt: old, NextAttemptAt: time.Now().UTC().Add(time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.SaveOutbox(&model.OutboxMessage{
		ID: "newest", Recipients: []string{"a@b.test.invalid"}, Subject: "s", Status: OutboxPending,
		IsMandatory: true, CreatedAt: time.Now().UTC(), NextAttemptAt: time.Now().UTC().Add(-time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if err := ob.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 1 {
		t.Fatalf("the due item must be sent although 150 older items wait, sent %d", sent.Load())
	}
}

// A message queued with an address in ToEmail only (an account invitation) is delivered
// to that address, also when it was stored before the recipient list existed.
func TestOutbox_ToEmailOnlyMessageIsDelivered(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	f := newFakeSMTP(t, false)
	if err := repo.SaveOutbox(&model.OutboxMessage{
		ID: "inv-1", ToEmail: "someone@invitee.test.invalid", Subject: "Invitation", BodyText: "Hello",
		CreatedAt: time.Now().UTC().Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	n := NewSMTPNotifierWithRepository(smtpConfig(f, true), repo, nil)
	defer n.Close()
	if err := n.ProcessOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rcptOK) != 1 || f.rcptOK[0] != "someone@invitee.test.invalid" || f.dataCount != 1 {
		t.Fatalf("the invitation must reach its address: accepted=%v data=%d", f.rcptOK, f.dataCount)
	}
}

// An address that cannot be used is refused visibly, with the reason.
func TestOutbox_InternationalisedAddressIsVisible(t *testing.T) {
	repo, _ := repository.NewFileRepository(t.TempDir())
	f := newFakeSMTP(t, false)
	n := NewSMTPNotifierWithRepository(smtpConfig(f, true), repo, nil)
	defer n.Close()
	if err := queueAndDeliver(n, context.Background(), statusParams([]string{"jörg@wrp.test.invalid"})); err != nil {
		t.Fatal(err)
	}
	m := recordedByCategory(t, repo)[CategoryLegalWRP]
	if m == nil || m.Status != OutboxNotSent || !strings.Contains(m.ErrorMessage, "internationalised") {
		t.Fatalf("the refusal of the address must be recorded with its reason: %+v", m)
	}
	if alerts, _ := n.GetOverdueAlerts(0); len(alerts) != 1 {
		t.Fatalf("the operator must see it, got %d alerts", len(alerts))
	}
}

// Wrapped base64, Message-ID, quoted display name, one visible recipient.
func TestRawMessage_Format(t *testing.T) {
	n := newSMTPNotifier(config.SMTPConfig{From: "reg@registrar.test.invalid", OrgName: `Smith, "Jones" <x@y>; Ministry`})
	body := strings.Repeat("a long line of text ", 40)
	raw := string(n.rawMessage(EmailMessage{To: []string{"one@x.test.invalid"}, Subject: "s", TextBody: body, HTMLBody: "<p>" + body + "</p>", IsMandatory: true}))
	for _, line := range strings.Split(raw, "\r\n") {
		if len(line) > 998 {
			t.Fatalf("a line of %d characters", len(line))
		}
	}
	// Base64 parts: 76 characters per line at most.
	inBase64 := false
	for _, line := range strings.Split(raw, "\r\n") {
		switch {
		case strings.HasPrefix(line, "Content-Transfer-Encoding: base64"):
			inBase64 = true
		case line == "" && inBase64:
		case strings.HasPrefix(line, "--"):
			inBase64 = false
		case inBase64 && len(line) > 76:
			t.Fatalf("base64 line of %d characters", len(line))
		}
	}
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("the message does not parse: %v", err)
	}
	if id := m.Header.Get("Message-ID"); !strings.HasPrefix(id, "<") || !strings.HasSuffix(id, "@registrar.test.invalid>") {
		t.Fatalf("Message-ID: %q", id)
	}
	from, err := m.Header.AddressList("From")
	if err != nil || len(from) != 1 || from[0].Address != "reg@registrar.test.invalid" || from[0].Name != `Smith, "Jones" <x@y>; Ministry` {
		t.Fatalf("the display name must be quoted so that it parses back unchanged: %v %v", from, err)
	}
	to, err := m.Header.AddressList("To")
	if err != nil || len(to) != 1 {
		t.Fatalf("To: %v %v", to, err)
	}
	if m.Header.Get("X-EUDI-Legal-Notice") == "" || m.Header.Get("Date") == "" {
		t.Fatal("legal headers and date are kept")
	}
}

// Two messages do not share a Message-ID.
func TestMessageIDsAreUnique(t *testing.T) {
	if newMessageID("a@b.test.invalid") == newMessageID("a@b.test.invalid") {
		t.Fatal("Message-ID must be unique")
	}
}

// No demonstrator wording in production.
func TestProductionWording(t *testing.T) {
	demo := newSMTPNotifier(config.SMTPConfig{From: "r@registrar.test.invalid", OrgName: "Registry X"})
	prod := newSMTPNotifier(config.SMTPConfig{From: "r@registrar.test.invalid", OrgName: "Registry X", ProductionWording: true})
	params := statusParams([]string{"c@wrp.test.invalid"})
	d := demo.LegalNotices(params)[0].Message
	p := prod.LegalNotices(params)[0].Message
	if !strings.HasPrefix(d.Subject, "[DEMO]") || !strings.Contains(d.TextBody, "unofficial") {
		t.Fatalf("the default wording is the demonstrator's: %q", d.Subject)
	}
	for _, v := range []string{p.Subject, p.TextBody, p.HTMLBody} {
		if strings.Contains(v, "[DEMO]") || strings.Contains(strings.ToLower(v), "demonstrator") || strings.Contains(v, "unofficial") {
			t.Fatalf("production wording leaks the demonstrator wording: %q", v[:min(len(v), 200)])
		}
	}
	if strings.HasPrefix(p.TextBody, "\n") || !strings.Contains(p.TextBody, "Registry X") {
		t.Fatalf("text body of a production notice: %q", p.TextBody[:80])
	}
}

// Delivered items are deleted after the retention period, with file storage and the database.
func TestOutbox_PurgeSent(t *testing.T) {
	old := time.Now().UTC().Add(-90 * 24 * time.Hour)
	recent := time.Now().UTC().Add(-time.Hour)

	repo, _ := repository.NewFileRepository(t.TempDir())
	for id, sentAt := range map[string]time.Time{"old": old, "recent": recent} {
		sent := sentAt
		if err := repo.SaveOutbox(&model.OutboxMessage{ID: id, Status: OutboxSent, SentAt: &sent, IsMandatory: true, CreatedAt: sent}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := repo.PurgeSentOutbox(time.Now().Add(-30 * 24 * time.Hour)); err != nil || n != 1 {
		t.Fatalf("the repository purges the old sent message only: n=%d err=%v", n, err)
	}

	dir := t.TempDir()
	ob, _ := NewOutboxManager(dir, senderFunc(func(context.Context, EmailMessage) error { return nil }), nil)
	for id, sentAt := range map[string]time.Time{"outbox-old": old, "outbox-recent": recent} {
		sent := sentAt
		if err := ob.store.save(&OutboxItem{ID: id, Status: OutboxSent, SentAt: &sent, CreatedAt: sent}); err != nil {
			t.Fatal(err)
		}
	}
	ob.SetRetention(30 * 24 * time.Hour)
	ob.StartWorker(context.Background(), time.Hour)
	defer ob.Stop()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, oldErr := os.Stat(filepath.Join(dir, "outbox-old.json"))
		if os.IsNotExist(oldErr) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker did not purge the old delivered item")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(dir, "outbox-recent.json")); err != nil {
		t.Fatalf("a recent delivered item is kept: %v", err)
	}
}

type failingSender struct{ err error }

func (f failingSender) Send(context.Context, EmailMessage) error { return f.err }

// The reply of a mail relay is written to the log as it is stored: printable text, bounded.
func TestOutbox_RelayReplyInTheLogIsCleaned(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	reply := errors.New("451 busy\r\n2024/01/01 [FORGED] line\x1b[31m" + strings.Repeat("x", 5000))
	ob := fileManager(t, failingSender{reply})
	if err := ob.Enqueue(context.Background(), pendingItem(CategoryLegalWRP)); err != nil {
		t.Fatal(err)
	}
	_ = ob.ProcessOutbox(context.Background())
	out := buf.String()
	if !strings.Contains(out, "OUTBOX-FAIL") {
		t.Fatalf("no failure logged: %q", out)
	}
	if strings.Contains(out, "\x1b") || strings.Count(out, "\n") > 3 || len(out) > 1000 {
		t.Fatalf("the relay reply is not cleaned in the log (%d bytes): %q", len(out), out)
	}
}
