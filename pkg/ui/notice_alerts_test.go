// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify"
	"eudi-registrar/pkg/ui"
)

// silentMailServer accepts connections and never answers: a mail server that hangs.
func silentMailServer(t *testing.T) config.SMTPConfig {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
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
	return config.SMTPConfig{
		Enabled: true, Host: host, Port: port, From: "registrar@registrar.test.invalid",
		WRPACProviderEmail: "wrpac@ca-provider.internal", WRPRCProviderEmail: "wrprc@ca-provider.internal",
	}
}

// lateNotifier lets a test give the UI a notifier built after the environment (which owns
// the repository the notifier must use).
type lateNotifier struct{ notify.Notifier }

// queuedFiles reads the messages of the outbox directory of a notifier with file storage.
func queuedFiles(t *testing.T, dir string) []notify.OutboxItem {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var items []notify.OutboxItem
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var it notify.OutboxItem
		if err := json.Unmarshal(data, &it); err != nil {
			t.Fatal(err)
		}
		items = append(items, it)
	}
	return items
}

func queuedTo(items []notify.OutboxItem, category string) []notify.OutboxItem {
	var out []notify.OutboxItem
	for _, it := range items {
		if it.Category == category {
			out = append(out, it)
		}
	}
	return out
}

// The messages about a request and about a key download are queued in the outbox, for the
// right recipient, and no route waits for the mail server: here it accepts the connection
// and never answers, and the routes still answer at once. The key is in the response.
func TestNonMandatoryMessages_AreQueuedAndNoRouteWaitsForTheMailServer(t *testing.T) {
	outboxDir := t.TempDir()
	n := notify.NewSMTPNotifier(silentMailServer(t), outboxDir, nil)
	n.SetPublicBaseURL("http://localhost:8080")
	n.Start() // the worker runs and meets the silent server
	defer n.Close()
	e := setupGuardEnv(t, false, func(h *ui.UIHandler) { h.SetNotifier(n) })

	within := func(what string, fn func()) {
		t.Helper()
		start := time.Now()
		fn()
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s took %s: the route waited for the mail server", what, d)
		}
	}

	// Supplement asked, refusal and abandonment (operator): one message each, to the declarant.
	supp := e.seedRequest("req-q-supp", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	within("supplement", func() {
		rec := e.do(http.MethodPost, "/operator/requests/"+supp.RequestID+"/decision", "oscar", url.Values{"action": {"SUPPLEMENT"}, "supplement_message": {"Show the zone file"}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("supplement: HTTP %d: %s", rec.Code, rec.Body.String())
		}
	})
	refused := e.seedRequest("req-q-refuse", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	within("refusal", func() {
		rec := e.do(http.MethodPost, "/operator/requests/"+refused.RequestID+"/decision", "oscar", url.Values{"action": {"REFUSE"}, "refusal_reason": {"The domain is not controlled"}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("refusal: HTTP %d: %s", rec.Code, rec.Body.String())
		}
	})
	abandoned := e.seedRequest("req-q-abandon", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	within("abandonment", func() {
		rec := e.do(http.MethodPost, "/operator/requests/"+abandoned.RequestID+"/delete", "oscar", url.Values{"reason": {"Filed twice"}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("abandonment: HTTP %d: %s", rec.Code, rec.Body.String())
		}
	})
	// Key download: the key is written to the response; the security message is queued.
	cert := e.activeCert(guardWRPA, "WRPAC")
	var body string
	within("key download", func() {
		rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", url.Values{"wrp_id": {guardWRPA}, "serial_hex": {cert.SerialHex}, "format": {"pem"}})
		if rec.Code != http.StatusOK {
			t.Fatalf("key download: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		body = rec.Body.String()
		if cl := rec.Header().Get("Content-Length"); cl != strconv.Itoa(len(body)) {
			t.Errorf("Content-Length %s for a body of %d bytes", cl, len(body))
		}
	})
	if !strings.Contains(body, "PRIVATE KEY") {
		t.Fatalf("the key is not in the response")
	}
	if _, err := e.fileRepo.GetWRPACKeyEnc(guardWRPA, cert.SerialHex); err == nil {
		t.Errorf("the stored key was not deleted")
	}

	items := queuedFiles(t, outboxDir)
	status := queuedTo(items, notify.CategoryRequestStatus)
	if len(status) != 3 {
		t.Fatalf("%d request-status messages queued, want 3 (supplement, refusal, abandonment): %+v", len(status), status)
	}
	for _, it := range append(status, queuedTo(items, notify.CategoryKeyDownloaded)...) {
		if it.IsMandatory || it.Status != notify.OutboxPending || len(it.Message.To) != 1 || it.Message.To[0] != "alice@acme.example" {
			t.Errorf("queued message %s (%s): %+v", it.ID, it.Category, it.Message.To)
		}
	}
	// The subject carries the identifier, never the declared name; the body shows the name as declared, alone on its line.
	if key := queuedTo(items, notify.CategoryKeyDownloaded); len(key) != 1 || !strings.Contains(key[0].Message.Subject, guardWRPA) ||
		strings.Contains(key[0].Message.Subject, "Acme Bank") || !strings.Contains(key[0].Message.TextBody, "\n    Acme Bank\n") {
		t.Errorf("security message: %+v", key)
	}
}

// failingMessages cannot queue the key message.
type failingMessages struct{ notify.Notifier }

func (failingMessages) NotifyKeyDownloaded(context.Context, *model.WRP, string, string) error {
	return errors.New("the queue is unavailable")
}

// Queuing never fails the request: the key is delivered even if its message cannot be queued.
func TestKeyDownload_QueueFailureDoesNotFailTheRequest(t *testing.T) {

	e := setupGuardEnv(t, false, func(h *ui.UIHandler) { h.SetNotifier(failingMessages{&lateNotifier{}}) })
	cert := e.activeCert(guardWRPA, "WRPAC")
	rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", url.Values{"wrp_id": {guardWRPA}, "serial_hex": {cert.SerialHex}, "format": {"pem"}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("HTTP %d", rec.Code)
	}
	if rows := e.audit("WRPAC_KEY_DELIVERED_AND_PURGED", cert.SerialHex); len(rows) != 1 {
		t.Errorf("the delivery is not in the audit log: %+v", rows)
	}
}

// alertEnv is the portal with a notifier whose queue is the repository of the environment.
type alertEnv struct {
	*guardEnv
	notifier *notify.SMTPNotifier
}

func newAlertEnv(t *testing.T, wrap func(notify.Notifier) notify.Notifier) *alertEnv {
	t.Helper()
	late := &lateNotifier{}
	var un notify.Notifier = late
	if wrap != nil {
		un = wrap(late)
	}
	e := setupGuardEnv(t, false, func(h *ui.UIHandler) { h.SetNotifier(un) })
	n := notify.NewSMTPNotifierWithRepository(config.SMTPConfig{
		Enabled: false, From: "registrar@registrar.test.invalid",
		WRPACProviderEmail: "wrpac@ca-provider.internal", WRPRCProviderEmail: "wrprc@ca-provider.internal",
	}, e.fileRepo, nil)
	n.SetPublicBaseURL("http://localhost:8080")
	late.Notifier = n
	t.Cleanup(n.Close)
	return &alertEnv{guardEnv: e, notifier: n}
}

// seedNotice stores an undelivered legal notice.
func (e *alertEnv) seedNotice(id, category, status, lastError string, to ...string) {
	e.t.Helper()
	m := &model.OutboxMessage{
		ID: id, ToEmail: strings.Join(to, ", "), Recipients: to, Subject: "Article 9(5) notification", BodyText: "Decision text of the day",
		Status: status, ErrorMessage: lastError, CreatedAt: time.Now().UTC(), Category: category, IsMandatory: true,
		WRPIdentifier: guardWRPA, HistoryIndex: 0, MaxAttempts: 12,
	}
	if err := e.fileRepo.SaveOutbox(m); err != nil {
		e.t.Fatal(err)
	}
}

func (e *alertEnv) page() string {
	e.t.Helper()
	rec := e.do(http.MethodGet, "/operator?lang=en", "oscar", nil)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("operator page: HTTP %d", rec.Code)
	}
	return rec.Body.String()
}

// The queue page lists each undelivered legal notice at once, with the organisation, the
// recipient category, the address, the state and the last error (escaped), and the actions.
func TestNoticeAlerts_ListedAtOnceWithTheirContext(t *testing.T) {
	e := newAlertEnv(t, nil)
	if strings.Contains(e.page(), "operator/notices/") {
		t.Fatal("an alert is shown with no undelivered notice")
	}
	e.seedNotice("outbox-refused", notify.CategoryLegalWRP, notify.OutboxRefused, `550 no such user <script>alert(1)</script>`, `typo"@acme.example`)
	e.seedNotice("outbox-noaddr", notify.CategoryLegalWRPRCProvider, notify.OutboxNotSent, "no valid recipient")
	e.seedNotice("outbox-young", notify.CategoryLegalWRPACProvider, notify.OutboxPending, "connection refused", "wrpac@ca-provider.internal")

	page := e.page()
	for _, want := range []string{
		"Acme Bank", guardWRPA, "The organisation", "Registration certificate provider", "Refused by the mail server", "Not sent: no valid address", "no usable address",
		"550 no such user", "/operator/notices/outbox-refused/resend", "/operator/notices/outbox-refused/acknowledge",
		"/operator/notices/outbox-noaddr/acknowledge", "Reason (required)", `name="csrf_token"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not contain %q", want)
		}
	}
	if strings.Contains(page, "<script>alert(1)") || !strings.Contains(page, "&lt;script&gt;alert(1)") {
		t.Errorf("the error text of the mail server is not escaped")
	}
	if strings.Contains(page, `typo"@`) {
		t.Errorf("the address is not escaped")
	}
	if strings.Contains(page, "outbox-young") {
		t.Errorf("a young pending notice is shown")
	}
}

// An error while reading the alerts is shown, not dropped: the page says the alerts could
// not be read.
type failingAlerts struct{ notify.Notifier }

func (failingAlerts) GetOverdueAlerts(time.Duration) ([]*notify.OutboxItem, error) {
	return nil, errors.New("database unavailable")
}

func TestNoticeAlerts_ReadErrorIsShown(t *testing.T) {
	e := newAlertEnv(t, func(n notify.Notifier) notify.Notifier { return failingAlerts{n} })
	if page := e.page(); !strings.Contains(page, "The alerts for legal notices could not be read") {
		t.Fatalf("the page does not say the alerts could not be read")
	}
}

// Acknowledging removes the alert and keeps the notice recorded as undelivered, with the
// account and the reason in the audit log. A reason is mandatory; the action is a POST for
// an operator or an administrator, with a valid CSRF token.
func TestNoticeAlerts_Acknowledge(t *testing.T) {
	e := newAlertEnv(t, nil)
	e.seedNotice("outbox-ack", notify.CategoryLegalWRP, notify.OutboxRefused, "550 no such user", "typo@acme.example")
	path := "/operator/notices/outbox-ack/acknowledge"

	if rec := e.do(http.MethodGet, path, "oscar", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: HTTP %d, want 405", rec.Code)
	}
	if rec := e.do(http.MethodPost, path, "alice", url.Values{"reason": {"x"}}); rec.Code != http.StatusForbidden {
		t.Errorf("declarant: HTTP %d, want 403", rec.Code)
	}
	if rec := e.do(http.MethodPost, path, "", url.Values{"reason": {"x"}}); rec.Code == http.StatusSeeOther && !strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Errorf("anonymous: HTTP %d to %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec := e.do(http.MethodPost, path, "oscar", url.Values{"reason": {"x"}, "csrf_token": {"wrong"}}); rec.Code != http.StatusForbidden {
		t.Errorf("bad CSRF token: HTTP %d, want 403", rec.Code)
	}
	for name, form := range map[string]url.Values{"missing": {}, "blank": {"reason": {"  \t"}}, "too long": {"reason": {strings.Repeat("x", 501)}},
		// The reason is one line, shown to the other operators as it was typed.
		"control character": {"reason": {"a\x01b"}}, "line break": {"reason": {"line one\r\nline two"}}, "right-to-left override": {"reason": {"a\u202eb"}}} {
		if rec := e.do(http.MethodPost, path, "oscar", form); rec.Code != http.StatusBadRequest {
			t.Errorf("reason %s: HTTP %d, want 400", name, rec.Code)
		}
	}
	if rec := e.do(http.MethodPost, "/operator/notices/outbox-unknown/acknowledge", "oscar", url.Values{"reason": {"x"}}); rec.Code != http.StatusNotFound {
		t.Errorf("unknown notice: HTTP %d, want 404", rec.Code)
	}
	if rows := e.audit(notify.AuditNoticeAcknowledged, "outbox-ack"); len(rows) != 0 {
		t.Fatalf("an audit row was written by a refused action")
	}

	rec := e.do(http.MethodPost, path, "oscar", url.Values{"reason": {"The organisation was reached by telephone"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "notice=acknowledged") {
		t.Fatalf("HTTP %d to %s: %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	rows := e.audit(notify.AuditNoticeAcknowledged, "outbox-ack")
	if len(rows) != 1 || rows[0].Actor != "oscar" || rows[0].Role != model.RoleOperator || rows[0].TargetType != notify.AuditTargetNotice ||
		rows[0].Details["reason"] != "The organisation was reached by telephone" || rows[0].Details["organisation"] != guardWRPA ||
		rows[0].Details["recipient"] != "typo@acme.example" || rows[0].Details["status"] != notify.OutboxRefused {
		t.Fatalf("audit rows: %+v", rows)
	}
	page := e.page()
	if strings.Contains(page, "/operator/notices/outbox-ack/") {
		t.Errorf("the alert is still shown after the acknowledgement")
	}
	undelivered, _ := e.fileRepo.ListUndeliveredMandatoryOutbox()
	if len(undelivered) != 1 || undelivered[0].Status != notify.OutboxRefused {
		t.Errorf("the acknowledged notice must stay recorded as undelivered: %+v", undelivered)
	}
	// A second click changes nothing.
	rec = e.do(http.MethodPost, path, "oscar", url.Values{"reason": {"again"}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "notice=already") {
		t.Errorf("second acknowledgement: HTTP %d to %s", rec.Code, rec.Header().Get("Location"))
	}
	if rows := e.audit(notify.AuditNoticeAcknowledged, "outbox-ack"); len(rows) != 1 {
		t.Errorf("%d audit rows after a second click", len(rows))
	}
	// An administrator can too.
	e.seedNotice("outbox-ack-2", notify.CategoryLegalWRPACProvider, notify.OutboxRefused, "550", "wrpac@ca-provider.internal")
	if rec := e.do(http.MethodPost, "/operator/notices/outbox-ack-2/acknowledge", "ada", url.Values{"reason": {"Provider informed otherwise"}}); rec.Code != http.StatusSeeOther {
		t.Errorf("administrator: HTTP %d", rec.Code)
	}
}

// "Send again" after the address was corrected in the register: the notice is queued again,
// with the same text, for the current contacts; the alert goes away; the audit log keeps who
// did it. A notice still being retried cannot be sent again, nor one with no address.
func TestNoticeAlerts_ResendAfterTheAddressWasCorrected(t *testing.T) {
	e := newAlertEnv(t, nil)
	e.seedNotice("outbox-typo", notify.CategoryLegalWRP, notify.OutboxRefused, "550 no such user", "typo@acme.example")
	e.seedNotice("outbox-wait", notify.CategoryLegalWRPACProvider, notify.OutboxPending, configFaultText, "wrpac@ca-provider.internal")
	path := "/operator/notices/outbox-typo/resend"

	if rec := e.do(http.MethodGet, path, "oscar", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: HTTP %d, want 405", rec.Code)
	}
	if rec := e.do(http.MethodPost, path, "alice", nil); rec.Code != http.StatusForbidden {
		t.Errorf("declarant: HTTP %d, want 403", rec.Code)
	}
	if rec := e.do(http.MethodPost, path, "oscar", url.Values{"csrf_token": {"wrong"}}); rec.Code != http.StatusForbidden {
		t.Errorf("bad CSRF token: HTTP %d, want 403", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/operator/notices/outbox-wait/resend", "oscar", nil); rec.Code != http.StatusConflict {
		t.Errorf("pending notice: HTTP %d, want 409", rec.Code)
	}

	// No usable address in the register: nothing is queued.
	wrp := e.wrp(guardWRPA)
	good := wrp.Contact.Email
	wrp.Contact.Email = ""
	if err := e.fileRepo.SaveWRP(wrp); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(http.MethodPost, path, "oscar", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("no address: HTTP %d, want 400", rec.Code)
	}
	if rows := e.audit(notify.AuditNoticeResent, "outbox-typo"); len(rows) != 0 {
		t.Fatalf("an audit row was written by a refused action")
	}

	// The address is corrected in the register.
	wrp = e.wrp(guardWRPA)
	wrp.Contact.Email = "fixed@acme.example"
	if err := e.fileRepo.SaveWRP(wrp); err != nil {
		t.Fatal(err)
	}
	_ = good
	rec := e.do(http.MethodPost, path, "oscar", nil)
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "notice=resent") {
		t.Fatalf("HTTP %d to %s: %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	due, err := e.fileRepo.FetchDueOutbox(50)
	if err != nil {
		t.Fatal(err)
	}
	var copies []*model.OutboxMessage
	for _, m := range due {
		if m.ID != "outbox-typo" && m.Category == notify.CategoryLegalWRP {
			copies = append(copies, m)
		}
	}
	if len(copies) != 1 || len(copies[0].Recipients) != 1 || copies[0].Recipients[0] != "fixed@acme.example" || !copies[0].IsMandatory ||
		copies[0].WRPIdentifier != guardWRPA || copies[0].HistoryIndex != 0 || copies[0].BodyText != "Decision text of the day" || copies[0].Status != notify.OutboxPending {
		t.Fatalf("queued copies: %+v", copies)
	}
	rows := e.audit(notify.AuditNoticeResent, "outbox-typo")
	if len(rows) != 1 || rows[0].Actor != "oscar" || rows[0].Details["new_recipients"] != "fixed@acme.example" || rows[0].Details["new_notice_ids"] != copies[0].ID ||
		rows[0].Details["organisation"] != guardWRPA || rows[0].Details["recipient"] != "typo@acme.example" {
		t.Fatalf("audit rows: %+v", rows)
	}
	if strings.Contains(e.page(), "/operator/notices/outbox-typo/") {
		t.Errorf("the alert of the notice that was sent again is still shown")
	}
	// The first notice stays recorded, undelivered, with its error.
	undelivered, _ := e.fileRepo.ListUndeliveredMandatoryOutbox()
	foundOld := false
	for _, m := range undelivered {
		if m.ID == "outbox-typo" && m.Status == notify.OutboxRefused && m.ErrorMessage != "" {
			foundOld = true
		}
	}
	if !foundOld {
		t.Errorf("the first notice was changed")
	}
	// A second click does not queue a second copy.
	rec = e.do(http.MethodPost, path, "oscar", nil)
	if !strings.Contains(rec.Header().Get("Location"), "notice=already") {
		t.Errorf("second click: HTTP %d to %s", rec.Code, rec.Header().Get("Location"))
	}
	if again, _ := e.fileRepo.FetchDueOutbox(50); len(again) != len(due) {
		t.Errorf("a second copy was queued")
	}
}

const configFaultText = "mail configuration fault: 535 bad credentials"

// Two operators who send the same notice again at the same moment queue one copy.
func TestNoticeAlerts_ConcurrentResendQueuesOneCopy(t *testing.T) {
	e := newAlertEnv(t, nil)
	e.seedNotice("outbox-race", notify.CategoryLegalWRP, notify.OutboxRefused, "550 no such user", "typo@acme.example")
	wrp := e.wrp(guardWRPA)
	wrp.Contact.Email = "fixed@acme.example"
	if err := e.fileRepo.SaveWRP(wrp); err != nil {
		t.Fatal(err)
	}
	e.page() // the harness caches the CSRF token of the operator on its first request
	const callers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			e.do(http.MethodPost, "/operator/notices/outbox-race/resend", "oscar", nil)
		}()
	}
	close(start)
	wg.Wait()
	due, err := e.fileRepo.FetchDueOutbox(50)
	if err != nil {
		t.Fatal(err)
	}
	copies := 0
	for _, m := range due {
		if m.ID != "outbox-race" && m.Category == notify.CategoryLegalWRP {
			copies++
		}
	}
	if copies != 1 {
		t.Fatalf("%d copies were queued, want 1", copies)
	}
	if rows := e.audit(notify.AuditNoticeResent, "outbox-race"); len(rows) != 1 {
		t.Fatalf("%d audit rows, want 1", len(rows))
	}
}
