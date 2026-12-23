// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
)

const xssPayload = `<script>alert(1)</script><img src=x onerror=alert(2)>`

func assertNoRawPayload(t *testing.T, name, body string) {
	t.Helper()
	for _, bad := range []string{"<script>", "<img "} {
		if strings.Contains(body, bad) {
			t.Errorf("%s: HTML body contains raw %q", name, bad)
		}
	}
}

func TestHTMLBodies_EscapeDeclarantValues(t *testing.T) {
	for _, lang := range i18n.Codes() {
		wrp := &model.WRP{Identifier: xssPayload, LegalName: xssPayload, TradeName: xssPayload}
		w := buildWRPStatusEmail(brand{lang: lang, orgName: xssPayload}, "a@b.example", wrp, model.WRPStatusRegistered, model.WRPStatusSuspended,
			xssPayload, xssPayload, xssPayload, []string{xssPayload}, []string{"x@y.example"})
		assertNoRawPayload(t, lang+" wrp status", w.HTMLBody)

		p := buildProviderRevocationEmail(brand{lang: lang, orgName: xssPayload}, "a@b.example", xssPayload, xssPayload, time.Now(),
			[]string{xssPayload}, []string{xssPayload}, []string{"x@y.example"})
		assertNoRawPayload(t, lang+" provider", p.HTMLBody)

		req := &model.RegistrationRequest{RequestID: xssPayload, WRPIdentifier: xssPayload}
		req.Proposed.LegalName = xssPayload
		r, err := buildRequestStatusEmail(brand{lang: lang, orgName: xssPayload}, "a@b.example", req, model.ReqStatusUnderReview, model.ReqStatusRefused, xssPayload, "x@y.example", "https://reg.example")
		if err != nil {
			t.Fatal(err)
		}
		assertNoRawPayload(t, lang+" request", r.HTMLBody)

		c, err := buildCertificatesReadyEmail(brand{lang: lang, orgName: xssPayload}, "a@b.example", wrp, "x@y.example", "https://reg.example")
		if err != nil {
			t.Fatal(err)
		}
		assertNoRawPayload(t, lang+" certificates", c.HTMLBody)
		if !strings.Contains(c.TextBody, "wrp=%3Cscript%3E") {
			t.Errorf("%s: identifier not query-escaped in link: %q", lang, c.TextBody)
		}

		k := buildKeyDownloadedEmail(brand{lang: lang, orgName: xssPayload}, "a@b.example", wrp, xssPayload, "x@y.example")
		assertNoRawPayload(t, lang+" key", k.HTMLBody)
	}
}

func TestHTMLBodies_NoDoubleEscapeOfCatalogue(t *testing.T) {
	wrp := &model.WRP{Identifier: "A&B", LegalName: "Acme & Co"}
	p := buildProviderRevocationEmail(brand{lang: "en", orgName: ""}, "a@b.example", "A&B", "SUSPENDED", time.Now(), []string{"01"}, nil, []string{"x@y.example"})
	if strings.Contains(p.HTMLBody, "&amp;amp;") || !strings.Contains(p.HTMLBody, "A&amp;B") {
		t.Errorf("unexpected escaping in provider body")
	}
	c, _ := buildCertificatesReadyEmail(brand{lang: "en", orgName: ""}, "a@b.example", wrp, "x@y.example", "https://reg.example")
	if strings.Contains(c.HTMLBody, "&amp;amp;") || !strings.Contains(c.HTMLBody, "Acme &amp; Co") {
		t.Errorf("unexpected escaping in certificates body")
	}
}

func TestEncodeSubject(t *testing.T) {
	for _, in := range []string{"bad\r\nBcc: evil@example.org", "tab\there", "\x00nul", "caf\u00e9\r\nX: y"} {
		out := encodeSubject(in)
		// Only a folded line (CRLF followed by a space) may remain, and only inside an encoded word.
		if strings.ContainsAny(strings.ReplaceAll(out, "\r\n ", ""), "\r\n\x00\t") {
			t.Errorf("control characters kept in %q -> %q", in, out)
		}
	}
	if got := encodeSubject("plain subject"); got != "plain subject" {
		t.Errorf("plain subject changed: %q", got)
	}
	if got := encodeSubject("bad\r\nBcc: x"); strings.ContainsAny(got, "\r\n") {
		t.Errorf("line break survived: %q", got)
	}
	if got := encodeSubject("caf\u00e9"); !strings.HasPrefix(got, "=?UTF-8?") {
		t.Errorf("non-ASCII subject not encoded: %q", got)
	}
}

func TestPlaintextAllowed(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "127.0.0.1": true, "127.5.5.5": true, "::1": true, "[::1]": true,
		"127.evil.example": false, "localhost.evil.example": false, "mail.example.org": false, "10.0.0.1": false, "": false,
	} {
		if got := plaintextAllowed(host); got != want {
			t.Errorf("plaintextAllowed(%q) = %v, want %v", host, got, want)
		}
	}
}

// fakeSMTP is a minimal SMTP server (loopback) recording what it receives.
type fakeSMTP struct {
	ln        net.Listener
	startTLS  bool // advertise STARTTLS (and answer 454 to it)
	refuse    map[string]bool
	reply     string // reply to the refused recipients
	mu        sync.Mutex
	rcptOK    []string
	dataCount int

	greeting string            // first line sent on connect ("220 fake ESMTP" by default)
	replies  map[string]string // reply to a command (EHLO, AUTH, MAIL FROM, DATA), instead of the usual one
	helo     []string          // names given in EHLO
	bodies   []string          // the messages received (raw, after DATA)
}

// replyFor returns the configured reply for the command, or "".
func (f *fakeSMTP) replyFor(cmd string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for prefix, reply := range f.replies {
		if strings.HasPrefix(cmd, prefix) {
			return reply
		}
	}
	return ""
}

// set makes the server answer a command with reply from now on.
func (f *fakeSMTP) set(prefix, reply string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.replies == nil {
		f.replies = map[string]string{}
	}
	f.replies[prefix] = reply
}

func newFakeSMTP(t *testing.T, startTLS bool, refuse ...string) *fakeSMTP {
	t.Helper()
	return newFakeSMTPReply(t, startTLS, "550 no such user", refuse...)
}

// newFakeSMTPReply is newFakeSMTP with the reply given to the refused recipients
// ("550 …" is permanent, "451 …" is temporary).
func newFakeSMTPReply(t *testing.T, startTLS bool, reply string, refuse ...string) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	f := &fakeSMTP{ln: ln, startTLS: startTLS, refuse: map[string]bool{}, reply: reply}
	for _, r := range refuse {
		f.refuse[r] = true
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	f.mu.Lock()
	greeting := f.greeting
	f.mu.Unlock()
	if greeting == "" {
		greeting = "220 fake ESMTP"
	}
	w(greeting)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		if strings.HasPrefix(cmd, "EHLO") {
			f.mu.Lock()
			f.helo = append(f.helo, strings.TrimSpace(line[len("EHLO"):]))
			f.mu.Unlock()
		}
		if reply := f.replyFor(cmd); reply != "" {
			w(reply)
			continue
		}
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			if f.startTLS {
				w("250-fake")
				w("250 STARTTLS")
			} else {
				w("250 fake")
			}
		case strings.HasPrefix(cmd, "STARTTLS"):
			w("454 TLS not available")
		case strings.HasPrefix(cmd, "MAIL FROM"):
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO"):
			rcpt := strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>")
			if f.refuse[rcpt] {
				w(f.reply)
				continue
			}
			f.mu.Lock()
			f.rcptOK = append(f.rcptOK, rcpt)
			f.mu.Unlock()
			w("250 ok")
		case strings.HasPrefix(cmd, "DATA"):
			w("354 go")
			var body strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				body.WriteString(l)
			}
			f.mu.Lock()
			f.dataCount++
			f.bodies = append(f.bodies, body.String())
			f.mu.Unlock()
			w("250 queued")
		case strings.HasPrefix(cmd, "QUIT"):
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func (f *fakeSMTP) notifier() *SMTPNotifier {
	host, portStr, _ := net.SplitHostPort(f.ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return NewSMTPNotifier(config.SMTPConfig{Enabled: true, Host: host, Port: port, From: "reg@example.org"}, "", nil)
}

func TestSend_RefusedRecipientDoesNotAbort(t *testing.T) {
	f := newFakeSMTP(t, false, "bad@example.org")
	msg := EmailMessage{To: []string{"bad@example.org", "good@example.org"}, Subject: "s", TextBody: "t", HTMLBody: "<p>t</p>"}
	if err := f.notifier().Send(context.Background(), msg); err != nil {
		t.Fatalf("send failed: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rcptOK) != 1 || f.rcptOK[0] != "good@example.org" || f.dataCount != 1 {
		t.Fatalf("accepted=%v data=%d", f.rcptOK, f.dataCount)
	}
}

func TestSend_AllRecipientsRefusedFails(t *testing.T) {
	f := newFakeSMTP(t, false, "bad@example.org")
	msg := EmailMessage{To: []string{"bad@example.org"}, Subject: "s", TextBody: "t", HTMLBody: "<p>t</p>"}
	if err := f.notifier().Send(context.Background(), msg); err == nil {
		t.Fatal("expected an error when no recipient is accepted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dataCount != 0 {
		t.Fatal("message was sent without accepted recipient")
	}
}

func TestSend_StartTLSFailureAbortsInsteadOfSendingInClear(t *testing.T) {
	f := newFakeSMTP(t, true)
	msg := EmailMessage{To: []string{"good@example.org"}, Subject: "s", TextBody: "t", HTMLBody: "<p>t</p>"}
	if err := f.notifier().Send(context.Background(), msg); err == nil {
		t.Fatal("expected an error when STARTTLS fails")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dataCount != 0 {
		t.Fatal("message was sent in clear after STARTTLS failure")
	}
}
