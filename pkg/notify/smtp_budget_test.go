// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
)

// endlessServer answers with an endless multi-line reply, at the greeting or after
// the first command, and counts the bytes it managed to write.
func endlessServer(t *testing.T, afterGreeting bool) (addr string, written *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	written = new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				flood := func(code string) {
					line := []byte(code + "-" + strings.Repeat("x", 500) + "\r\n")
					_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
					for {
						n, err := c.Write(line)
						written.Add(int64(n))
						if err != nil {
							return
						}
					}
				}
				if !afterGreeting {
					flood("220")
					return
				}
				_, _ = c.Write([]byte("220 hello\r\n"))
				if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
					return
				}
				flood("250")
			}()
		}
	}()
	return ln.Addr().String(), written
}

func TestSend_EndlessReplyIsCutAsTemporaryError(t *testing.T) {
	for name, afterGreeting := range map[string]bool{"greeting": false, "ehlo reply": true} {
		t.Run(name, func(t *testing.T) {
			addr, written := endlessServer(t, afterGreeting)
			host, portStr, _ := net.SplitHostPort(addr)
			port, _ := strconv.Atoi(portStr)
			n := NewSMTPNotifier(config.SMTPConfig{Enabled: true, Host: host, Port: port, From: "reg@example.org"}, "", nil)
			start := time.Now()
			err := n.Send(context.Background(), EmailMessage{To: []string{"a@example.org"}, Subject: "s", TextBody: "t", HTMLBody: "<p>t</p>"})
			if err == nil {
				t.Fatal("expected an error")
			}
			if !errors.Is(err, errReplyTooLarge) {
				t.Fatalf("error = %v, want the byte budget error", err)
			}
			if errors.Is(err, ErrMailConfiguration) || errors.Is(err, ErrRefused) {
				t.Fatalf("a cut attempt must stay a temporary error: %v", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("took %v", d)
			}
			// The client stopped reading: the server cannot have written much more than
			// the budget plus what the socket buffers hold.
			time.Sleep(200 * time.Millisecond)
			if w := written.Load(); w > 16<<20 {
				t.Fatalf("server wrote %d bytes before being cut", w)
			}
		})
	}
}

func TestStoredErrorIsShortAndPrintable(t *testing.T) {
	long := errors.New("550 " + strings.Repeat("é", 2000) + "\x00\x1b[31m\r\nnext")
	got := storedError(long)
	if len(got) > maxStoredError {
		t.Fatalf("stored error is %d bytes", len(got))
	}
	for _, r := range got {
		if r < ' ' || r == 0x7f {
			t.Fatalf("control character %q in %q", r, got)
		}
	}
	if s := storedError(errors.New("short\x00one")); s != "short one" {
		t.Fatalf("got %q", s)
	}
	if storedError(nil) != "" {
		t.Fatal("nil error")
	}
}
