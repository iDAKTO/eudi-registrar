// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"
)

// The text of a relay's reply reaches the logs and the error of a send. The reply is written by
// someone else's server: a multi-line reply that carries a forged log line or a terminal escape
// sequence must stay inside one quoted log line. What keeps it so today is the standard library
// (net/textproto prints the text of a reply with %q, and net/smtp returns that error); the test
// fails if a change of the library, or of the way the errors are wrapped, lets a raw line break
// or escape character through.
func TestRelayReplyCannotForgeALogLine(t *testing.T) {
	const hostile = "550-no such user\r\n550-2006/01/02 15:04:05 [NOTIFY-OK] forged line\r\n550 end \x1b[31mRED\x1b[0m"
	for _, command := range []string{"RCPT", "MAIL FROM", "DATA"} {
		t.Run(command, func(t *testing.T) {
			f := newFakeSMTP(t, false)
			f.set(command, hostile)
			var logs bytes.Buffer
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })

			err := f.notifier().Send(context.Background(), EmailMessage{To: []string{"someone@example.org"}, Subject: "s", TextBody: "t", HTMLBody: "<p>t</p>"})
			if err == nil {
				t.Fatal("the hostile reply must fail the send")
			}
			texts := []string{err.Error(), logs.String()}
			if !strings.Contains(logs.String(), "forged line") && !strings.Contains(err.Error(), "forged line") {
				t.Fatal("the reply text is not in the error or the log: the test checks nothing")
			}
			for _, text := range texts {
				if strings.Contains(text, "\x1b") {
					t.Errorf("a raw escape character reached the output: %q", text)
				}
			}
			if strings.Contains(err.Error(), "\n") || strings.Contains(err.Error(), "\r") {
				t.Errorf("the error of a send holds a raw line break: %q", err.Error())
			}
			for _, line := range strings.Split(logs.String(), "\n") {
				if strings.Contains(line, "forged line") && !strings.Contains(line, "[NOTIFY-ERROR]") {
					t.Errorf("the text of a reply started a log line of its own: %q", line)
				}
			}
		})
	}
}
