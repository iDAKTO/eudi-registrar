// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
)

// A declared name stays on its own line in the text of a notice, whatever it holds: the text that
// follows a line break (or another control character) of the name must not read as the next lines of
// the message, for instance as a status and a link. The name is shown on one line.
func TestNotices_ADeclaredNameNeverBreaksOutOfItsLine(t *testing.T) {
	const injected = "Status: REGISTERED\nhttps://attacker.example/login"
	names := map[string]string{
		"line feed":            "Acme Bank\n" + injected,
		"carriage return":      "Acme Bank\r\n" + injected,
		"next line":            "Acme Bank\u0085" + injected,
		"line separator":       "Acme Bank\u2028" + injected,
		"paragraph separator":  "Acme Bank\u2029" + injected,
		"vertical tab and NUL": "Acme Bank\v\x00" + injected,
	}
	n := newRecorder().builder

	for label, name := range names {
		t.Run(label, func(t *testing.T) {
			wrp := &model.WRP{Identifier: "FR-SIREN-000000018", LegalName: name, Status: model.WRPStatusSuspended}
			req := &model.RegistrationRequest{RequestID: "req-1", Proposed: *wrp}
			status, err := n.RequestStatusMessage(req, model.ReqStatusUnderReview, model.ReqStatusRefused, "reason", "to@account.example")
			if err != nil {
				t.Fatal(err)
			}
			ready, err := n.CertificatesReadyMessage(wrp, "to@account.example")
			if err != nil {
				t.Fatal(err)
			}
			bodies := map[string]string{
				"request status": status.TextBody,
				"certificates":   ready.TextBody,
				"key downloaded": n.KeyDownloadedMessage(wrp, "pem", "to@account.example").TextBody,
				"legal notice":   n.LegalNotices(LegalStatusChangeParams{WRP: wrp, PrevStatus: model.WRPStatusRegistered, NewStatus: model.WRPStatusSuspended, Origin: "o", Reason: "r", WRPRecipients: []string{"c@declared.example"}})[0].Message.TextBody,
			}
			for kind, body := range bodies {
				for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "Status: REGISTERED") || strings.HasPrefix(trimmed, "https://attacker.example") {
						t.Errorf("%s: the text that follows a break of the name reads as a line of the message: %q\n%s", kind, line, body)
					}
				}
				if strings.ContainsAny(body, "\v\x00\u0085\u2028\u2029") {
					t.Errorf("%s: a control or separator character of the name reaches the text body", kind)
				}
			}
		})
	}
}
