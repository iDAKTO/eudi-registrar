// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository_test

import (
	"fmt"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// Discarding the files of a request empties their content and keeps the row.
func TestDiscardAttachmentData(t *testing.T) {
	for _, fx := range getRepoFixtures(t) {
		t.Run(fx.Name, func(t *testing.T) {
			repo, cleanup := fx.Setup(t)
			defer cleanup()
			reqID := fmt.Sprintf("req-discard-%d", time.Now().UnixNano())
			if err := repo.SaveRequest(&model.Request{RequestID: reqID, Type: model.ReqTypeCreate, Status: model.ReqStatusUnderReview, SubmittedBy: "alice", WRPIdentifier: "FR-SIREN-000000125"}); err != nil {
				t.Fatal(err)
			}
			pdf := []byte("%PDF-1.4 mandate")
			if err := repo.SaveAttachment(&model.Attachment{ID: "att-" + reqID, RequestID: reqID, Filename: "mandate.pdf", MIMEType: "application/pdf", SizeBytes: int64(len(pdf)), SHA256: "abc", Data: pdf}); err != nil {
				t.Fatal(err)
			}
			n, err := repo.DiscardAttachmentData(reqID)
			if err != nil || n != 1 {
				t.Fatalf("DiscardAttachmentData = %d, %v, want 1", n, err)
			}
			att, err := repo.GetAttachmentByRequest(reqID)
			if err != nil {
				t.Fatalf("the row must stay: %v", err)
			}
			if len(att.Data) != 0 || att.SizeBytes != 0 || att.Filename != "mandate.pdf" || att.SHA256 != "abc" {
				t.Errorf("content must go, the trace stay: %+v", att)
			}
			if n, err := repo.DiscardAttachmentData(reqID); err != nil || n != 0 {
				t.Errorf("a second discard = %d, %v, want 0", n, err)
			}
		})
	}
}
