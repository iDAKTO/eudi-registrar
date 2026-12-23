// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"errors"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// unreadableRowRepo lists requests the way PostgreSQL does when a row cannot be decoded: the
// readable rows come with an error, unless the caller asks to skip unreadable rows.
type unreadableRowRepo struct{ repository.Repository }

func (r unreadableRowRepo) ListRequests(f repository.RequestFilter) ([]*model.Request, int, error) {
	rows, total, err := r.Repository.ListRequests(f)
	if err != nil || f.SkipUnreadable {
		return rows, total, err
	}
	return rows, total + 1, errors.New("request req-unreadable cannot be read")
}

// The file of an abandoned request is discarded even when another request of the same
// organisation cannot be read: that request is skipped, the listing is not given up.
func TestDiscardMandateFileSkipsAnUnreadableRequest(t *testing.T) {
	file, err := repository.NewFileRepository(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const id = "req-abandoned"
	req := &model.Request{RequestID: id, Type: model.ReqTypeCreate, Status: model.ReqStatusAbandoned, SubmittedBy: "alice", WRPIdentifier: "FR-SIREN-000000125"}
	if err := file.SaveRequest(req); err != nil {
		t.Fatal(err)
	}
	pdf := []byte("%PDF-1.4 mandate")
	if err := file.SaveAttachment(&model.Attachment{ID: "att-" + id, RequestID: id, Filename: "mandate.pdf", MIMEType: "application/pdf", SizeBytes: int64(len(pdf)), SHA256: "abc", Data: pdf}); err != nil {
		t.Fatal(err)
	}
	h, err := NewUIHandler(unreadableRowRepo{file}, "http://localhost:8080", "idakto")
	if err != nil {
		t.Fatal(err)
	}
	h.discardMandateFile(req)
	att, err := file.GetAttachmentByRequest(id)
	if err != nil || att == nil || len(att.Data) != 0 {
		t.Errorf("the file of the abandoned request is still stored: %+v, %v", att, err)
	}
}
