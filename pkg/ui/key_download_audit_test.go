// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// auditRefusingRepo cannot write the audit rows of the given actions.
type auditRefusingRepo struct {
	repository.Repository
	refuse map[string]bool
}

func (r auditRefusingRepo) LogAudit(e *model.AuditEntry) error {
	if r.refuse[e.Action] {
		return errors.New("the audit log is unavailable")
	}
	return r.Repository.LogAudit(e)
}

// brokenConnection accepts the headers and fails every write, like a client that
// closed the connection.
type brokenConnection struct{ *httptest.ResponseRecorder }

func (brokenConnection) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func keyDownloadForm(wrpID, serial string) url.Values {
	return url.Values{"wrp_id": {wrpID}, "serial_hex": {serial}, "format": {"pem"}}
}

// A private key is never exported without its audit row: when the row that starts the
// export cannot be written, nothing is sent and the key stays stored.
func TestKeyDownload_RefusedWhenTheAuditRowCannotBeWritten(t *testing.T) {
	e := setupGuardEnvWrapped(t, false, func(r repository.Repository) repository.Repository {
		return auditRefusingRepo{Repository: r, refuse: map[string]bool{"WRPAC_KEY_EXPORT_STARTED": true}}
	}, nil, nil)
	cert := e.activeCert(guardWRPA, "WRPAC")
	rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", keyDownloadForm(guardWRPA, cert.SerialHex))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("HTTP %d, want 500 and no key in the body", rec.Code)
	}
	if k, err := e.fileRepo.GetWRPACKeyEnc(guardWRPA, cert.SerialHex); err != nil || len(k) == 0 {
		t.Errorf("the key must stay stored when the export is refused: %v", err)
	}
	if rows := e.audit("WRPAC_KEY_DELIVERED_AND_PURGED", cert.SerialHex); len(rows) != 0 {
		t.Errorf("a refused export must not be recorded as delivered: %+v", rows)
	}
	// Once the log works again, the same download succeeds.
	ok := setupGuardEnv(t, false)
	okCert := ok.activeCert(guardWRPA, "WRPAC")
	if rec := ok.do(http.MethodPost, "/declarant/certificates/download-key", "alice", keyDownloadForm(guardWRPA, okCert.SerialHex)); rec.Code != http.StatusOK {
		t.Fatalf("control download: HTTP %d", rec.Code)
	}
}

// A delivered key leaves the row that started the export and the row of the delivery, and a date.
func TestKeyDownload_RecordsStartAndDelivery(t *testing.T) {
	e := setupGuardEnv(t, false)
	cert := e.activeCert(guardWRPA, "WRPAC")
	rec := e.do(http.MethodPost, "/declarant/certificates/download-key", "alice", keyDownloadForm(guardWRPA, cert.SerialHex))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatalf("HTTP %d", rec.Code)
	}
	for _, action := range []string{"WRPAC_KEY_EXPORT_STARTED", "WRPAC_KEY_DELIVERED_AND_PURGED"} {
		if rows := e.audit(action, cert.SerialHex); len(rows) != 1 {
			t.Errorf("%s: %d rows, want 1", action, len(rows))
		}
	}
	if rows := e.audit("WRPAC_KEY_CONSUMED_NOT_CONFIRMED", cert.SerialHex); len(rows) != 0 {
		t.Errorf("unexpected rows: %+v", rows)
	}
	// The rows of one download share a correlation identifier.
	started, delivered := e.audit("WRPAC_KEY_EXPORT_STARTED", cert.SerialHex), e.audit("WRPAC_KEY_DELIVERED_AND_PURGED", cert.SerialHex)
	if id := started[0].Details["correlation_id"]; id == "" || id != delivered[0].Details["correlation_id"] {
		t.Errorf("correlation identifiers differ or are empty: %q / %q", id, delivered[0].Details["correlation_id"])
	}
	if got := e.activeCert(guardWRPA, "WRPAC"); got.KeyDeliveredAt == nil {
		t.Error("the date of delivery is not stored")
	}
}

// A client that drops the connection has used up the only download: the record says that
// the key was consumed and the delivery is not confirmed, never "delivered", and no date
// of delivery is stored.
func TestKeyDownload_DroppedConnectionIsNotRecordedAsDelivered(t *testing.T) {
	e := setupGuardEnv(t, false)
	cert := e.activeCert(guardWRPA, "WRPAC")
	tok := e.token("alice")
	form := keyDownloadForm(guardWRPA, cert.SerialHex)
	form.Set("csrf_token", e.authSvc.GenerateCSRFToken(tok))
	req := httptest.NewRequest(http.MethodPost, "/declarant/certificates/download-key", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "session_token", Value: tok})
	e.router.ServeHTTP(brokenConnection{httptest.NewRecorder()}, req)

	if rows := e.audit("WRPAC_KEY_CONSUMED_NOT_CONFIRMED", cert.SerialHex); len(rows) != 1 || rows[0].Result != "FAILURE" || rows[0].Details["error"] == "" {
		t.Errorf("the consumed key is not recorded: %+v", rows)
	}
	if rows := e.audit("WRPAC_KEY_DELIVERED_AND_PURGED", cert.SerialHex); len(rows) != 0 {
		t.Errorf("a failed write is recorded as delivered: %+v", rows)
	}
	if got := e.activeCert(guardWRPA, "WRPAC"); got.KeyDeliveredAt != nil {
		t.Error("a date of delivery is stored for a key that was not delivered")
	}
	if _, err := e.fileRepo.GetWRPACKeyEnc(guardWRPA, cert.SerialHex); err == nil {
		t.Error("the key must be gone: it was consumed")
	}
}
