// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

// Revoking a certificate that is not the organisation's, or of an organisation that does not
// exist, is a plain "not found" with nothing changed, not an internal error; revoking one that
// is already revoked is a conflict.
func TestOperatorRevokeCert_UnknownCertificateIsNotFound(t *testing.T) {
	e := setupGuardEnv(t, false)
	otherAC := e.activeCert(guardWRPB, "WRPAC")
	otherRC := e.activeCert(guardWRPB, "WRPRC")
	ownAC := e.activeCert(guardWRPA, "WRPAC")
	form := func(cert string) url.Values {
		return url.Values{"cert_id": {cert}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"test"}}
	}
	before := map[string]any{"a": e.wrp(guardWRPA).Certificates, "b": e.wrp(guardWRPB).Certificates}

	for name, tc := range map[string]struct{ path, cert string }{
		"serial of another organisation": {guardWRPA, otherAC.SerialHex},
		"id of another organisation":     {guardWRPA, otherRC.ID},
		"unknown certificate":            {guardWRPA, "does-not-exist"},
		"unknown organisation":           {"FR-SIREN-999999999", ownAC.SerialHex},
	} {
		rec := e.do(http.MethodPost, "/operator/wrp/"+tc.path+"/revoke-cert", "oscar", form(tc.cert))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: HTTP %d, want 404: %s", name, rec.Code, rec.Body.String())
		}
	}
	after := map[string]any{"a": e.wrp(guardWRPA).Certificates, "b": e.wrp(guardWRPB).Certificates}
	if !reflect.DeepEqual(before, after) {
		t.Error("a refused revocation changed the certificates")
	}

	// The legitimate case still works, and a second revocation is a conflict.
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", form(ownAC.SerialHex)); rec.Code != http.StatusSeeOther {
		t.Fatalf("revoking an own certificate: HTTP %d, want 303", rec.Code)
	}
	if rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", form(ownAC.SerialHex)); rec.Code != http.StatusConflict {
		t.Errorf("revoking twice: HTTP %d, want 409", rec.Code)
	}
}
