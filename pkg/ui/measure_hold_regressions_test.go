// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// listsDown makes the publication of the status list fail while it is set, as an unreachable signer
// does.
type listsDown struct {
	repository.Repository
	down *atomic.Bool
}

func (l *listsDown) SaveStatusList(rec *model.StatusListRecord) error {
	if l.down.Load() {
		return errors.New("simulated failure of the publication")
	}
	return l.Repository.SaveStatusList(rec)
}

// The portal withdraws a certificate although the lists cannot be published at that moment: the
// operator is told that the certificate is withdrawn and the publication is pending (not that the
// withdrawal failed, which would invite a second try that is refused), and the audit row exists with
// the role of whoever acted, an administrator included.
func TestPortal_WithdrawalWhenThePublicationFailsIsReportedAndAudited(t *testing.T) {
	for _, who := range []struct{ user, role string }{{"oscar", model.RoleOperator}, {"ada", model.RoleAdmin}} {
		who := who
		t.Run(who.user, func(t *testing.T) {
			var down atomic.Bool
			e := setupGuardEnvWrapped(t, false, nil, func(r repository.Repository) repository.Repository { return &listsDown{Repository: r, down: &down} }, nil, func(h *ui.UIHandler) {
				h.SetNotifier(notifytest.New())
			})
			var cert string
			for _, c := range e.wrp(guardWRPA).Certificates {
				if c.Type == "WRPRC" && c.Status == "VALID" {
					cert = c.ID
				}
			}
			if cert == "" {
				t.Fatal("no registration certificate")
			}
			down.Store(true)
			rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", who.user, url.Values{"cert_id": {cert}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"abuse of the intended use"}})
			down.Store(false)
			if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "success=") ||
				!strings.Contains(rec.Header().Get("Location"), "publication_pending") {
				t.Errorf("a withdrawal that is committed is reported as withdrawn with the publication pending: HTTP %d, Location %q", rec.Code, rec.Header().Get("Location"))
			}
			rows := e.audit("REVOKE_SINGLE_CERTIFICATE", cert)
			if len(rows) != 1 || rows[0].Role != who.role || rows[0].Actor != who.user {
				t.Errorf("one audit row with the role of the actor (%s) expected, got %d: %+v", who.role, len(rows), rows)
			}
		})
	}
}

// The page of an organisation whose use is withdrawn through several certificates says that the lift
// clears all of them together; a use withdrawn once does not carry the sentence.
func TestPortal_LiftPageSaysWhenSeveralMeasuresAreLiftedTogether(t *testing.T) {
	e := measureEnv(t)
	_, withdrawn := e.withdrawFirstUse()
	page := func() string {
		rec := e.do(http.MethodGet, "/operator/wrp/"+guardWRPA, "oscar", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("operator page: HTTP %d", rec.Code)
		}
		return rec.Body.String()
	}
	const sentence = "lifts all of them together"
	if strings.Contains(page(), sentence) {
		t.Fatalf("a use withdrawn once must not carry the sentence")
	}
	cur := e.wrp(guardWRPA).Clone()
	for _, c := range cur.Certificates {
		if c.ID == withdrawn {
			dup := c
			dup.ID = "second-withdrawn-certificate"
			dup.SerialHex = ""
			dup.IntermediaryID = "FR-SIREN-000000999"
			cur.Certificates = append(cur.Certificates, dup)
			break
		}
	}
	if err := e.fileRepo.SaveWRP(cur); err != nil {
		t.Fatal(err)
	}
	body := page()
	if !strings.Contains(body, sentence) || !strings.Contains(body, "FR-SIREN-000000999") {
		t.Errorf("the page of a use withdrawn through two certificates must say that the lift clears both and name them")
	}
}
