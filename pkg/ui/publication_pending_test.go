// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"eudi-registrar/pkg/config"
	"eudi-registrar/pkg/notify/notifytest"
	"eudi-registrar/pkg/repository"
	"eudi-registrar/pkg/ui"
)

// The banner of a withdrawal whose publication is pending says when the registrar tries again: the
// interval of the periodic check, which is a setting, not a number of the code. It does not promise
// "shortly".
func TestPortal_PendingPublicationBannerSaysTheCheckInterval(t *testing.T) {
	for _, interval := range []time.Duration{15 * time.Minute, 5 * time.Minute, 90 * time.Second} {
		interval := interval
		t.Run(interval.String(), func(t *testing.T) {
			var down atomic.Bool
			e := setupGuardEnvWrapped(t, false, nil, func(r repository.Repository) repository.Repository { return &listsDown{Repository: r, down: &down} },
				func(c *config.Config) { c.CRL.CheckInterval = interval }, func(h *ui.UIHandler) { h.SetNotifier(notifytest.New()) })
			var cert string
			for _, c := range e.wrp(guardWRPA).Certificates {
				if c.Type == "WRPRC" && c.Status == "VALID" {
					cert = c.ID
				}
			}
			down.Store(true)
			rec := e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/revoke-cert", "oscar", url.Values{"cert_id": {cert}, "reason_code": {"privilegeWithdrawn"}, "reason_text": {"abuse of the intended use"}})
			down.Store(false)
			loc := rec.Header().Get("Location")
			if rec.Code != http.StatusSeeOther || !strings.Contains(loc, "publication_pending") {
				t.Fatalf("HTTP %d, Location %q", rec.Code, loc)
			}
			minutes := int((interval + time.Minute - 1) / time.Minute)
			if want := fmt.Sprintf("arg=%d", minutes); !strings.Contains(loc, want) {
				t.Errorf("the banner carries the check interval (%s), Location %q has no %q", interval, loc, want)
			}
			page := e.do(http.MethodGet, loc, "oscar", nil)
			body := page.Body.String()
			if page.Code != http.StatusOK || !strings.Contains(body, fmt.Sprintf("within %d min at most", minutes)) {
				t.Errorf("the page says within %d min at most: HTTP %d", minutes, page.Code)
			}
			if strings.Contains(body, "shortly") {
				t.Error("the banner still promises \"shortly\"")
			}
		})
	}
}
