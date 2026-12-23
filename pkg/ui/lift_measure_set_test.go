// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"testing"
)

// The lift that the portal receives is bound to the measures that its page listed: when another
// operator takes a measure on the same use after the page was drawn, the lift with the digest of that
// page is answered 409 and nothing is cleared. The page drawn again lists both measures, and the
// lift with its digest clears both.
func TestPortal_LiftWithAPageDrawnBeforeAnotherMeasureIsRefused(t *testing.T) {
	e := measureEnv(t)
	_, withdrawn := e.withdrawFirstUse()
	stale := e.liftDigest(guardWRPA, withdrawn)

	// Another operator withdraws the certificate of the same use through another intermediary.
	cur := e.wrp(guardWRPA).Clone()
	for _, c := range cur.Certificates {
		if c.ID == withdrawn {
			second := c
			second.ID = "second-withdrawn-certificate"
			second.SerialHex = ""
			second.IntermediaryID = "FR-SIREN-000000999"
			second.RevokedBy = "oscar-2"
			second.RevocationReasonCode = "keyCompromise"
			second.RevocationReason = "second operator: key stolen"
			cur.Certificates = append(cur.Certificates, second)
			break
		}
	}
	if err := e.fileRepo.SaveWRP(cur); err != nil {
		t.Fatal(err)
	}
	held := func() int {
		n := 0
		for _, c := range e.wrp(guardWRPA).Certificates {
			if c.OperatorHold {
				n++
			}
		}
		return n
	}
	before := held()
	if before != 2 {
		t.Fatalf("two measures stand, %d found", before)
	}
	lift := func(digest string) int {
		return e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "oscar",
			url.Values{"cert_id": {withdrawn}, "reason": {"reviewed"}, "content_digest": {digest}}).Code
	}
	if code := lift(stale); code != http.StatusConflict {
		t.Fatalf("a lift with the digest of a page drawn before the second measure: HTTP %d, want 409", code)
	}
	if held() != before {
		t.Errorf("the refused lift cleared a measure: %d left of %d", held(), before)
	}
	fresh := e.liftDigest(guardWRPA, withdrawn)
	if fresh == stale {
		t.Fatal("the digest of the page does not change with the measures it lists")
	}
	if code := lift(fresh); code != http.StatusSeeOther {
		t.Fatalf("the lift with the digest of the page that lists both measures: HTTP %d", code)
	}
	if held() != 0 {
		t.Errorf("both measures are cleared by the lift that listed them, %d left", held())
	}
}
