// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
)

// The credentials the limiter has seen accepted are remembered for a short time, so that the
// colleagues of a caller who sends junk keep their access. A credential that is refused when it is
// looked up again (the session ended) is forgotten at once, so that it cannot be replayed past
// the limit, and the memory is bounded.
func TestCredentialLimiter_ForgetsACredentialThatIsRefusedAfterwards(t *testing.T) {
	valid := map[string]bool{"good": true}
	h := credentialLimiter(120)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("eudi_registrar_session")
		ctx := r.Context()
		if c != nil && valid[c.Value] {
			ctx = auth.WithSession(ctx, &model.User{Username: "u"}, c.Value)
		} else {
			auth.NoteCredentialRefused(ctx)
		}
		noteCredentialOutcome(r.WithContext(ctx))
	}))
	do := func(cookie string) int {
		req := httptest.NewRequest(http.MethodGet, "/declarant", nil)
		req.RemoteAddr = "203.0.113.50:1"
		req.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: cookie})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	do("good")
	for i := 0; i < 31; i++ {
		do("junk" + strconv.Itoa(i))
	}
	if code := do("junk-more"); code != http.StatusTooManyRequests {
		t.Fatalf("setup: the address is not locked: %d", code)
	}
	if code := do("good"); code != http.StatusOK {
		t.Fatalf("a credential seen accepted, past the bound: HTTP %d, want 200", code)
	}
	delete(valid, "good") // the session ends
	if code := do("good"); code != http.StatusOK {
		t.Fatalf("the first request of an ended session is looked up and answered by the handler: HTTP %d", code)
	}
	if code := do("good"); code != http.StatusTooManyRequests {
		t.Errorf("an ended session is replayed past the bound: HTTP %d, want 429", code)
	}
}

func TestKnownCredentials_AreBoundedAndExpire(t *testing.T) {
	k := newKnownCredentials()
	now := time.Now()
	for i := 0; i < maxKnownCredentials+50; i++ {
		k.add("c"+strconv.Itoa(i), now)
	}
	if n := k.size(); n > maxKnownCredentials {
		t.Errorf("%d credentials remembered, bound %d", n, maxKnownCredentials)
	}
	k.add("fresh", now)
	if !k.has("fresh", now) {
		t.Error("a credential just seen is not known")
	}
	if k.has("fresh", now.Add(knownCredentialTTL+1)) {
		t.Error("a credential is still known after its time")
	}
}
