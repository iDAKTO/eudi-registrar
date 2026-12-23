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

// sessionHandlerOf imitates the session middleware of one sign-in mode: only the session cookie
// of that mode is looked up; any other cookie and any Authorization header that is not an API key
// is ignored, so a request that carries them next to a valid session is still accepted.
func sessionHandlerOf(cookieName string, valid map[string]bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if c, err := r.Cookie(cookieName); err == nil {
			if valid[c.Value] {
				ctx = auth.WithSession(ctx, &model.User{Username: "u"}, c.Value)
			} else {
				auth.NoteCredentialRefused(ctx)
			}
		}
		noteCredentialOutcome(r.WithContext(ctx))
	})
}

func limiterRequest(h http.Handler, addr, cookieName, value string, extra func(*http.Request)) int {
	req := httptest.NewRequest(http.MethodGet, "/declarant", nil)
	req.RemoteAddr = addr
	if cookieName != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: value})
	}
	if extra != nil {
		extra(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// An account holder who sends their valid session with a varying value that the middleware
// ignores (a cookie of the other sign-in mode, a bearer token that is not an API key) must not fill
// the table of accepted credentials: the table holds what the middleware accepted, so a colleague
// who was accepted from an address is not forgotten, whatever the others send.
func TestCredentialLimiter_IgnoredValuesDoNotFlushTheTableOfAcceptedCredentials(t *testing.T) {
	cases := []struct {
		name   string
		vary   func(i int, req *http.Request)
		cookie string
	}{
		{"a cookie of the other mode", func(i int, req *http.Request) {
			req.AddCookie(&http.Cookie{Name: "session_token", Value: "junk-" + strconv.Itoa(i)})
		}, "eudi_registrar_session"},
		{"a bearer token that is not a key", func(i int, req *http.Request) {
			req.Header.Set("Authorization", "Bearer junk-"+strconv.Itoa(i))
		}, "eudi_registrar_session"},
		{"a cookie of the other mode (mock)", func(i int, req *http.Request) {
			req.AddCookie(&http.Cookie{Name: "eudi_registrar_session", Value: "junk-" + strconv.Itoa(i)})
		}, "session_token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			valid := map[string]bool{"victim": true, "attacker": true}
			h := credentialLimiter(120)(sessionHandlerOf(tc.cookie, valid))
			const office, elsewhere = "203.0.113.60:1", "198.51.100.60:1"
			if code := limiterRequest(h, office, tc.cookie, "victim", nil); code != http.StatusOK {
				t.Fatalf("setup: the victim's first request: %d", code)
			}
			for i := 0; i < 31; i++ { // the office uses up its refused credentials
				limiterRequest(h, office, tc.cookie, "junk"+strconv.Itoa(i), nil)
			}
			if code := limiterRequest(h, office, tc.cookie, "junk-more", nil); code != http.StatusTooManyRequests {
				t.Fatalf("setup: the office is not locked: %d", code)
			}
			if code := limiterRequest(h, office, tc.cookie, "victim", nil); code != http.StatusOK {
				t.Fatalf("setup: the victim is refused while the entry is there: %d", code)
			}
			// The attacker is signed in, from another address, and varies a value that is ignored.
			for i := 0; i < 4*maxKnownCredentials; i++ {
				limiterRequest(h, elsewhere, tc.cookie, "attacker", func(req *http.Request) { tc.vary(i, req) })
			}
			if code := limiterRequest(h, office, tc.cookie, "victim", nil); code != http.StatusOK {
				t.Errorf("the victim accepted from the office is refused after %d requests with varying ignored values: HTTP %d, want 200 (the table of accepted credentials was flushed)", 4*maxKnownCredentials, code)
			}
		})
	}
}

// When the table is full, it forgets the oldest credential first, not an arbitrary one.
func TestKnownCredentials_EvictsTheOldestFirst(t *testing.T) {
	k := newKnownCredentials()
	base := time.Now()
	k.add("oldest", base)
	for i := 1; i < maxKnownCredentials; i++ {
		k.add("c"+strconv.Itoa(i), base.Add(time.Duration(i)*time.Millisecond))
	}
	at := base.Add(time.Minute)
	k.add("newest", at)
	if k.size() > maxKnownCredentials {
		t.Fatalf("%d credentials, bound %d", k.size(), maxKnownCredentials)
	}
	if k.has("oldest", at) {
		t.Errorf("the oldest credential is still known when the table is full: an arbitrary one was dropped instead")
	}
	for _, id := range []string{"c1", "c" + strconv.Itoa(maxKnownCredentials-1), "newest"} {
		if !k.has(id, at) {
			t.Errorf("%s was dropped although it is not the oldest", id)
		}
	}
	// What has expired goes before anything is dropped for room, and a credential seen again is
	// the newest again.
	k = newKnownCredentials()
	k.add("expired", base)
	k.add("refreshed", base)
	for i := 0; i < maxKnownCredentials-2; i++ {
		k.add("f"+strconv.Itoa(i), base.Add(knownCredentialTTL/2+time.Duration(i)*time.Millisecond))
	}
	k.add("refreshed", base.Add(knownCredentialTTL/2+time.Second))
	at = base.Add(knownCredentialTTL + time.Second)
	k.add("one-more", at)
	if k.has("expired", at) {
		t.Errorf("an expired credential is known")
	}
	if !k.has("refreshed", at) {
		t.Errorf("a credential seen again lately was dropped as if it were old")
	}
}
