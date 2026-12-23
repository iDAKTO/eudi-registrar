// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"net/http"
	"time"

	"eudi-registrar/pkg/auth"
)

// filingsPerMinute is the number of requests per minute that one signed-in account may send to
// the routes that file a registration request (POST /wrp and the portal form).
const filingsPerMinute = 10

// filingLimiter counts the filings of each signed-in account, whatever the client address, and
// answers 429 beyond filingsPerMinute. A request without a signed-in user is passed on: the
// handler refuses it. The counters are in memory, per process.
type filingLimiter struct {
	lim *rateLimiter
}

func newFilingLimiter(perMinute int) *filingLimiter {
	return &filingLimiter{lim: newRateLimiter(perMinute)}
}

func (f *filingLimiter) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u := auth.UserFromContext(r.Context()); u != nil {
			if ok, wait := f.lim.allow("account:"+u.Username, time.Now()); !ok {
				rateLimitedResponse(w, wait)
				return
			}
		}
		next(w, r)
	}
}

// wrapIfValid is wrap for a route whose handler refuses a request that fails a check (the CSRF
// check of the portal form): a request that fails valid is passed on without being counted, so
// that a page of another site cannot use up the quota of a signed-in declarant. The handler
// refuses it as before.
func (f *filingLimiter) wrapIfValid(valid func(*http.Request) bool, next http.HandlerFunc) http.HandlerFunc {
	counted := f.wrap(next)
	return func(w http.ResponseWriter, r *http.Request) {
		if valid != nil && !valid(r) {
			next(w, r)
			return
		}
		counted(w, r)
	}
}
