// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"container/list"
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/auth"
)

// maxFailedCredentialsPerMinute is the number of requests per minute that one client address may
// send with a credential that is refused (a junk API key, bearer token or session cookie) to the
// routes that are not public. The limit of the public routes is used when it is lower.
const maxFailedCredentialsPerMinute = 30

const (
	// knownCredentialTTL is how long a credential that was accepted is remembered by the limiter.
	knownCredentialTTL = 5 * time.Minute
	// maxKnownCredentials bounds the memory of that table.
	maxKnownCredentials = 10000
)

// knownCredentials remembers, by a hash, the credentials (session cookies, keys) that the
// limiter has seen accepted lately. An address that has used up its refused credentials still
// serves them: the colleagues of a caller who sends junk, behind the same address, are not locked
// out as long as their credential was accepted from that address in the last knownCredentialTTL.
// A credential that was not (a fresh sign-in, a key on its first use) is answered 429 like junk
// for as long as the address keeps sending refused credentials: a credential is not looked up
// past the bound to tell a valid one from junk, because that look-up is what the bound protects
// the storage from. A junk credential is never in the table, so it costs no look-up past the
// bound. The table forgets the oldest credential first when it is full.
type knownCredentials struct {
	mu    sync.Mutex
	order *list.List // of *knownEntry, the oldest first
	seen  map[[32]byte]*list.Element
}

type knownEntry struct {
	digest [32]byte
	at     time.Time
}

func newKnownCredentials() *knownCredentials {
	return &knownCredentials{order: list.New(), seen: map[[32]byte]*list.Element{}}
}

// credentialSource names one credential of a request as the limiter tells it apart: a session
// cookie (its name and value) or the Authorization header.
func cookieSource(name, value string) string { return "cookie\x00" + name + "\x00" + value }
func headerSource(value string) string       { return "authorization\x00" + value }

// credentialSources lists the credentials that the request presents: each session cookie and the
// Authorization header, one entry each, so that a value that no middleware reads and that varies
// from one request to the next is never part of the key of one that was accepted.
func credentialSources(r *http.Request) []string {
	var out []string
	for _, name := range sessionCookieNames {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			out = append(out, cookieSource(name, c.Value))
		}
	}
	if h := r.Header.Get("Authorization"); h != "" {
		out = append(out, headerSource(h))
	}
	return out
}

// credentialDigest identifies a credential as sent from the client address of the request: a
// credential seen accepted from one address earns nothing from another.
func credentialDigest(r *http.Request, source string) [32]byte {
	return sha256.Sum256([]byte(clientKey(r) + "\x00" + source))
}

// acceptedCredential returns the credential that authenticated the request: the one a
// middleware accepted, not the others the request happens to carry. "" when none did.
func acceptedCredential(r *http.Request) string {
	ctx := r.Context()
	if auth.UserFromContext(ctx) == nil {
		return ""
	}
	if auth.APIKeyFromContext(ctx) == nil {
		if binding := auth.CookieSessionFromContext(ctx); binding != "" {
			for _, name := range sessionCookieNames {
				if c, err := r.Cookie(name); err == nil && c.Value == binding {
					return cookieSource(name, binding)
				}
			}
			return ""
		}
	}
	if h := r.Header.Get("Authorization"); h != "" {
		return headerSource(h)
	}
	return ""
}

func (k *knownCredentials) add(id string, now time.Time) { k.addDigest(sha256.Sum256([]byte(id)), now) }

func (k *knownCredentials) has(id string, now time.Time) bool {
	return k.hasDigest(sha256.Sum256([]byte(id)), now)
}

func (k *knownCredentials) addDigest(d [32]byte, now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if el, ok := k.seen[d]; ok { // seen again: the newest
		el.Value.(*knownEntry).at = now
		k.order.MoveToBack(el)
		return
	}
	for k.order.Len() >= maxKnownCredentials {
		k.drop(k.order.Front()) // the oldest: what has expired is at the front
	}
	k.seen[d] = k.order.PushBack(&knownEntry{digest: d, at: now})
}

func (k *knownCredentials) drop(el *list.Element) {
	delete(k.seen, el.Value.(*knownEntry).digest)
	k.order.Remove(el)
}

func (k *knownCredentials) hasDigest(d [32]byte, now time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	el, ok := k.seen[d]
	if !ok {
		return false
	}
	if now.Sub(el.Value.(*knownEntry).at) >= knownCredentialTTL {
		k.drop(el)
		return false
	}
	return true
}

func (k *knownCredentials) forget(d [32]byte) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if el, ok := k.seen[d]; ok {
		k.drop(el)
	}
}

func (k *knownCredentials) size() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.order.Len()
}

// credentialAttempt records, for one request, which credential was accepted. The part of the
// limiter next to the routes fills it in once the authentication middlewares have run.
type credentialAttempt struct {
	accepted   bool
	credential string // see acceptedCredential
}

type credentialAttemptKey struct{}

// noteCredentialOutcome is called next to the routes, after the authentication middlewares: a
// request that arrives there with a signed-in user had a valid credential, and the credential that
// authenticated it is the one the limiter remembers. A request that is not signed in counts as
// refused only when a credential was actually looked up and rejected by a middleware (a session
// cookie, a key), or when it carries a bearer token that no middleware accepted: a session cookie
// that no middleware looked up (a static file) is not refused, because nothing was checked, and an
// Authorization header of another scheme (Basic, added by a gate in front of the registrar) is not
// a credential the registrar reads.
func noteCredentialOutcome(r *http.Request) {
	if a, _ := r.Context().Value(credentialAttemptKey{}).(*credentialAttempt); a != nil {
		a.accepted = auth.UserFromContext(r.Context()) != nil
		if a.accepted {
			a.credential = acceptedCredential(r)
		}
	}
}

// carriesBearerToken reports whether the Authorization header is "Bearer <something>": the
// only scheme the registrar reads (API keys, and the tokens of the mock sign-in).
func carriesBearerToken(r *http.Request) bool {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	return ok && strings.EqualFold(scheme, "Bearer") && strings.TrimSpace(token) != ""
}

// credentialLimiter limits the refused credentials of each client address on the routes that are
// not public (the public routes have their own limit): once an address has sent
// maxFailedCredentialsPerMinute of them within a minute, every request that carries a credential
// is answered 429 before the credential is looked up, so that junk keys and junk cookies cost no
// storage read past the bound. Requests without a credential are not concerned. limit is the
// limit of the public routes; 0 disables this one too.
func credentialLimiter(limit int) func(http.Handler) http.Handler {
	if limit <= 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	lim := newRateLimiter(min(limit, maxFailedCredentialsPerMinute))
	known := newKnownCredentials()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ordinary := (r.Method == http.MethodGet || r.Method == http.MethodHead) && isPublicRoute(r.URL.Path)
			// A header of another scheme (Basic, added by a gate in front of the registrar) is
			// not a credential: such a request is treated like one that carries none.
			if ordinary || isOIDCRoute(r.URL.Path) || (!carriesBearerToken(r) && !hasSessionCookie(r)) {
				next.ServeHTTP(w, r)
				return
			}
			key := clientKey(r)
			sources := credentialSources(r)
			if wait := lim.exhausted(key, time.Now()); wait > 0 && !knownAny(known, r, sources) {
				rateLimitedResponse(w, wait)
				return
			}
			attempt := &credentialAttempt{}
			ctx, lookup := auth.WithCredentialLookup(context.WithValue(r.Context(), credentialAttemptKey{}, attempt))
			next.ServeHTTP(w, r.WithContext(ctx))
			switch {
			case attempt.accepted:
				if attempt.credential != "" {
					known.addDigest(credentialDigest(r, attempt.credential), time.Now())
				}
			case lookup.Refused():
				// A credential was looked up and refused: it is not accepted any more.
				for _, src := range sources {
					known.forget(credentialDigest(r, src))
				}
				lim.allow(key, time.Now())
			case carriesBearerToken(r):
				lim.allow(key, time.Now())
			}
		})
	}
}

// knownAny reports whether one of the credentials of the request was seen accepted from its address.
func knownAny(known *knownCredentials, r *http.Request, sources []string) bool {
	now := time.Now()
	for _, src := range sources {
		if known.hasDigest(credentialDigest(r, src), now) {
			return true
		}
	}
	return false
}
