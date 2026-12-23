// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"container/list"
	"context"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// defaultPublicRateLimit is the number of anonymous requests per minute that one client address
// may send to the public routes (REGISTRAR_PUBLIC_RATE_LIMIT). 0 disables the limit.
const defaultPublicRateLimit = 120

const (
	rateWindow = time.Minute
	// maxRateClients bounds the memory of the limiter. When the table is full, the client whose
	// window is the oldest is dropped to make room: a new client always gets a counter of its
	// own, never a share of one counter with the others (a client that is dropped starts again
	// from zero, which a flood of new addresses can use to avoid the limit: the gateway in front
	// of the registrar is the control that holds, see README.md).
	maxRateClients = 10000
)

// rateLimiter counts requests per client in a fixed window. Its memory is bounded; the clients
// are kept in the order of their windows, so that the oldest is found at once.
type rateLimiter struct {
	mu      sync.Mutex
	limit   int
	clients map[string]*rateCount
	order   *list.List // *rateCount, the oldest window first
}

type rateCount struct {
	key   string
	start time.Time
	n     int
	elem  *list.Element
}

func newRateLimiter(limit int) *rateLimiter {
	return &rateLimiter{limit: limit, clients: make(map[string]*rateCount), order: list.New()}
}

// count adds one request of the client to its window and returns the window it was counted in,
// and whether the client is now over the limit (and the time left in the window).
func (l *rateLimiter) count(key string, now time.Time) (c *rateCount, over bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, found := l.clients[key]
	switch {
	case !found:
		if len(l.clients) >= maxRateClients {
			oldest := l.order.Front()
			if oldest != nil {
				old := l.order.Remove(oldest).(*rateCount)
				delete(l.clients, old.key)
			}
		}
		c = &rateCount{key: key, start: now}
		c.elem = l.order.PushBack(c)
		l.clients[key] = c
	case now.Sub(c.start) >= rateWindow:
		c.start, c.n = now, 0
		l.order.MoveToBack(c.elem)
	}
	c.n++
	if c.n > l.limit {
		return c, true, c.start.Add(rateWindow).Sub(now)
	}
	return c, false, 0
}

// refund takes back one request counted in the given window (a request whose credential turned
// out to be valid is not an anonymous one). A window that has ended is left as it is.
func (l *rateLimiter) refund(c *rateCount, start time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c.start.Equal(start) && c.n > 0 {
		c.n--
	}
}

// exhausted reports, without counting, whether the client has already used up its limit in the
// current window; it returns the time left in the window, or 0 when the client may go on.
func (l *rateLimiter) exhausted(key string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	c, found := l.clients[key]
	if !found || now.Sub(c.start) >= rateWindow || c.n < l.limit {
		return 0
	}
	return c.start.Add(rateWindow).Sub(now)
}

// allow counts one request of the client. When the limit is exceeded it returns false and the
// time to wait.
func (l *rateLimiter) allow(key string, now time.Time) (ok bool, retryAfter time.Duration) {
	_, over, wait := l.count(key, now)
	return !over, wait
}

// clientKey is the address the requests are counted for, as resolved by auth.ClientIP (the last
// value of X-Forwarded-For when the connection comes from a reverse proxy). An IPv6 address is
// counted by /64: a client usually holds a whole /64.
func clientKey(r *http.Request) string {
	ip := net.ParseIP(auth.ClientIP(r))
	if ip == nil {
		return auth.ClientIP(r)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// isPublicRoute reports whether the path belongs to the anonymous public routes: the register
// (GET /wrp...), the public pages of the portal (home, services, trust, policies, sign-in page),
// the policy, the keys, the revocation lists and the API description.
func isPublicRoute(path string) bool {
	switch {
	case path == "/wrp", path == "/", path == "/services", path == "/trust", path == "/login",
		path == "/registration-policy", path == "/accessibility", path == "/legal-notice",
		path == "/personal-data", path == "/cookies", path == "/api", path == "/api/",
		strings.HasPrefix(path, "/wrp/"), strings.HasPrefix(path, "/services/"),
		strings.HasPrefix(path, "/policies/"), strings.HasPrefix(path, "/.well-known/"),
		strings.HasPrefix(path, "/crl/"), strings.HasPrefix(path, "/status/"),
		strings.HasPrefix(path, "/certs/"), path == "/api/openapi.json":
		return true
	}
	return false
}

// isOIDCRoute reports whether the path is a sign-in route of an identity provider. Each call of
// the callback costs a request to the identity provider, so these routes have a limit of their own.
func isOIDCRoute(path string) bool {
	return strings.HasPrefix(path, "/oidc/")
}

// maxOIDCRateLimit is the highest number of requests per minute that one client address may send to
// the sign-in routes. The limit of the public routes is used when it is lower.
const maxOIDCRateLimit = 30

// hasAPIKeyBearer reports whether the request carries an "Authorization: Bearer rk_..." credential.
func hasAPIKeyBearer(r *http.Request) bool {
	parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
	return len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && strings.HasPrefix(strings.TrimSpace(parts[1]), auth.APIKeyPrefix)
}

// publicLimitKey carries, from the outer part of the limiter to the inner one, the count of a
// request that carries a credential.
type publicLimitKey struct{}

// pendingCount is the count of a request whose credential is not validated yet.
type pendingCount struct {
	lim        *rateLimiter
	window     *rateCount
	start      time.Time
	over       bool
	retryAfter time.Duration
}

// rateLimitedResponse writes the 429 answer.
func rateLimitedResponse(w http.ResponseWriter, wait time.Duration) {
	secs := int(wait/time.Second) + 1
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	http.Error(w, "Too many requests", http.StatusTooManyRequests)
}

// publicLimiter returns the two halves of the limit of the public routes.
//
// Every read of a public route is counted for the client address, whatever header or cookie it
// carries: a junk credential gains nothing. The first half (outer) refuses an anonymous request
// over the limit. A request that carries a credential cannot be told apart from an anonymous
// one until the credential is checked, which the authentication middlewares do: the outer half
// counts it and lets it through, and the second half (inner, placed after the middlewares, next
// to the routes) takes the count back when the session or the key was validated, and refuses the
// request with 429 when it was not and the client is over the limit. An API key or a session
// that the middlewares refuse never reaches the routes: its request stays counted. A request that
// carries an API key while its address is already over the limit is refused with 429 before the
// key is looked up, so that junk keys cost no database read past the limit.
func publicLimiter(limit int) (outer, inner func(http.Handler) http.Handler) {
	if limit <= 0 {
		pass := func(next http.Handler) http.Handler { return next }
		return pass, pass
	}
	lim := newRateLimiter(limit)
	oidcLim := newRateLimiter(min(limit, maxOIDCRateLimit))
	public := func(r *http.Request) bool {
		return (r.Method == http.MethodGet || r.Method == http.MethodHead) && isPublicRoute(r.URL.Path)
	}
	outer = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isOIDCRoute(r.URL.Path) && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodPost) {
				// Past the limit the request is refused here: it never reaches the identity provider.
				if ok, wait := oidcLim.allow(clientKey(r), time.Now()); !ok {
					rateLimitedResponse(w, wait)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if !public(r) {
				next.ServeHTTP(w, r)
				return
			}
			now := time.Now()
			window, over, wait := lim.count(clientKey(r), now)
			if r.Header.Get("Authorization") == "" && !hasSessionCookie(r) {
				if over {
					rateLimitedResponse(w, wait)
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if over && hasAPIKeyBearer(r) {
				// The address is over the limit: a key is not looked up (one database read each).
				rateLimitedResponse(w, wait)
				return
			}
			if over {
				// Nor is a session: past the limit no credential is looked up in the storage.
				r = r.WithContext(auth.RefuseSessionLookup(r.Context()))
			}
			pending := &pendingCount{lim: lim, window: window, start: window.start, over: over, retryAfter: wait}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), publicLimitKey{}, pending)))
		})
	}
	inner = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			pending, _ := r.Context().Value(publicLimitKey{}).(*pendingCount)
			if pending == nil {
				next.ServeHTTP(w, r)
				return
			}
			if auth.UserFromContext(r.Context()) != nil || auth.APIKeyFromContext(r.Context()) != nil {
				pending.lim.refund(pending.window, pending.start)
				next.ServeHTTP(w, r)
				return
			}
			if pending.over {
				rateLimitedResponse(w, pending.retryAfter)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	return outer, inner
}

// wrpListCacheTTL is how long the decoded register is reused by the public list. A change of the
// register shows in the list after at most this time.
const wrpListCacheTTL = 5 * time.Second

// wrpListCache holds the decoded register for a few seconds, so that anonymous calls of GET /wrp
// do not each load and decode every organisation. One call at a time reloads it, without holding
// the lock while it reads the database; the others that need it wait for that same read (and stop
// waiting when their own request ends). A failed read is not kept: the next call tries again.
// The list is shared: callers must not modify it or what it points to.
type wrpListCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	at      time.Time
	list    []*model.WalletRelyingParty
	loading *wrpListLoad
}

// wrpListLoad is one read of the register that several callers wait for.
type wrpListLoad struct {
	done chan struct{}
	list []*model.WalletRelyingParty
	err  error
}

func (c *wrpListCache) get(ctx context.Context, repo repository.Repository, now time.Time) ([]*model.WalletRelyingParty, error) {
	c.mu.Lock()
	if c.list != nil && now.Sub(c.at) < c.ttl {
		list := c.list
		c.mu.Unlock()
		return list, nil
	}
	load := c.loading
	if load == nil {
		load = &wrpListLoad{done: make(chan struct{})}
		c.loading = load
		go c.reload(repo, load, now)
	}
	c.mu.Unlock()

	select {
	case <-load.done:
		return load.list, load.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// reload reads the register and publishes the result; it holds no lock while it reads.
func (c *wrpListCache) reload(repo repository.Repository, load *wrpListLoad, now time.Time) {
	list, _, err := repo.ListWRPs(repository.WRPFilter{})
	if err == nil && list == nil {
		list = []*model.WalletRelyingParty{}
	}
	if err == nil {
		// The public list pages on the identifier: keep the cached list in that order.
		sort.SliceStable(list, func(i, j int) bool { return list[i].Identifier < list[j].Identifier })
	}
	c.mu.Lock()
	if err == nil {
		c.list, c.at = list, now
	}
	c.loading = nil
	c.mu.Unlock()
	load.list, load.err = list, err
	close(load.done)
}
