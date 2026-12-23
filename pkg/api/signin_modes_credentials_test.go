// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api_test

import (
	"net/http"
	"strconv"
	"testing"
)

// forwardedBasic is what the password gate of a pre-production proxy forwards: an Authorization
// header that the registrar does not read.
const forwardedBasic = "Basic YTpi"

// A gate in front of the registrar may forward its own Authorization header (Basic) on every
// request. The registrar does not read it, so it is not a credential that was refused: a signed-in
// user who loads many pages with their files from one address is never refused, with or without
// the header, and the session is still served afterwards without it.
func groupLimits_ForwardedAuthorizationHeaderLocksNobodyOut(t *testing.T, reg *signInRegister) {
	for _, role := range []string{"declarant", "operator"} {
		page := map[string]string{"declarant": "/declarant", "operator": "/operator"}[role]
		remote := freshRemote()
		for view := 1; view <= 12; view++ {
			req := reg.NewRequest(role, http.MethodGet, page, nil)
			req.RemoteAddr = remote
			req.Header.Set("Authorization", forwardedBasic)
			if code := reg.Serve(req).Code; code != http.StatusOK {
				t.Fatalf("%s, page view %d behind a gate that forwards Authorization: HTTP %d, want 200", role, view, code)
			}
			for i := 0; i < 6; i++ {
				freq := reg.NewRequest(role, http.MethodGet, "/static/idakto/idakto.css", nil)
				freq.RemoteAddr = remote
				freq.Header.Set("Authorization", forwardedBasic)
				if code := reg.Serve(freq).Code; code != http.StatusOK {
					t.Fatalf("%s, page view %d, static file %d behind a gate that forwards Authorization: HTTP %d, want 200 (a header the registrar does not read must not count as a refused credential)", role, view, i+1, code)
				}
			}
		}
		req := reg.NewRequest(role, http.MethodGet, page, nil)
		req.RemoteAddr = remote
		if code := reg.Serve(req).Code; code != http.StatusOK {
			t.Errorf("%s, page without the header after the walk: HTTP %d, want 200: the session was forgotten", role, code)
		}
	}
}

// An anonymous visitor behind the same gate reads the public pages and the files of the site, and
// reaches the sign-in routes, from one address.
func groupLimits_AnonymousVisitorBehindAGateCanBrowseAndSignIn(t *testing.T, reg *signInRegister) {
	remote := freshRemote()
	do := func(target string) int {
		req := reg.NewRequest("anonymous", http.MethodGet, target, nil)
		req.RemoteAddr = remote
		req.Header.Set("Authorization", forwardedBasic)
		return reg.Serve(req).Code
	}
	for view := 1; view <= 10; view++ {
		for _, target := range []string{"/", "/cookies", "/static/idakto/idakto.css", "/static/idakto/idakto.css", "/favicon.ico", "/logo-idakto.png"} {
			if code := do(target); code != http.StatusOK {
				t.Fatalf("anonymous behind a gate, view %d, %s: HTTP %d, want 200", view, target, code)
			}
		}
	}
	// 31 more files: past the bound of refused credentials, which this header must not use up.
	for i := 0; i < 31; i++ {
		if code := do("/static/idakto/idakto.css"); code != http.StatusOK {
			t.Fatalf("anonymous behind a gate, file %d after the pages: HTTP %d, want 200", i+1, code)
		}
	}
	if code := do("/login"); code != http.StatusOK {
		t.Errorf("sign-in page behind a gate: HTTP %d, want 200", code)
	}
	if code := do("/declarant"); code != http.StatusSeeOther {
		t.Errorf("a portal page behind a gate, not signed in: HTTP %d, want a 303 to the sign-in page", code)
	}
	if code := do("/oidc/unknown/login"); code == http.StatusTooManyRequests {
		t.Errorf("a sign-in route behind a gate: HTTP 429")
	}
}

// The bound on junk credentials holds on every kind of route, in both modes: a junk bearer token
// and a junk API key are refused credentials; from the 31st in a minute from one address the
// request is answered 429 before the credential is looked up, and the 30th is not. The public
// routes have their own, wider bound (the public limit), and still stop it.
func groupLimits_JunkBearerAndKeyAreBoundedOnEveryKindOfRoute(t *testing.T, reg *signInRegister) {
	routes := []struct {
		kind, path string
		bound      int // requests answered before the first 429
	}{
		{"static", "/static/idakto/idakto.css", 30},
		{"portal", "/declarant", 30},
		{"api", "/api/requests", 30},
		{"public", "/cookies", 120},
	}
	for _, route := range routes {
		for _, prefix := range []string{"Bearer junk-token-", "Bearer rk_junk-key-"} {
			remote := freshRemote()
			first429 := 0
			for i := 1; i <= route.bound+2 && first429 == 0; i++ {
				req := reg.NewRequest("anonymous", http.MethodGet, route.path, nil)
				req.RemoteAddr = remote
				req.Header.Set("Authorization", prefix+strconv.Itoa(i))
				if reg.Serve(req).Code == http.StatusTooManyRequests {
					first429 = i
				}
			}
			if first429 != route.bound+1 {
				t.Errorf("%s route %s with %q: first 429 at request %d, want %d (30 pass, the 31st is refused)", route.kind, route.path, prefix+"N", first429, route.bound+1)
			}
		}
	}
}

// A signed-in user whose address has used up its refused credentials is still served while a
// header that the registrar does not read arrives on the files of the page: the accepted session
// is not forgotten.
func groupLimits_ForwardedHeaderDoesNotMakeTheLimiterForgetASession(t *testing.T, reg *signInRegister) {
	remote := freshRemote()
	get := func(role, path, header string) int {
		req := reg.NewRequest(role, http.MethodGet, path, nil)
		req.RemoteAddr = remote
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		return reg.Serve(req).Code
	}
	if code := get("declarant", "/declarant", forwardedBasic); code != http.StatusOK {
		t.Fatalf("first page: HTTP %d, want 200", code)
	}
	for i := 0; i < 40; i++ {
		get("junk-cookie", "/declarant", "")
	}
	if code := get("junk-cookie", "/declarant", ""); code != http.StatusTooManyRequests {
		t.Fatalf("setup: the address is not locked: HTTP %d", code)
	}
	for i := 0; i < 5; i++ {
		get("declarant", "/static/idakto/idakto.css", forwardedBasic)
	}
	if code := get("declarant", "/declarant", forwardedBasic); code != http.StatusOK {
		t.Errorf("the signed-in user, after files with the forwarded header, from a locked address: HTTP %d, want 200", code)
	}
}

// A caller of the API whose key (or, in mock mode, bearer token) was accepted from an address is
// still served when someone else behind that address has used up its refused credentials, and a
// refused key from that address is not.
func groupLimits_AcceptedKeyIsNotLockedOutByJunkFromTheSameAddress(t *testing.T, reg *signInRegister) {
	roles := []string{"api-key"}
	if reg.Mode == "mock" {
		roles = append(roles, "mock-bearer")
	}
	for _, role := range roles {
		remote := freshRemote()
		get := func(who, path string) int {
			req := reg.NewRequest(who, http.MethodGet, path, nil)
			req.RemoteAddr = remote
			return reg.Serve(req).Code
		}
		if code := get(role, "/api/requests"); code == http.StatusUnauthorized || code == http.StatusTooManyRequests {
			t.Fatalf("%s: first call HTTP %d: the credential of this role is not accepted", role, code)
		}
		for i := 0; i < 40; i++ {
			req := reg.NewRequest("anonymous", http.MethodGet, "/api/requests", nil)
			req.RemoteAddr = remote
			req.Header.Set("Authorization", "Bearer rk_junk-"+strconv.Itoa(i))
			reg.Serve(req)
		}
		req := reg.NewRequest("anonymous", http.MethodGet, "/api/requests", nil)
		req.RemoteAddr = remote
		req.Header.Set("Authorization", "Bearer rk_junk-more")
		if code := reg.Serve(req).Code; code != http.StatusTooManyRequests {
			t.Fatalf("setup: the address is not locked: HTTP %d", code)
		}
		if code := get(role, "/api/requests"); code == http.StatusTooManyRequests || code == http.StatusUnauthorized {
			t.Errorf("%s accepted from the address a moment ago, after junk from the same address: HTTP %d, want it served", role, code)
		}
	}
}

// A header that the registrar does not read is not a credential at all: when someone else behind
// the address has used up its refused credentials, a visitor who is not signed in and whose
// requests carry the header of the gate still gets the files of the site and the sign-in page, as
// a visitor without the header does.
func groupLimits_ForwardedHeaderIsNotACredentialAtALockedAddress(t *testing.T, reg *signInRegister) {
	remote := freshRemote()
	get := func(role, path, header string) int {
		req := reg.NewRequest(role, http.MethodGet, path, nil)
		req.RemoteAddr = remote
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		return reg.Serve(req).Code
	}
	for i := 0; i < 40; i++ {
		get("junk-cookie", "/declarant", "")
	}
	if code := get("junk-cookie", "/declarant", ""); code != http.StatusTooManyRequests {
		t.Fatalf("setup: the address is not locked: HTTP %d", code)
	}
	for _, path := range []string{"/static/idakto/idakto.css", "/favicon.ico", "/login"} {
		if code := get("anonymous", path, ""); code != http.StatusOK {
			t.Errorf("%s without any header, from a locked address: HTTP %d, want 200", path, code)
		}
		if code := get("anonymous", path, forwardedBasic); code != http.StatusOK {
			t.Errorf("%s with the header of the gate, from a locked address: HTTP %d, want 200", path, code)
		}
	}
	// A bearer token is a credential: it stays refused there.
	if code := get("anonymous", "/static/idakto/idakto.css", "Bearer "+strconv.Itoa(1234567)); code != http.StatusTooManyRequests {
		t.Errorf("a junk bearer token from a locked address: HTTP %d, want 429", code)
	}
}
