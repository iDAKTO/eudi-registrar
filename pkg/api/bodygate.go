// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/ui"
)

// Large uploads. Only one route of the registrar takes a file: the registration form of the
// declarant (POST /declarant/new-request, multipart/form-data, with the mandate file). Its body
// may be as large as maxMultipartBodyBytes, for a signed-in declarant only, and only a few at a
// time: maxConcurrentUploads in total, maxUploadsPerAccount for one account and
// maxUploadsPerAddress for one client address. Beyond that the request is refused with 503 or 429
// and a Retry-After header, without its body being read. A request that would be refused anyway
// (no valid CSRF token) takes no slot, and a slot is given back when the sender stops sending for
// uploadIdleTimeout or when uploadTotalTimeout has passed.
const (
	maxConcurrentUploads = 8
	maxUploadsPerAccount = 1
	maxUploadsPerAddress = 3
	uploadRetryAfterSecs = 5
	uploadIdleTimeout    = 20 * time.Second
	uploadTotalTimeout   = 2 * time.Minute
	// uploadPeekLimit bounds what is read to find the CSRF token in the first field of the form.
	uploadPeekLimit = 64 << 10
)

// isUploadRoute reports whether the request is the registration form that carries a file.
func isUploadRoute(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == "/declarant/new-request" &&
		strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data")
}

// uploadSlots bounds the number of large uploads in progress.
type uploadSlots struct {
	mu         sync.Mutex
	total      int
	perAccount map[string]int
	perAddress map[string]int
}

func newUploadSlots() *uploadSlots {
	return &uploadSlots{perAccount: map[string]int{}, perAddress: map[string]int{}}
}

// acquire takes a slot for the account, coming from the client address. It returns the HTTP status
// to answer when none is free (0 when it was taken) and the function that gives the slot back.
func (u *uploadSlots) acquire(account, address string) (status int, release func()) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.perAccount[account] >= maxUploadsPerAccount || u.perAddress[address] >= maxUploadsPerAddress {
		return http.StatusTooManyRequests, nil
	}
	if u.total >= maxConcurrentUploads {
		return http.StatusServiceUnavailable, nil
	}
	u.total++
	u.perAccount[account]++
	u.perAddress[address]++
	return 0, func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.total--
		if u.perAccount[account]--; u.perAccount[account] <= 0 {
			delete(u.perAccount, account)
		}
		if u.perAddress[address]--; u.perAddress[address] <= 0 {
			delete(u.perAddress, address)
		}
	}
}

// deadlineBody moves the read deadline of the connection forward on every read: a sender that
// stops sending for idle loses the connection, and none may go on past end.
type deadlineBody struct {
	io.ReadCloser
	set  func(time.Time) error
	idle time.Duration
	end  time.Time
	now  func() time.Time
}

func (d *deadlineBody) Read(p []byte) (int, error) {
	dl := d.now().Add(d.idle)
	if dl.After(d.end) {
		dl = d.end
	}
	_ = d.set(dl)
	return d.ReadCloser.Read(p)
}

// uploadTokenRefused reports whether the request cannot carry a valid CSRF token, before it takes
// a slot. The token is read from the X-CSRF-Token header, or else from the fields of the form that
// come before its file (the registration form puts it first), within uploadPeekLimit bytes; what
// was read is given back to the body. A token that is neither in the header nor before the file
// counts as missing: a form of 12 MB is not read to look for it on behalf of a request that holds
// no slot.
func uploadTokenRefused(authSvc *auth.Service, r *http.Request) bool {
	if authSvc == nil {
		return false
	}
	if r.Header.Get("X-CSRF-Token") != "" {
		return !authSvc.ValidateCSRFHeader(r)
	}
	_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return true
	}
	orig := r.Body
	var seen bytes.Buffer
	mr := multipart.NewReader(io.LimitReader(io.TeeReader(orig, &seen), uploadPeekLimit), params["boundary"])
	token := ""
	for {
		part, err := mr.NextPart()
		if err != nil || part.FileName() != "" {
			break // the end of the form, or the file: the token comes before it
		}
		if part.FormName() == "csrf_token" {
			v, _ := io.ReadAll(io.LimitReader(part, 512))
			token = string(v)
			break
		}
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(&seen, orig), orig}
	return token == "" || !authSvc.ValidateCSRFToken(r, token)
}

// needsSession reports whether the path belongs to an area whose routes answer a request without
// a signed-in user by a redirect or a 401/403, without looking at its body.
func needsSession(path string) bool {
	return path != "/logout" && inAuthenticatedArea(path)
}

// bodyGate sits next to the routes, after the authentication middlewares, so it knows who the
// caller is before any handler reads the body:
//
//   - a request that changes state on a route of the signed-in areas, with no valid session,
//     gets an empty body: its handler answers (redirect, 401 or 403) as before and nothing of
//     what the caller sent is read;
//   - the registration form with a file keeps the large body limit only for a signed-in
//     declarant, who holds an upload slot while the request is served (a request without a valid
//     CSRF token is refused before it takes one); any other caller of that route has the small
//     limit;
//   - every other request keeps the small limit set by withBodyLimit.
func bodyGate(authSvc *auth.Service, next http.Handler) http.Handler {
	slots := newUploadSlots()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		user := auth.UserFromContext(r.Context())
		switch {
		case r.Method != http.MethodGet && r.Method != http.MethodHead && user == nil && needsSession(r.URL.Path):
			r.Body = http.NoBody
		case isUploadRoute(r):
			if user == nil || user.Role != model.RoleDeclarant {
				r.Body = http.MaxBytesReader(w, r.Body, maxDefaultBodyBytes)
				break
			}
			if uploadTokenRefused(authSvc, r) {
				http.Error(w, ui.CSRFInvalidText, http.StatusForbidden)
				return
			}
			status, release := slots.acquire(user.Username, clientKey(r))
			if status != 0 {
				w.Header().Set("Retry-After", strconv.Itoa(uploadRetryAfterSecs))
				http.Error(w, ui.UploadsBusyText, status)
				return
			}
			defer release()
			r.Body = &deadlineBody{ReadCloser: r.Body, set: http.NewResponseController(w).SetReadDeadline,
				idle: uploadIdleTimeout, end: time.Now().Add(uploadTotalTimeout), now: time.Now}
			r.Body = http.MaxBytesReader(w, r.Body, maxMultipartBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}
