// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package auth

import "net/http"

// SessionCookieValue returns the value of the session cookie that authenticated the request, the
// one from which its CSRF token is derived (see GetOrSetCSRFToken). A session cookie that the
// session middleware did not accept, such as a "session_token" planted next to an OIDC session,
// is never returned. Pages that print a CSRF token outside the handlers of pkg/auth (the sign-out
// button of the layout) must use this value and no other.
func SessionCookieValue(r *http.Request) string {
	return sessionCookieValue(r)
}
