// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/model"
)

// requireJSON guards a state-changing JSON endpoint:
//
//   - the body must be declared as application/json (415 otherwise), so that a cross-site form
//     or a "simple" cross-origin request cannot reach the handler;
//   - when the request is authenticated by a browser session cookie, it must carry the CSRF token
//     of that session in the X-CSRF-Token header (403 otherwise). Requests authenticated by an API
//     key or a bearer token are not browser sessions and are not concerned by the CSRF rule;
//     anonymous requests continue to the handler, which answers 401.
func requireJSON(authSvc *auth.Service, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || !strings.EqualFold(mt, "application/json") {
			jsonGuardError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		if auth.CookieSessionFromContext(r.Context()) != "" {
			if authSvc == nil || !authSvc.ValidateCSRFHeader(r) {
				jsonGuardError(w, http.StatusForbidden, "A request authenticated by a session cookie must carry the X-CSRF-Token header of that session")
				return
			}
		}
		next(w, r)
	}
}

func jsonGuardError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// decodeDeclaration reads the JSON body of a declaration and decodes it into dst. The nesting of
// the body is bounded first (model.MaxDeclarationJSONDepth): a record that nests arrays up to the
// decoder's own limit would be stored one level deeper and could never be read again. It returns
// the status and the message to answer, or 0 when dst is filled. A body with trailing data is
// refused, and with strict an unknown field too.
func decodeDeclaration(body io.Reader, dst any, strict bool) (status int, message string) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return http.StatusBadRequest, fmt.Sprintf("invalid JSON body: %v", err)
	}
	// The decoder would replace bytes that are not UTF-8 and the registrar would store a text that
	// the caller did not send.
	if !utf8.Valid(raw) {
		return http.StatusBadRequest, "invalid JSON body: the body is not valid UTF-8"
	}
	if err := model.CheckJSONDepth(raw, model.MaxDeclarationJSONDepth); err != nil {
		return http.StatusBadRequest, fmt.Sprintf("the declaration is nested more than %d levels deep", model.MaxDeclarationJSONDepth)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return http.StatusBadRequest, fmt.Sprintf("invalid JSON body: %v", err)
	}
	if dec.More() {
		return http.StatusBadRequest, "invalid JSON body: a single JSON object is expected"
	}
	return 0, ""
}
