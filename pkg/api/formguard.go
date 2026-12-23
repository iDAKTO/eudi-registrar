// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"unicode/utf8"

	"eudi-registrar/pkg/auth"
	"eudi-registrar/pkg/ui"
)

// refuseNULInput answers 400 to a request that carries a NUL character, or bytes that are not valid
// UTF-8, in its path or in its query string, and a NUL character, for a signed-in caller, in the name or the value of a field of a form (URL-encoded or
// multipart/form-data) or in the name of an uploaded file. No page or form has a use for that
// character, PostgreSQL cannot store it (the write would fail with an internal error) and the file
// storage would keep it; a text that is not UTF-8 would be refused by PostgreSQL in a look-up as
// well. It is not checked in forms and bodies (only the address is). refusing it here, next to the routes, gives every route of the portal the
// same answer on both storages, whatever fields its handler reads.
//
// The form of a caller who is not signed in is not parsed: its body is not read before a handler
// decides to. The one route that takes a file (the registration form, see isUploadRoute) is not
// parsed here either, because its body may be large and the upload gate bounds it: its handler
// checks the fields and the name of the file after parsing (ui.FormHasNUL). A JSON body is checked
// where it is decoded (see declarationControlCharacter).
func refuseNULInput(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.IndexByte(r.URL.Path, 0) >= 0 || (strings.Contains(r.URL.RawQuery, "%00") && valuesHaveNUL(r.URL.Query())) {
			http.Error(w, ui.ControlCharacterText, http.StatusBadRequest)
			return
		}
		if !utf8.ValidString(r.URL.Path) || (r.URL.RawQuery != "" && !valuesAreUTF8(r.URL.Query())) {
			http.Error(w, ui.InvalidEncodingText, http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && auth.UserFromContext(r.Context()) != nil && !isUploadRoute(r) {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			// The size of the body is bounded by the body limit of the route. A form that cannot be
			// parsed is left to the handler, which reads what could be parsed, as it did before.
			switch {
			case err != nil:
			case mediaType == "application/x-www-form-urlencoded":
				_ = r.ParseForm()
				if valuesHaveNUL(r.PostForm) {
					http.Error(w, ui.ControlCharacterText, http.StatusBadRequest)
					return
				}
				if !valuesAreUTF8(r.PostForm) {
					http.Error(w, ui.InvalidEncodingText, http.StatusBadRequest)
					return
				}
			case mediaType == "multipart/form-data":
				// What the handler reads afterwards is this same parsed form.
				_ = r.ParseMultipartForm(maxDefaultBodyBytes)
				if form := r.MultipartForm; form != nil && (valuesHaveNUL(form.Value) || filesHaveNUL(form.File)) {
					http.Error(w, ui.ControlCharacterText, http.StatusBadRequest)
					return
				}
				if form := r.MultipartForm; form != nil && (!valuesAreUTF8(form.Value) || !filesAreUTF8(form.File)) {
					http.Error(w, ui.InvalidEncodingText, http.StatusBadRequest)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// valuesAreUTF8 reports whether every name and value is valid UTF-8.
func valuesAreUTF8(values map[string][]string) bool {
	for name, vs := range values {
		if !utf8.ValidString(name) {
			return false
		}
		for _, v := range vs {
			if !utf8.ValidString(v) {
				return false
			}
		}
	}
	return true
}

// filesAreUTF8 reports whether the name of every uploaded file, and of its field, is valid UTF-8.
func filesAreUTF8(files map[string][]*multipart.FileHeader) bool {
	for field, headers := range files {
		if !utf8.ValidString(field) {
			return false
		}
		for _, h := range headers {
			if !utf8.ValidString(h.Filename) {
				return false
			}
		}
	}
	return true
}

// filesHaveNUL reports whether the name of an uploaded file, or the name of its field, holds a NUL.
func filesHaveNUL(files map[string][]*multipart.FileHeader) bool {
	for field, headers := range files {
		if strings.IndexByte(field, 0) >= 0 {
			return true
		}
		for _, h := range headers {
			if strings.IndexByte(h.Filename, 0) >= 0 {
				return true
			}
		}
	}
	return false
}

func valuesHaveNUL(values map[string][]string) bool {
	for name, list := range values {
		if strings.IndexByte(name, 0) >= 0 {
			return true
		}
		for _, v := range list {
			if strings.IndexByte(v, 0) >= 0 {
				return true
			}
		}
	}
	return false
}
