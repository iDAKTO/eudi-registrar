// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"bytes"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"eudi-registrar/pkg/i18n"
)

// Texts that the gates of the router write in plain text and that the themed page shows
// translated.
const (
	// UploadsBusyText is the answer when too many large uploads are in progress.
	UploadsBusyText = "Too many uploads in progress, try again shortly"
	// CSRFInvalidText is the answer to a form post whose anti-forgery token is invalid or missing.
	CSRFInvalidText = "Invalid or missing CSRF token"
	// ControlCharacterText is the answer to a form or an address that carries a NUL character.
	ControlCharacterText = "The request contains a control character (NUL), which is not accepted"
	// InvalidEncodingText is the answer to an address, a form or a declaration that carries bytes that
	// are not valid UTF-8.
	InvalidEncodingText = "The request contains text that is not valid UTF-8, which is not accepted"
)

// FormHasNUL reports whether a field of the parsed form of the request, or its name, holds a NUL
// character. The router makes this check for URL-encoded forms; a handler that parses a multipart
// form makes it after parsing.
func FormHasNUL(r *http.Request) bool {
	for name, values := range r.Form {
		if strings.IndexByte(name, 0) >= 0 {
			return true
		}
		for _, v := range values {
			if strings.IndexByte(v, 0) >= 0 {
				return true
			}
		}
	}
	return false
}

// FormIsUTF8 reports whether every field of the parsed form of the request, and its name, is valid
// UTF-8. The router makes this check for the forms it parses; a handler that parses a multipart
// form itself makes it after parsing, with FormHasNUL.
func FormIsUTF8(r *http.Request) bool {
	for name, values := range r.Form {
		if !utf8.ValidString(name) {
			return false
		}
		for _, v := range values {
			if !utf8.ValidString(v) {
				return false
			}
		}
	}
	if r.MultipartForm != nil {
		for field, headers := range r.MultipartForm.File {
			if !utf8.ValidString(field) {
				return false
			}
			for _, fh := range headers {
				if !utf8.ValidString(fh.Filename) {
					return false
				}
			}
		}
	}
	return true
}

// ThemedErrors answers an error that a handler wrote as plain text (http.Error, the default
// "404 page not found") with the themed, translated error page, when the caller is a browser that
// asked for HTML. A caller of the API (JSON, no Accept header, a script's "*/*") keeps the plain
// text, and so does every answer that is not plain text already (a themed page, JSON, a file).
func (h *UIHandler) ThemedErrors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		if !strings.Contains(r.Header.Get("Accept"), "text/html") {
			next.ServeHTTP(&varyOnError{ResponseWriter: w}, r)
			return
		}
		cw := &errorCapture{ResponseWriter: w}
		next.ServeHTTP(cw, r)
		if !cw.intercepted {
			return
		}
		h.renderErrorPage(w, r, cw.status, h.errorTitle(r, cw.status), h.errorMessage(r, cw.status, strings.TrimSpace(cw.body.String())), "")
	})
}

// addVaryAccept lists Accept in the Vary header of an error answer, once: the form of an error
// (plain text, or the themed page) depends on the Accept header of the request, so a cache must
// key it on it.
func addVaryAccept(h http.Header) {
	for _, v := range h.Values("Vary") {
		for _, f := range strings.Split(v, ",") {
			if f = strings.TrimSpace(f); f == "*" || strings.EqualFold(f, "Accept") {
				return
			}
		}
	}
	h.Add("Vary", "Accept")
}

// varyOnError marks the error answers of a request that did not ask for HTML: a browser that asks
// for the same address gets the themed page.
type varyOnError struct{ http.ResponseWriter }

func (v *varyOnError) WriteHeader(code int) {
	if code >= 400 {
		addVaryAccept(v.Header())
	}
	v.ResponseWriter.WriteHeader(code)
}

func (v *varyOnError) Write(b []byte) (int, error) { return v.ResponseWriter.Write(b) }

func (v *varyOnError) Flush() {
	if f, ok := v.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (v *varyOnError) Unwrap() http.ResponseWriter { return v.ResponseWriter }

// errorCapture holds back a plain-text error (status 400 and above) so that it can be shown as a page.
type errorCapture struct {
	http.ResponseWriter
	wroteHeader bool
	intercepted bool
	status      int
	body        bytes.Buffer
}

func (c *errorCapture) WriteHeader(code int) {
	if c.wroteHeader {
		return
	}
	c.wroteHeader = true
	if code >= 400 {
		addVaryAccept(c.Header())
	}
	if code >= 400 && strings.HasPrefix(c.Header().Get("Content-Type"), "text/plain") {
		c.intercepted, c.status = true, code
		return
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *errorCapture) Write(b []byte) (int, error) {
	if !c.wroteHeader {
		c.WriteHeader(http.StatusOK)
	}
	if c.intercepted {
		// An error message is short; nothing more is kept than a page can show.
		if c.body.Len() < 4096 {
			c.body.Write(b)
		}
		return len(b), nil
	}
	return c.ResponseWriter.Write(b)
}

func (c *errorCapture) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok && !c.intercepted {
		f.Flush()
	}
}

func (c *errorCapture) Unwrap() http.ResponseWriter { return c.ResponseWriter }

func (h *UIHandler) errorTitle(r *http.Request, status int) string {
	lang := h.lang(r)
	switch {
	case status == http.StatusNotFound:
		return i18n.T(lang, "server.error.title_not_found")
	case status == http.StatusMethodNotAllowed:
		return i18n.T(lang, "server.error.title_method_not_allowed")
	case status == http.StatusTooManyRequests:
		return i18n.T(lang, "server.error.title_too_many_requests")
	case status == http.StatusForbidden || status == http.StatusUnauthorized:
		return i18n.T(lang, "server.declarant.access_denied_title")
	case status >= 500:
		return i18n.T(lang, "server.error.internal_title")
	}
	return i18n.T(lang, "server.error.title_other")
}

// errorMessage translates the default texts of the standard library's router; the other
// messages were written in the language of the request already.
func (h *UIHandler) errorMessage(r *http.Request, status int, text string) string {
	lang := h.lang(r)
	switch {
	case status == http.StatusNotFound && (text == "" || text == "404 page not found"):
		return i18n.T(lang, "server.error.not_found")
	case status == http.StatusMethodNotAllowed && (text == "" || text == "Method Not Allowed"):
		return i18n.T(lang, "server.error.method_not_allowed")
	case status == http.StatusTooManyRequests && text != UploadsBusyText:
		return i18n.T(lang, "server.error.too_many_requests")
	case text == UploadsBusyText:
		return i18n.T(lang, "server.error.uploads_busy")
	case status == http.StatusForbidden && text == CSRFInvalidText:
		return i18n.T(lang, "server.error.csrf_invalid")
	case status == http.StatusBadRequest && text == ControlCharacterText:
		return i18n.T(lang, "server.operator.comment_invalid_characters")
	case status == http.StatusBadRequest && text == InvalidEncodingText:
		return i18n.T(lang, "server.error.invalid_encoding")
	case text == "":
		return i18n.T(lang, "server.error.title_other")
	}
	return text
}

// requestActionPath matches the address of an action on a request ("/operator/requests/{id}/decision").
var requestActionPath = regexp.MustCompile(`^/(operator|declarant)/requests/([A-Za-z0-9._-]+)/`)

// backToRequest returns the page of the request that a refused action was about, "" when the
// address is not an action on a request. The page it leads to applies its own access rules.
func backToRequest(r *http.Request) string {
	m := requestActionPath.FindStringSubmatch(r.URL.Path)
	if m == nil {
		return ""
	}
	return "/" + m[1] + "/requests/" + url.PathEscape(m[2])
}

// organisationActionPath matches the address of an action on an organisation: the operator's
// ("/operator/wrp/{id}/lifecycle") or the declarant's ("/declarant/wrp/{id}/suspend").
var organisationActionPath = regexp.MustCompile(`^/(operator|declarant)/wrp/([A-Za-z0-9._-]+)/`)

// backToOrganisation returns the page of the organisation that a refused action was about, "" when
// the address is not an action on an organisation. The page it leads to applies its own access
// rules.
func backToOrganisation(r *http.Request) string {
	m := organisationActionPath.FindStringSubmatch(r.URL.Path)
	if m == nil {
		return ""
	}
	if m[1] == "declarant" {
		return "/declarant/certificates?wrp=" + url.QueryEscape(m[2])
	}
	return "/operator/wrp/" + url.PathEscape(m[2])
}
