// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"eudi-registrar/pkg/model"
	"eudi-registrar/pkg/repository"
)

// fileMandateRequest files a creation request as carol with a mandate file,
// through the wizard, and returns the request.
func fileMandateRequest(t *testing.T, e *guardEnv, fileName string, content []byte) *model.Request {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for k, v := range map[string]string{
		"csrf_token":            e.authSvc.GenerateCSRFToken(e.token("carol")),
		"confirm_accuracy":      "true",
		"identifier_type":       "SIREN",
		"identifier_val":        "000000026",
		"legal_name":            "Nouvelle Societe",
		"country":               "FR",
		"site_url":              "https://www.example.test",
		"contact_email":         "contact@example.test",
		"rep_name":              "Carol Martin",
		"rep_role":              "Managing Director",
		"rep_email":             "carol@example.test",
		"rep_phone":             "+33 1 99 00 00 00",
		"mandate_ref":           "Mandate 2026-01",
		"no_other_registration": "on",
		"service_name":          "Onboarding",
		"entitlements":          "Service_Provider",
		"purpose":               "Account opening",
		"policy_url":            "https://www.example.test/privacy",
		"claims":                "family_name",
		"cred_format":           "dc+sd-jwt",
		"cred_type":             "urn:eudi:pid:1",
	} {
		_ = w.WriteField(k, v)
	}
	part, err := w.CreateFormFile("mandate_file", fileName)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(content)
	_ = w.Close()

	req := httptest.NewRequest(http.MethodPost, "/declarant/new-request", &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: "session_token", Value: e.token("carol")})
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("filing the request: HTTP %d: %s", rec.Code, rec.Body.String())
	}
	reqs, _, _ := e.fileRepo.ListRequests(repository.RequestFilter{WRPIdentifier: "FR-SIREN-000000026"})
	if len(reqs) != 1 {
		t.Fatalf("%d requests, want 1", len(reqs))
	}
	return reqs[0]
}

// The operator's view of a mandate file serves what a declarant uploaded: it
// must never run as a page of the registrar, whatever the file is.
func TestOperatorMandateView_FileIsSandboxed(t *testing.T) {
	e := setupGuardEnv(t, false)
	pdf := []byte("%PDF-1.4\n<script>alert(1)</script>\n%%EOF")
	req := fileMandateRequest(t, e, "mandate.pdf", pdf)

	rec := e.do(http.MethodGet, "/operator/requests/"+req.RequestID+"/mandate", "oscar", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("mandate view: HTTP %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/pdf" {
		t.Errorf("Content-Type %q", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("Content-Security-Policy %q does not sandbox the file", csp)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Errorf("Cache-Control %q", got)
	}
	// The download leaves an audit row, as through the API.
	if rows := e.audit("REQUEST_MANDATE_DOWNLOADED", req.RequestID); len(rows) != 1 || rows[0].Actor != "oscar" {
		t.Errorf("audit rows of the download = %+v, want one by oscar", rows)
	}
	// The PDF is served as an attachment, under a name the server chose.
	if cd := rec.Header().Get("Content-Disposition"); cd != "attachment; filename=mandate-"+req.RequestID+".pdf" {
		t.Errorf("a PDF mandate must be an attachment with a server-chosen name: %q", cd)
	}

	// The generated statement shown when there is no file is sandboxed as well.
	bare := e.seedRequest("req-no-file", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	rec = e.do(http.MethodGet, "/operator/requests/"+bare.RequestID+"/mandate", "oscar", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Errorf("statement: HTTP %d, Content-Security-Policy %q", rec.Code, rec.Header().Get("Content-Security-Policy"))
	}

	// A PDF is never framed (a browser does not run its viewer in a sandboxed frame): the
	// review page offers a download link instead of the frame.
	for _, theme := range shippedThemes() {
		t.Setenv("REGISTRAR_BRAND_MODE", theme)
		e2 := setupGuardEnv(t, false)
		r2 := fileMandateRequest(t, e2, "mandate.pdf", pdf)
		page := e2.do(http.MethodGet, "/operator/requests/"+r2.RequestID, "oscar", nil)
		if page.Code != http.StatusOK {
			t.Fatalf("[%s] review page: HTTP %d", theme, page.Code)
		}
		if regexp.MustCompile(`(?s)<iframe[^>]*/mandate`).MatchString(page.Body.String()) {
			t.Errorf("[%s] a PDF mandate is framed", theme)
		}
		if !strings.Contains(page.Body.String(), `href="/operator/requests/`+r2.RequestID+`/mandate"`) {
			t.Errorf("[%s] the review page has no link to download the PDF", theme)
		}
	}

	// An image is shown inline, in a frame that is sandboxed.
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 32)...)
	for _, theme := range shippedThemes() {
		t.Setenv("REGISTRAR_BRAND_MODE", theme)
		e3 := setupGuardEnv(t, false)
		r3 := fileMandateRequest(t, e3, "mandate.png", png)
		img := e3.do(http.MethodGet, "/operator/requests/"+r3.RequestID+"/mandate", "oscar", nil)
		if img.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(img.Header().Get("Content-Disposition"), "inline") ||
			!strings.Contains(img.Header().Get("Content-Security-Policy"), "sandbox") || img.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("[%s] image mandate headers: %v", theme, img.Header())
		}
		// The file is not loaded until the operator asks for it: opening the review page leaves
		// no "downloaded" row, and the page offers a link instead of a frame.
		before := len(e3.audit("REQUEST_MANDATE_DOWNLOADED", r3.RequestID))
		page := e3.do(http.MethodGet, "/operator/requests/"+r3.RequestID, "oscar", nil)
		if regexp.MustCompile(`(?s)<iframe[^>]*/mandate`).MatchString(page.Body.String()) {
			t.Errorf("[%s] the review page loads an image mandate by itself", theme)
		}
		if !strings.Contains(page.Body.String(), `href="/operator/requests/`+r3.RequestID+`/mandate"`) {
			t.Errorf("[%s] the review page has no link to show the image", theme)
		}
		if after := len(e3.audit("REQUEST_MANDATE_DOWNLOADED", r3.RequestID)); after != before {
			t.Errorf("[%s] opening the review page wrote %d download row(s)", theme, after-before)
		}
	}

	// The generated statement (no file) stays in a sandboxed frame too.
	e4 := setupGuardEnv(t, false)
	bare2 := e4.seedRequest("req-no-file-2", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	page := e4.do(http.MethodGet, "/operator/requests/"+bare2.RequestID, "oscar", nil)
	if frame := regexpFirst(t, `(?s)<iframe[^>]*/mandate[^>]*>`, page.Body.String()); !strings.Contains(frame, `sandbox=""`) {
		t.Errorf("the frame of the statement has no sandbox attribute: %s", frame)
	}
}

// In file storage the mandate is written under a name the server chose, never
// under the name of the upload.
func TestFileStorage_MandateIsNotStoredUnderTheUploadName(t *testing.T) {
	e := setupGuardEnv(t, false)
	const uploadName = "Procuration ../../évil name.pdf"
	pdf := []byte("%PDF-1.4\n%%EOF")
	req := fileMandateRequest(t, e, uploadName, pdf)

	dir := filepath.Join(e.fileRepo.BaseDir(), "mandates", req.RequestID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading %s: %v", dir, err)
	}
	if len(entries) != 1 {
		t.Fatalf("%d files stored, want 1", len(entries))
	}
	stored := entries[0].Name()
	if strings.Contains(stored, "vil") || strings.Contains(stored, "Procuration") || strings.Contains(stored, ".pdf") {
		t.Errorf("the mandate is stored under a name derived from the upload: %q", stored)
	}

	// The operator still reads the file.
	rec := e.do(http.MethodGet, "/operator/requests/"+req.RequestID+"/mandate", "oscar", nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), pdf) {
		t.Errorf("the stored mandate cannot be read back: HTTP %d, %d bytes", rec.Code, rec.Body.Len())
	}
}
