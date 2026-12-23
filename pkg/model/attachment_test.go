// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model_test

import (
	"testing"

	"eudi-registrar/pkg/model"
)

func TestAttachmentContentType_OnlyDocumentTypes(t *testing.T) {
	cases := []struct {
		name string
		data string
		want string
	}{
		{"pdf", "%PDF-1.7\n...", "application/pdf"},
		{"png", "\x89PNG\r\n\x1a\n....", "image/png"},
		{"jpeg", "\xff\xd8\xff\xe0....", "image/jpeg"},
		{"html page", "<html><script>alert(1)</script>", model.AttachmentOpaqueType},
		{"script only", "<script>alert(1)</script>", model.AttachmentOpaqueType},
		{"doctype", "<!DOCTYPE html><p>x", model.AttachmentOpaqueType},
		{"svg", "<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'/>", model.AttachmentOpaqueType},
		{"xml", "<?xml version='1.0'?><svg/>", model.AttachmentOpaqueType},
		{"plain text", "hello", model.AttachmentOpaqueType},
		{"empty", "", model.AttachmentOpaqueType},
	}
	for _, tc := range cases {
		if got := model.AttachmentContentType([]byte(tc.data)); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestAttachmentMatchesExtension(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\n....")
	pdf := []byte("%PDF-1.7\n...")
	html := []byte("<html><script>alert(1)</script>")
	cases := []struct {
		name string
		file string
		data []byte
		want bool
	}{
		{"png as png", "mandate.png", png, true},
		{"upper-case extension", "MANDATE.PDF", pdf, true},
		{"jpeg under both extensions", "scan.jpeg", []byte("\xff\xd8\xff\xe0...."), true},
		{"html named png", "mandate.png", html, false},
		{"html named pdf", "mandate.pdf", html, false},
		{"pdf named png", "mandate.png", pdf, false},
		{"unsupported extension", "mandate.html", html, false},
		{"no extension", "mandate", pdf, false},
	}
	for _, tc := range cases {
		if got := model.AttachmentMatchesExtension(tc.file, tc.data); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
