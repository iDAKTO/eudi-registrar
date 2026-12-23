// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package model

import (
	"net/http"
	"path/filepath"
	"strings"
)

// AttachmentOpaqueType is the content type of an attachment that is not one of
// the accepted document types: it is only ever offered as a download.
const AttachmentOpaqueType = "application/octet-stream"

// AttachmentContentType returns the content type under which an uploaded
// supporting document may be served. It is decided from the first bytes of the
// file, never from its name or from a stored value, and is limited to PDF, PNG
// and JPEG: anything else, HTML in particular, is an opaque download.
func AttachmentContentType(data []byte) string {
	switch ct := http.DetectContentType(data); ct {
	case "application/pdf", "image/png", "image/jpeg":
		return ct
	}
	return AttachmentOpaqueType
}

// AttachmentMatchesExtension reports whether the content of an uploaded file is
// of the type its extension announces (.pdf, .png, .jpg or .jpeg).
func AttachmentMatchesExtension(filename string, data []byte) bool {
	var want string
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".pdf":
		want = "application/pdf"
	case ".png":
		want = "image/png"
	case ".jpg", ".jpeg":
		want = "image/jpeg"
	default:
		return false
	}
	return AttachmentContentType(data) == want
}
