// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package repository

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"unicode"

	"eudi-registrar/pkg/model"
)

// ErrAuditWrite wraps the error of an audit row that could not be written.
var ErrAuditWrite = errors.New("audit log write failed")

// RecordAudit writes an audit row and reports a failure loudly: an error-level structured log
// record, and the error returned to the caller. A caller whose action is a security decision
// (decision on a request, account change, delivery of a key) must fail the action when it gets an
// error, so that nothing happens without a trace. A caller for which the row is an observation
// only uses TryAudit.
func RecordAudit(repo Repository, entry *model.AuditEntry) error {
	if entry == nil {
		return fmt.Errorf("%w: no entry", ErrAuditWrite)
	}
	if repo == nil {
		slog.Error("audit row not written: no repository", "action", entry.Action, "targetType", entry.TargetType, "targetId", entry.TargetID)
		return fmt.Errorf("%w: no repository", ErrAuditWrite)
	}
	if err := repo.LogAudit(entry); err != nil {
		slog.Error("audit row not written",
			"action", cleanAuditText(entry.Action, 64),
			"targetType", cleanAuditText(entry.TargetType, 64),
			"targetId", cleanAuditText(entry.TargetID, 128),
			"actor", cleanAuditText(entry.Actor, 128),
			"result", cleanAuditText(entry.Result, 32),
			"error", err)
		return fmt.Errorf("%w: %v", ErrAuditWrite, err)
	}
	return nil
}

// TryAudit writes an audit row that does not condition the action it describes. A failure is
// logged like RecordAudit does, and the caller carries on.
func TryAudit(repo Repository, entry *model.AuditEntry) {
	_ = RecordAudit(repo, entry)
}

// Bounds applied to every audit row before it is stored.
const (
	maxAuditFieldLen       = 256
	maxAuditUserAgentLen   = 256
	maxAuditDetailKeyLen   = 64
	maxAuditDetailValueLen = 2000
	maxAuditDetails        = 64
)

// cleanAuditText removes the characters that could forge or hide log lines (control characters,
// line and paragraph separators, bidirectional overrides), turns line feeds and tabs into
// spaces, drops bytes that are not valid UTF-8 and caps the length in characters.
func cleanAuditText(s string, maxRunes int) string {
	if s == "" {
		return s
	}
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
			r = ' '
		case unicode.IsControl(r), r == '\u2028', r == '\u2029',
			r >= '\u202a' && r <= '\u202e', r >= '\u2066' && r <= '\u2069':
			continue
		}
		if n >= maxRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// sanitizeAuditEntry bounds and cleans every free-text field of an audit row. The caller of
// LogAudit does not have to, and an identity provider claim or a header value cannot inject
// control characters or grow a row without limit.
func sanitizeAuditEntry(e *model.AuditEntry) {
	e.Actor = cleanAuditText(e.Actor, maxAuditFieldLen)
	e.ActorProvider = cleanAuditText(e.ActorProvider, maxAuditFieldLen)
	e.ActorIss = cleanAuditText(e.ActorIss, maxAuditFieldLen)
	e.ActorSub = cleanAuditText(e.ActorSub, maxAuditFieldLen)
	e.ActorAccountID = cleanAuditText(e.ActorAccountID, maxAuditFieldLen)
	e.ActorRole = cleanAuditText(e.ActorRole, maxAuditFieldLen)
	e.Role = cleanAuditText(e.Role, maxAuditFieldLen)
	e.IP = cleanAuditText(e.IP, 64)
	e.ClientIP = cleanAuditText(e.ClientIP, 64)
	e.UserAgent = cleanAuditText(e.UserAgent, maxAuditUserAgentLen)
	e.RequestID = cleanAuditText(e.RequestID, maxAuditFieldLen)
	e.Action = cleanAuditText(e.Action, maxAuditFieldLen)
	e.TargetType = cleanAuditText(e.TargetType, maxAuditFieldLen)
	e.TargetID = cleanAuditText(e.TargetID, maxAuditFieldLen)
	e.Result = cleanAuditText(e.Result, maxAuditFieldLen)
	if len(e.Details) == 0 {
		return
	}
	// Keys are taken in sorted order so that the same entry always keeps the same details when
	// it carries more than the limit.
	keys := make([]string, 0, len(e.Details))
	for k := range e.Details {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	clean := make(map[string]string, min(len(keys), maxAuditDetails))
	for _, k := range keys {
		if len(clean) >= maxAuditDetails {
			break
		}
		clean[cleanAuditText(k, maxAuditDetailKeyLen)] = cleanAuditText(e.Details[k], maxAuditDetailValueLen)
	}
	e.Details = clean
}

// HashSessionID returns what the storage keeps of a session identifier: the hex SHA-256 of the
// identifier, which is a 256-bit random value. A copy of the sessions table therefore does not
// give a usable cookie.
func HashSessionID(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return hex.EncodeToString(sum[:])
}

// NormalizeEmail is the one form in which an e-mail address is compared and looked up, in every
// storage back end: surrounding white space removed, ASCII letters folded to lower case. Other
// characters are left untouched: a Unicode-aware lower-casing maps some non-ASCII letters (for
// example the Kelvin sign) onto ASCII ones, so that two different addresses would become one.
// Addresses with non-ASCII characters are refused at invitation and at sign-in (IsASCII).
func NormalizeEmail(email string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, strings.TrimSpace(email))
}

// IsASCII reports whether s contains only ASCII characters.
func IsASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
