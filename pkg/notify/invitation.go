// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package notify

import (
	"net/url"
	"strings"
	"time"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/model"
)

// Wording is what the messages of a deployment say: the language, the name of the
// organisation that sends them, whether they carry the demonstrator wording, and the
// public URL their links point to. The notifier has it (SMTPNotifier.Wording); the
// messages that other packages queue themselves, such as an account invitation, are
// built from it.
type Wording struct {
	Lang       string
	OrgName    string
	Production bool
	PublicURL  string
}

// DefaultWording is the wording of a deployment that configured nothing: English,
// the demonstrator organisation name and wording, no public URL.
func DefaultWording() Wording {
	return Wording{Lang: i18n.Source, OrgName: defaultOrgName}
}

// Wording returns the wording of the messages of this notifier.
func (s *SMTPNotifier) Wording() Wording {
	return Wording{Lang: s.lang, OrgName: s.orgName, Production: s.production, PublicURL: s.publicBaseURL}
}

// InvitationMessage builds the queue entry of an account invitation: the message
// that tells a person they were invited to the portal with a role, with a link to
// the sign-in page of the public URL (no token in it: the person signs in with their
// own identity). The language, the name of the organisation and the demonstrator
// wording are those of the deployment.
func InvitationMessage(w Wording, id, email, role string, now time.Time) *model.OutboxMessage {
	if !i18n.Supported(w.Lang) {
		w.Lang = i18n.Source
	}
	if strings.TrimSpace(w.OrgName) == "" {
		w.OrgName = defaultOrgName
	}
	b := brand{lang: w.Lang, orgName: w.OrgName, production: w.Production}
	roleLabel := role
	if key := "admin.role." + role; i18n.Has(key) {
		roleLabel = i18n.T(w.Lang, key)
	}
	// The link is the sign-in page of the public URL; without a public URL the
	// message says to sign in to the portal, with no link.
	body := i18n.T(w.Lang, "notify.invite.text_body", w.OrgName, b.bannerText(), roleLabel, signInLine(w))
	item := &OutboxItem{
		ID:        id,
		CreatedAt: now,
		Category:  CategoryInvitation,
		Message: EmailMessage{
			To:       []string{email},
			Subject:  b.subject(i18n.T(w.Lang, "notify.invite.subject", w.OrgName)),
			TextBody: body,
			Category: CategoryInvitation,
		},
	}
	return toOutboxMessage(item)
}

// signInLine is the line that tells where to sign in: the link to the sign-in page of
// the public URL, or the plain sentence without it.
func signInLine(w Wording) string {
	base := strings.TrimRight(strings.TrimSpace(w.PublicURL), "/")
	if base == "" {
		return i18n.T(w.Lang, "notify.invite.sign_in_no_link")
	}
	return i18n.T(w.Lang, "notify.invite.sign_in_link", base+"/login?lang="+url.QueryEscape(w.Lang))
}
