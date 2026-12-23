// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"strings"

	"eudi-registrar/pkg/model"
)

// asciiForm returns the ASCII form of a contact address, a URL or a host name when it differs
// from what was typed (an internationalised domain written in its own script), and "" when it
// is the same or cannot be converted. The access certificate carries the ASCII form, so the
// operator is shown both: a name in another script may look like a different one.
func asciiForm(v any) string {
	s, _ := v.(string)
	if s == "" {
		return ""
	}
	var ascii string
	var err error
	switch {
	case strings.Contains(s, "://"):
		ascii, err = model.ASCIIURI(s)
	case strings.Contains(s, "@"):
		ascii, err = model.NormalizeMailbox(s)
		if err == nil && strings.EqualFold(ascii, s) {
			return ""
		}
	default:
		ascii, err = model.ToASCIIHost(s)
	}
	if err != nil || ascii == s {
		return ""
	}
	return ascii
}

// certAddress is an address or URL of the declaration that the access certificate carries.
type certAddress struct {
	// Key is the catalogue key of the label; Service is the service identifier for the rows of a service.
	Key, Service string
	Value        string
	// Signed is the ASCII form that is written to the certificate when it differs from Value.
	Signed string
	// LeftOut is set when the value cannot be converted: the certificate does not carry it.
	LeftOut bool
}

// certAddresses lists every address and URL of a declaration that the access certificate carries
// (pkg/crypto ExtractWRPACParams reads the same ones: the URL, the contact address, telephone
// number and URI, and for each service the support URI and its contact address, telephone number
// and URI), each with the form that is signed (a telephone number is signed as typed). The conversion is the one of the issuer: model.ASCIIURI and model.NormalizeMailbox.
func certAddresses(v any) []certAddress {
	var w *model.WalletRelyingParty
	switch d := v.(type) {
	case model.WalletRelyingParty:
		w = &d
	case *model.WalletRelyingParty:
		w = d
	}
	if w == nil {
		return nil
	}
	var out []certAddress
	add := func(key, service, value string, mailbox bool) {
		if value == "" {
			return
		}
		row := certAddress{Key: key, Service: service, Value: value}
		var ascii string
		var err error
		if mailbox {
			ascii, err = model.NormalizeMailbox(value)
		} else {
			ascii, err = model.ASCIIURI(value)
		}
		switch {
		case err != nil:
			row.LeftOut = true
		case ascii != value && !(mailbox && strings.EqualFold(ascii, value)):
			row.Signed = ascii
		}
		out = append(out, row)
	}
	// A telephone number is written to the certificate as typed: it has no other form to show.
	addPhone := func(key, service, value string) {
		if value != "" {
			out = append(out, certAddress{Key: key, Service: service, Value: value})
		}
	}
	add("operator.common.cert_addr_website", "", w.URL, false)
	if w.Contact != nil {
		add("operator.common.cert_addr_contact_email", "", w.Contact.Email, true)
		addPhone("operator.common.cert_addr_contact_phone", "", w.Contact.Phone)
		add("operator.common.cert_addr_contact_uri", "", w.Contact.URI, false)
	}
	for _, s := range w.Services {
		add("operator.common.cert_addr_service_support", s.ServiceIdentifier, s.SupportURI, false)
		if s.Contact != nil {
			add("operator.common.cert_addr_service_email", s.ServiceIdentifier, s.Contact.Email, true)
			addPhone("operator.common.cert_addr_service_phone", s.ServiceIdentifier, s.Contact.Phone)
			add("operator.common.cert_addr_service_uri", s.ServiceIdentifier, s.Contact.URI, false)
		}
	}
	return out
}
