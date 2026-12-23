// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"fmt"
	"strings"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/issuance"
	"eudi-registrar/pkg/model"
)

// measureAwareIssuance is what the issuance service offers to confirm intended uses under an
// operator measure. A service that does not offer it (a test double) issues nothing under a measure.
type measureAwareIssuance interface {
	UsesUnderMeasure(req *model.Request) ([]issuance.MeasuredUse, error)
	ApplyAcceptedRequestWithOptions(req *model.Request, actor string, opts ...issuance.ApplyOption) error
}

// MeasuredUseView is an intended use under an operator measure, as the review page shows it.
type MeasuredUseView struct {
	ID           string // value of the confirmation checkbox
	Service      string
	Use          string
	Intermediary string
	// Changed is true for a use that already has a certificate, which the new one replaces with
	// other content.
	Changed bool
	// Withheld is true for a use whose certificate is withheld by a measure: accepting the request
	// issues nothing for it, the certificate is signed when the measure is lifted.
	Withheld bool
	// The certificate that was withdrawn: its intended use, when, by whom and why.
	WithdrawnUse string
	// WithdrawnService is the service of the withdrawn certificate; it may not be the service of
	// the use to confirm.
	WithdrawnService string
	WithdrawnAt      string
	WithdrawnBy      string
	Reason           string
	// Fields is the content that confirming the use would sign, as the page of a lift shows it.
	Fields []LiftFieldView
}

// measuredUsesOf lists what accepting the request would issue under an operator measure, for the
// review page. A failure is logged and shows nothing: the acceptance itself is checked again.
func (h *UIHandler) measuredUsesOf(lang string, req *model.Request) []MeasuredUseView {
	ma, ok := h.issuanceSvc.(measureAwareIssuance)
	if !ok || req == nil || req.Status != model.ReqStatusUnderReview {
		return nil
	}
	uses, err := ma.UsesUnderMeasure(req)
	if err != nil {
		logInternalError("review page: looking for measures on the intended uses", err)
		return nil
	}
	out := make([]MeasuredUseView, 0, len(uses))
	for _, m := range uses {
		v := MeasuredUseView{
			ID: m.ID(), Service: m.ServiceID, Use: m.IntendedUseID, Intermediary: m.IntermediaryID, Changed: m.Changed, Withheld: m.Withheld,
			WithdrawnUse: m.WithdrawnUseID, WithdrawnService: m.WithdrawnServiceID, WithdrawnBy: m.WithdrawnBy, Reason: reasonShown(lang, m.ReasonCode, m.Reason),
		}
		if m.WithdrawnAt != nil {
			v.WithdrawnAt = i18n.FormatDate(lang, *m.WithdrawnAt, i18n.StyleDateTime)
		}
		for _, f := range m.Content {
			if f.ToSign != "" {
				v.Fields = append(v.Fields, LiftFieldView{Key: f.Key, ToSign: f.ToSign, Changed: f.Changed})
			}
		}
		out = append(out, v)
	}
	return out
}

// measureCaseOf says what accepting a request does for the uses under a measure that it lists:
// "issue" when it issues the certificate of each, "withheld" when it issues none (the certificates
// stay withheld until the measure is lifted), "mixed" otherwise. It chooses the wording of the page.
func measureCaseOf(uses []MeasuredUseView) string {
	var issued, withheld bool
	for _, u := range uses {
		if u.Withheld {
			withheld = true
		} else {
			issued = true
		}
	}
	switch {
	case withheld && issued:
		return "mixed"
	case withheld:
		return "withheld"
	}
	return "issue"
}

// confirmedMeasures returns the option that confirms the uses under a measure that the operator
// ticked, and the first use that is not confirmed (empty when all are). The set is worked out now,
// not taken from the page: a measure taken since the page was shown is refused until it is read.
func (h *UIHandler) confirmedMeasures(req *model.Request, posted []string) ([]issuance.ApplyOption, string, error) {
	ma, ok := h.issuanceSvc.(measureAwareIssuance)
	if !ok {
		return nil, "", nil
	}
	uses, err := ma.UsesUnderMeasure(req)
	if err != nil {
		return nil, "", err
	}
	if len(uses) == 0 {
		return nil, "", nil
	}
	ticked := make(map[string]bool, len(posted))
	for _, id := range posted {
		ticked[id] = true
	}
	var ids []string
	for _, m := range uses {
		if !ticked[m.ID()] {
			return nil, strings.TrimSuffix(fmt.Sprintf("%s / %s", m.ServiceID, m.IntendedUseID), " / "), nil
		}
		ids = append(ids, m.ID())
	}
	return []issuance.ApplyOption{issuance.ConfirmUsesUnderMeasure(ids...)}, "", nil
}

// applyAccepted applies an accepted request with the confirmations of the operator.
func (h *UIHandler) applyAccepted(req *model.Request, actor string, opts []issuance.ApplyOption) error {
	if ma, ok := h.issuanceSvc.(measureAwareIssuance); ok {
		return ma.ApplyAcceptedRequestWithOptions(req, actor, opts...)
	}
	return h.issuanceSvc.ApplyAcceptedRequest(req, actor)
}

// reasonShown writes the reason of a measure for the operator who confirms a change: the label of the
// reason code, then the text that was recorded with it.
func reasonShown(lang, code, text string) string {
	if code == "" {
		return text
	}
	label := i18n.T(lang, "operator.wrp.revoke_reason."+code)
	if text == "" || text == code {
		return label
	}
	return label + ": " + text
}
