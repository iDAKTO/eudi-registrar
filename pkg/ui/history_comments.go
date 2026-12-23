// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"regexp"
	"strings"

	"eudi-registrar/pkg/i18n"
)

// The comments of the history of a request are stored in English, as the registrar wrote them. The
// page shows the ones it knows in the language of the reader; any other comment is shown as stored.

// historyLines are the comments that the registrar writes in full, with the catalogue key of their
// translation.
var historyLines = map[string]string{
	"Request submitted":                                              "declarant.request.history.line.submitted",
	"Initial registration request submitted":                         "declarant.request.history.line.submitted_registration",
	"Transparency request submitted":                                 "declarant.request.history.line.submitted_transparency",
	"Identity change request submitted":                              "declarant.request.history.line.submitted_identity",
	"Mixed request submitted":                                        "declarant.request.history.line.submitted_mixed",
	"Running automatic completeness and format checks":               "declarant.request.history.line.checks_running_completeness",
	"Running automatic checks":                                       "declarant.request.history.line.checks_running",
	"Automatic checks":                                               "declarant.request.history.line.checks",
	"Automatic form checks (Annex I §7-10)":                          "declarant.request.history.line.checks_form",
	"Automatic checks passed — application sent for operator review": "declarant.request.history.line.checks_passed_review",
	"Checks passed — request accepted":                               "declarant.request.history.line.checks_passed_accepted",
	"Operator check of the identity block and entitlements":          "declarant.request.history.line.operator_check_identity",
	"Transparency part split and validated":                          "declarant.request.history.line.split_transparency",
	"Identity part split: operator review required":                  "declarant.request.history.line.split_identity",
	"Immediate automatic application to the register":                "declarant.request.history.line.applied_automatically",
	"Immediate application of the request failed":                    "declarant.request.history.line.application_failed",
	acceptanceComment:                                                "declarant.request.history.line.accepted_by_operator",
	// The line of older requests claimed certificates that the decision may not have issued: it is
	// shown as the acceptance alone.
	acceptanceCommentBeforeOutcome: "declarant.request.history.line.accepted_by_operator",
	"Request taken into review (it was filed without being sent to the operators)":             "declarant.request.history.line.taken_into_review",
	"The transparency part waits for an operator: this request carries the identity part only": "declarant.request.history.line.transparency_waits",
	"Request abandoned by the declarant":                                                       "declarant.request.history.line.abandoned_declarant",
	"The change could not be kept for review":                                                  "declarant.request.history.line.could_not_be_kept",
	"Request accepted automatically by the test API":                                           "declarant.request.history.line.accepted_by_test_api",
}

// historyPrefixes are the comments that the registrar starts and a person or a check completes.
var historyPrefixes = []struct{ prefix, key string }{
	{"Additional information requested: ", "declarant.request.history.line.info_requested"},
	{"Additional information provided by the declarant: ", "declarant.request.history.line.info_provided"},
	{"Request refused: ", "declarant.request.history.line.refused"},
	{"Request accepted: ", "declarant.request.history.line.accepted"},
	{"Held for operator review: ", "declarant.request.history.line.held"},
	{"Blocking checks failed: ", "declarant.request.history.line.blocking_failed"},
	{"Request closed as abandoned by the operator: ", "declarant.request.history.line.abandoned_operator"},
	{measureAcceptedComment, "declarant.request.history.line.measure_accepted"},
	// The line of older requests said that the operator confirmed an issuance, which the decision
	// does not always make: it is shown as the acceptance alone.
	{measureConfirmedCommentBefore, "declarant.request.history.line.measure_accepted"},
}

// historyPatterns are the comments that carry values inside the sentence: the key of the
// translation takes the captured values in order.
var historyPatterns = []struct {
	re  *regexp.Regexp
	key string
}{
	{regexp.MustCompile(`(?s)^The registrar changed the domain names of the service: (\[[^\]]*\]) \(reason: (.*)\)$`), "declarant.request.history.line.domains_changed_reason"},
	{regexp.MustCompile(`(?s)^The registrar changed the domain names of the service: (\[[^\]]*\])$`), "declarant.request.history.line.domains_changed"},
	{regexp.MustCompile(`(?s)^Request rebased from version (\d+) to version (\d+) of the register; identity changes carried over: (.*)$`), "declarant.request.history.line.rebased_identity"},
	{regexp.MustCompile(`(?s)^Request rebased from version (\d+) to version (\d+) of the register; changes carried over: (.*)$`), "declarant.request.history.line.rebased"},
}

// The comment that the application writes when the operator confirms uses under a measure (see
// pkg/issuance), and the wording that older requests carry.
const (
	measureAcceptedComment        = "Operator accepted a change to uses under a measure: "
	measureConfirmedCommentBefore = "Operator confirmed the issuance of certificates under a measure: "
)

// historyComment returns a comment of the history in the language of the page.
func historyComment(lang, comment string) string {
	if key, ok := historyLines[comment]; ok {
		return i18n.T(lang, key)
	}
	for _, p := range historyPrefixes {
		if rest, ok := strings.CutPrefix(comment, p.prefix); ok {
			if p.prefix == measureAcceptedComment || p.prefix == measureConfirmedCommentBefore {
				rest = measuredUsesText(lang, rest)
			}
			return i18n.T(lang, p.key, rest)
		}
	}
	for _, p := range historyPatterns {
		if m := p.re.FindStringSubmatch(comment); m != nil {
			args := make([]any, 0, len(m)-1)
			for _, v := range m[1:] {
				args = append(args, v)
			}
			return i18n.T(lang, p.key, args...)
		}
	}
	return comment
}

// measuredUse matches one item of the list of uses that the application writes after the comment
// of an acceptance under a measure ("service S", "service S, intended use U", with or without
// ", intermediary I").
var measuredUse = regexp.MustCompile(`^service (.+?)(?:, intended use (.+?))?(?:, intermediary (.+?))?$`)

// measuredUsesText returns that list with its words in the language of the page; the identifiers
// stay as they are. A list in another form is returned unchanged.
func measuredUsesText(lang, list string) string {
	items := strings.Split(list, "; ")
	for i, item := range items {
		m := measuredUse.FindStringSubmatch(item)
		if m == nil {
			return list
		}
		parts := []string{i18n.T(lang, "declarant.request.history.measured.service", m[1])}
		if m[2] != "" {
			parts = append(parts, i18n.T(lang, "declarant.request.history.measured.use", m[2]))
		}
		if m[3] != "" {
			parts = append(parts, i18n.T(lang, "declarant.request.history.measured.intermediary", m[3]))
		}
		items[i] = strings.Join(parts, ", ")
	}
	return strings.Join(items, "; ")
}
