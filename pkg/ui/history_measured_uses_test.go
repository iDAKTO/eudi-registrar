// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"strings"
	"testing"
)

// The history line of an acceptance under a measure names the uses concerned. The registrar writes
// that list in English; the page shows its words in the language of the page and keeps the
// identifiers as they are.
func TestHistoryComment_MeasuredUsesAreNamedInTheLanguageOfThePage(t *testing.T) {
	uses := "service srv-one, intended use account-opening, intermediary FR-SIREN-000000042; service srv-two, intended use login; service srv-three"
	for _, line := range []string{measureAcceptedComment + uses, measureConfirmedCommentBefore + uses} {
		for _, lang := range []string{"fr", "el"} {
			got := historyComment(lang, line)
			for _, english := range []string{"intended use", "intermediary", "Operator"} {
				if strings.Contains(got, english) {
					t.Errorf("?lang=%s: %q is left in English in %q", lang, english, got)
				}
			}
			for _, id := range []string{"srv-one", "account-opening", "FR-SIREN-000000042", "srv-two", "login", "srv-three"} {
				if !strings.Contains(got, id) {
					t.Errorf("?lang=%s: the identifier %s is lost in %q", lang, id, got)
				}
			}
		}
		// English: unchanged wording of the list.
		if got := historyComment("en", line); !strings.HasSuffix(got, uses) {
			t.Errorf("?lang=en: the list changed: %q", got)
		}
	}
	// A list in a form the registrar does not write is shown as it is, not dropped.
	if got := historyComment("fr", measureAcceptedComment+"something else"); !strings.Contains(got, "something else") {
		t.Errorf("an unknown list is lost: %q", got)
	}
}
