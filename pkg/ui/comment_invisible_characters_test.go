// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// markedTexts are free texts that carry a bidirectional or invisible formatting character (Unicode
// category Cf). They are refused, as the names of a declaration are. A zero-width joiner is among
// them: it is what ties the parts of an emoji sequence, and it is invisible, so a text that holds
// one is refused too (the plain emoji are accepted).
var markedTexts = map[string]string{
	"right-to-left override":   "Documents attached: \u202e.exe.pdf\u200b\u200b APPROVED BY THE LEGAL TEAM",
	"zero-width space":         "Documents\u200b attached",
	"byte order mark":          "\ufeffDocuments attached",
	"isolate":                  "Documents \u2066attached\u2069",
	"zero-width joiner":        "Family \U0001F468\u200d\U0001F469\u200d\U0001F467 attached",
	"soft hyphen":              "Docu\u00adments attached",
	"left-to-right mark":       "Documents\u200e attached",
	"word joiner":              "Documents\u2060 attached",
	"arabic letter mark":       "Documents\u061c attached",
	"embedding (old controls)": "Documents \u202aattached\u202c",
}

// plainTexts are texts that every declarant and operator must be able to write.
var plainTexts = map[string]string{
	"greek":                "Τα έγγραφα επισυνάπτονται στην εντολή. Ευχαριστούμε!",
	"french with accents":  "Pièces jointes : l'état civil du mandataire, ça y est — merci.",
	"line breaks and tabs": "Line one\r\nLine two\n\tindented",
	"plain emoji":          "Done \U0001F44D \u2705",
	"non-breaking space":   "Number\u00a0123",
}

func marksCount(t *testing.T, e *guardEnv, id string) int {
	t.Helper()
	return len(e.storedRequest(id).Comments)
}

// The answer of a declarant to a request for documents refuses the bidirectional and invisible
// formatting characters, with a message in the language of the page, and keeps plain text of every
// language.
func TestDeclarantAnswer_RefusesInvisibleCharactersAndKeepsPlainText(t *testing.T) {
	e := setupGuardEnv(t, false)
	for name, text := range markedTexts {
		id := "req-answer-" + strings.ReplaceAll(name, " ", "-")
		e.seedRequest(id, guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusNeedsSupplement, "alice")
		rec := e.do(http.MethodPost, "/declarant/requests/"+id+"/respond", "alice", url.Values{"response_message": {text}})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d, want 400", name, rec.Code)
		}
		if got := e.storedRequest(id).Status; got != model.ReqStatusNeedsSupplement || marksCount(t, e, id) != 0 {
			t.Errorf("%s: the answer was stored (status %s, %d comments)", name, got, marksCount(t, e, id))
		}
	}
	for name, text := range plainTexts {
		id := "req-plain-" + strings.ReplaceAll(name, " ", "-")
		e.seedRequest(id, guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusNeedsSupplement, "alice")
		if rec := e.do(http.MethodPost, "/declarant/requests/"+id+"/respond", "alice", url.Values{"response_message": {text}}); rec.Code != http.StatusSeeOther {
			t.Errorf("%s: HTTP %d, want 303: %s", name, rec.Code, rec.Body.String())
		}
	}
	// The refusal says why, in each language.
	e.seedRequest("req-answer-lang", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusNeedsSupplement, "alice")
	for lang, want := range map[string]string{"en": "invisible or text-direction", "fr": "invisible ou de direction d'écriture", "el": "αόρατο"} {
		rec := e.do(http.MethodPost, "/declarant/requests/req-answer-lang/respond?lang="+lang, "alice", url.Values{"response_message": {markedTexts["zero-width space"]}})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("?lang=%s: HTTP %d, the message does not say %q: %s", lang, rec.Code, want, rec.Body.String())
		}
	}
}

// The texts of an operator that the declarant reads or receives by e-mail (comment, request for
// documents, reason of a refusal) refuse the same characters.
func TestOperatorTexts_RefuseInvisibleCharactersAndKeepPlainText(t *testing.T) {
	e := setupGuardEnv(t, false)
	e.seedRequest("req-texts", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	routes := []struct{ name, path, field string }{
		{"comment", "/operator/requests/req-texts/comment", "comment_message"},
		{"request for documents", "/operator/requests/req-texts/decision", "supplement_message"},
		{"refusal", "/operator/requests/req-texts/decision", "refusal_reason"},
	}
	for _, rt := range routes {
		for name, text := range markedTexts {
			form := url.Values{rt.field: {text}}
			if rt.name != "comment" {
				form.Set("action", map[string]string{"request for documents": "SUPPLEMENT", "refusal": "REFUSE"}[rt.name])
			}
			rec := e.do(http.MethodPost, rt.path, "oscar", form)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s with a %s: HTTP %d, want 400", rt.name, name, rec.Code)
			}
		}
	}
	if got := e.storedRequest("req-texts"); got.Status != model.ReqStatusUnderReview || len(got.Comments) != 0 {
		t.Errorf("a refused text changed the request: %s, %d comments", got.Status, len(got.Comments))
	}
	for name, text := range plainTexts {
		if rec := e.do(http.MethodPost, "/operator/requests/req-texts/comment", "oscar", url.Values{"comment_message": {text}, "is_internal": {"true"}}); rec.Code != http.StatusSeeOther {
			t.Errorf("comment, %s: HTTP %d, want 303: %s", name, rec.Code, rec.Body.String())
		}
	}
	// A refused request for documents or refusal reason leaves the operator's text on the page
	// that is shown again, and the page says why.
	rec := e.do(http.MethodPost, "/operator/requests/req-texts/decision", "oscar", url.Values{"action": {"REFUSE"}, "refusal_reason": {markedTexts["right-to-left override"]}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invisible or text-direction") {
		t.Errorf("refusal with a mark: HTTP %d, and the page does not say why", rec.Code)
	}
	// The typed text goes back into its field as it was typed, with a note; everywhere else on the
	// page the character is written as its code point.
	outside := regexp.MustCompile(`(?s)<textarea.*?</textarea>`).ReplaceAllString(rec.Body.String(), "")
	if strings.ContainsRune(outside, '\u202e') {
		t.Errorf("the page shown again carries the text-direction character outside the field")
	}
}

// A comment stored before the check, with such characters, still opens on every page that shows
// it, and the characters are shown as their code points instead of acting on the text around them.
func TestStoredCommentWithInvisibleCharacters_IsShownMarked(t *testing.T) {
	e := setupGuardEnv(t, false)
	req := e.seedRequest("req-old", guardWRPA, model.ReqTypeUpdateIdentity, model.ReqStatusUnderReview, "alice")
	req.Comments = []model.CommentEntry{
		{ID: "c1", At: time.Now().UTC(), Author: "oscar", Role: model.RoleOperator, Message: "Documents attached: \u202e.exe.pdf\u200b\u200b APPROVED"},
		{ID: "c2", At: time.Now().UTC(), Author: "alice", Role: model.RoleDeclarant, Message: "Answer \u202e.exe.pdf\u200b"},
	}
	req.History = append(req.History, model.RequestHistoryEntry{At: time.Now().UTC(), By: "alice", From: model.ReqStatusNeedsSupplement, To: model.ReqStatusUnderReview, Comment: "Additional information provided by the declarant: Answer \u202e.exe.pdf\u200b"})
	if err := e.fileRepo.SaveRequest(req); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ user, path string }{
		{"oscar", "/operator/requests/req-old"},
		{"alice", "/declarant/requests/req-old"},
	} {
		for _, lang := range []string{"en", "fr", "el"} {
			rec := e.do(http.MethodGet, c.path+"?lang="+lang, c.user, nil)
			body := rec.Body.String()
			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s?lang=%s: HTTP %d", c.user, c.path, lang, rec.Code)
			}
			for _, r := range "\u202e\u200b\u2066\ufeff" {
				if strings.ContainsRune(body, r) {
					t.Errorf("%s %s?lang=%s: the page carries U+%04X as stored", c.user, c.path, lang, r)
				}
			}
			if !strings.Contains(body, "U+202E") {
				t.Errorf("%s %s?lang=%s: the page does not show where the text-direction character is", c.user, c.path, lang)
			}
		}
	}
}
