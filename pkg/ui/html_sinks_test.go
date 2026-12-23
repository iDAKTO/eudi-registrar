// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// Every script of the interface (inline scripts of every theme and the static
// scripts) is scanned for the places where a string becomes markup: innerHTML,
// outerHTML, srcdoc, insertAdjacentHTML, document.write and the like. Such a
// place may only receive text that cannot carry a value of the page's data:
// string literals, an html`…` tagged template (it escapes every value it
// interpolates), or the result of the escaping helpers of the "safe-html-js"
// partial. A concatenation or a plain template literal with an identifier in it
// is refused, however harmless the identifier looks today: the declarant
// controls most of the data the wizard shows, and so does the catalogue.
//
// The scanner also refuses the other ways to run or navigate to attacker-chosen
// text: the same properties and calls written in bracket notation
// (el['innerHTML']), setAttribute of an event handler, a URL (href, src,
// action, …) that is not a literal or a literal prefix followed by
// encodeURIComponent(…), location, location.assign, location.replace and
// window.open, the text of a script element, createElement('script'),
// Object.assign with such a property, setTimeout and setInterval with a string,
// eval and new Function, and, inside the escaping html`…` templates, a value
// placed where HTML escaping does not protect: an event handler attribute, a
// URL attribute that does not start with a fixed safe prefix, an unquoted
// attribute, the name of a tag or of an attribute, the body of a script or
// style element. It cannot see a property name built at run time
// (el[name] = value); the review of a script that does that is manual.

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// sinkTokenKind classifies the tokens of the small JavaScript lexer below.
type sinkTokenKind int

const (
	tokIdent sinkTokenKind = iota
	tokNumber
	tokPunct
	tokString
	tokTemplate
	tokRegex
)

type sinkToken struct {
	kind sinkTokenKind
	text string
	// For a template literal: whether it contains ${…} substitutions, the
	// tokens of those substitutions, and the identifier right before it (a tag).
	hasSubst bool
	subst    [][]sinkToken
	tag      string
	// For a template literal: the text around the substitutions (one more than
	// there are substitutions), as written in the source.
	parts []string
}

// lexJS is a lexer good enough for the scripts of this repository: it knows
// comments, strings, template literals (with nested substitutions) and regular
// expression literals, which is what is needed not to be fooled by a quote in a
// regular expression or by the word "innerHTML" in a comment.
func lexJS(src string) ([]sinkToken, error) {
	toks, end, err := lexJSFrom(src, 0, false)
	if err != nil {
		return nil, err
	}
	if end != len(src) {
		return nil, fmt.Errorf("unbalanced braces near offset %d", end)
	}
	return toks, nil
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// lexJSFrom reads tokens from i. With stopAtBrace it stops at the "}" that
// closes a template substitution and returns the offset of that brace.
func lexJSFrom(src string, i int, stopAtBrace bool) ([]sinkToken, int, error) {
	var toks []sinkToken
	depth := 0
	regexAllowed := func() bool {
		if len(toks) == 0 {
			return true
		}
		last := toks[len(toks)-1]
		switch last.kind {
		case tokNumber, tokString, tokTemplate, tokRegex:
			return false
		case tokIdent:
			switch last.text {
			case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do":
				return true
			}
			return false
		}
		return last.text != ")" && last.text != "]" && last.text != "}"
	}
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			j := strings.Index(src[i+2:], "*/")
			if j < 0 {
				return nil, i, fmt.Errorf("unterminated comment")
			}
			i += j + 4
		case c == '\'' || c == '"':
			j := i + 1
			for j < len(src) && src[j] != c {
				if src[j] == '\\' {
					j++
				}
				if j < len(src) && src[j] == '\n' {
					return nil, i, fmt.Errorf("unterminated string at offset %d", i)
				}
				j++
			}
			if j >= len(src) {
				return nil, i, fmt.Errorf("unterminated string at offset %d", i)
			}
			toks = append(toks, sinkToken{kind: tokString, text: src[i : j+1]})
			i = j + 1
		case c == '`':
			tok := sinkToken{kind: tokTemplate}
			if n := len(toks); n > 0 && toks[n-1].kind == tokIdent && !(n > 1 && toks[n-2].text == ".") {
				// The tag is part of the template token.
				tok.tag = toks[n-1].text
				toks = toks[:n-1]
			}
			j := i + 1
			chunk := j
			for {
				if j >= len(src) {
					return nil, i, fmt.Errorf("unterminated template literal at offset %d", i)
				}
				if src[j] == '\\' {
					j += 2
					continue
				}
				if src[j] == '`' {
					tok.parts = append(tok.parts, src[chunk:j])
					j++
					break
				}
				if src[j] == '$' && j+1 < len(src) && src[j+1] == '{' {
					tok.parts = append(tok.parts, src[chunk:j])
					sub, end, err := lexJSFrom(src, j+2, true)
					if err != nil {
						return nil, i, err
					}
					tok.hasSubst = true
					tok.subst = append(tok.subst, sub)
					j = end + 1
					chunk = j
					continue
				}
				j++
			}
			tok.text = src[i:j]
			toks = append(toks, tok)
			i = j
		case c == '/' && regexAllowed():
			j := i + 1
			inClass := false
			for j < len(src) && (src[j] != '/' || inClass) {
				switch src[j] {
				case '\\':
					j++
				case '[':
					inClass = true
				case ']':
					inClass = false
				case '\n':
					return nil, i, fmt.Errorf("unterminated regular expression at offset %d", i)
				}
				j++
			}
			j++
			for j < len(src) && isIdentStart(src[j]) {
				j++
			}
			toks = append(toks, sinkToken{kind: tokRegex, text: src[i:min(j, len(src))]})
			i = j
		case isIdentStart(c):
			j := i
			for j < len(src) && (isIdentStart(src[j]) || isDigit(src[j])) {
				j++
			}
			toks = append(toks, sinkToken{kind: tokIdent, text: src[i:j]})
			i = j
		case isDigit(c):
			j := i
			for j < len(src) && (isIdentStart(src[j]) || isDigit(src[j]) || src[j] == '.') {
				j++
			}
			toks = append(toks, sinkToken{kind: tokNumber, text: src[i:j]})
			i = j
		default:
			if stopAtBrace {
				if c == '{' {
					depth++
				} else if c == '}' {
					if depth == 0 {
						return toks, i, nil
					}
					depth--
				}
			}
			toks = append(toks, sinkToken{kind: tokPunct, text: string(c)})
			i++
		}
	}
	if stopAtBrace {
		return nil, i, fmt.Errorf("unterminated template substitution")
	}
	return toks, i, nil
}

// Assignments that turn a string into markup, and calls that do the same.
var (
	sinkProperties = map[string]bool{"innerHTML": true, "outerHTML": true, "srcdoc": true}
	// sinkCalls maps a call to the index of the first argument that is markup.
	sinkCalls = map[string]int{
		"insertAdjacentHTML":       1,
		"write":                    0,
		"writeln":                  0,
		"createContextualFragment": 0,
		"parseFromString":          0,
		"setHTMLUnsafe":            0,
	}
	// escapeHelpers are the helpers whose result is safe markup.
	escapeHelpers = map[string]bool{"escapeHTML": true, "tEsc": true, "tHTML": true, "nHTML": true}
)

func isSinkCall(name string) bool {
	_, ok := sinkCalls[name]
	return ok
}

// scanSinks returns one message per sink that receives something else than
// literals, html`…` templates and escape helpers.
func scanSinks(toks []sinkToken) []string {
	toks = normaliseBrackets(toks)
	var problems []string
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		for _, sub := range t.subst {
			problems = append(problems, scanSinks(sub)...)
		}
		if t.kind == tokTemplate && t.tag == "html" {
			problems = append(problems, checkHTMLTemplate(t)...)
		}
		if t.kind != tokIdent {
			continue
		}
		afterDot := i > 0 && toks[i-1].text == "."
		next := func(n int) string {
			if i+n < len(toks) {
				return toks[i+n].text
			}
			return ""
		}
		isAssign := next(1) == "=" && next(2) != "="
		isAppend := next(1) == "+" && next(2) == "="
		isCall := next(1) == "("
		receiver := ""
		if afterDot && i >= 2 {
			receiver = toks[i-2].text
		}

		switch {
		case (t.text == "eval" && !afterDot) || (t.text == "Function" && i > 0 && toks[i-1].text == "new"):
			problems = append(problems, t.text+" is not allowed")

		case sinkProperties[t.text] && afterDot && isAssign:
			problems = append(problems, checkMarkup(t.text, toks[i+2:])...)

		case sinkProperties[t.text] && afterDot && isAppend:
			problems = append(problems, checkMarkup(t.text+" +=", toks[i+3:])...)

		case urlProperties[t.text] && afterDot && isAssign:
			problems = append(problems, checkURL(t.text, toks[i+2:])...)

		case urlProperties[t.text] && afterDot && isAppend:
			problems = append(problems, "+= on "+t.text+" is not allowed")

		case t.text == "location" && isAssign && (!afterDot || locationOwners[receiver]):
			problems = append(problems, checkURL("location", toks[i+2:])...)

		case (t.text == "assign" || t.text == "replace") && afterDot && receiver == "location" && isCall:
			if args := callArguments(toks[i+2:]); len(args) > 0 {
				problems = append(problems, checkURL("location."+t.text+"()", args[0])...)
			}

		case t.text == "open" && isCall && ((afterDot && locationOwners[receiver]) || (!afterDot && (i == 0 || toks[i-1].text != "function"))):
			if args := callArguments(toks[i+2:]); len(args) > 0 {
				problems = append(problems, checkURL("window.open()", args[0])...)
			}

		case (t.text == "setTimeout" || t.text == "setInterval") && isCall && (!afterDot || locationOwners[receiver]):
			if args := callArguments(toks[i+2:]); len(args) > 0 && isStringCode(args[0]) {
				problems = append(problems, t.text+" with a string runs it as code")
			}

		case t.text == "setAttribute" && afterDot && isCall:
			problems = append(problems, checkSetAttribute(callArguments(toks[i+2:]))...)

		case t.text == "createElement" && afterDot && isCall && len(callArguments(toks[i+2:])) > 0 && isScriptName(callArguments(toks[i+2:])[0]):
			problems = append(problems, "createElement('script') is not allowed")

		case (t.text == "text" || t.text == "textContent" || t.text == "innerText") && afterDot && isAssign && isScriptReceiver(receiver):
			problems = append(problems, checkLiteral(receiver+"."+t.text, toks[i+2:])...)

		case t.text == "assign" && afterDot && receiver == "Object" && isCall:
			problems = append(problems, checkObjectAssign(callArguments(toks[i+2:]))...)

		case afterDot && isSinkCall(t.text):
			if !isCall {
				continue
			}
			args := callArguments(toks[i+2:])
			// Skip the arguments that are not markup (the position of insertAdjacentHTML).
			for skip := sinkCalls[t.text]; skip > 0 && len(args) > 0; skip-- {
				args = args[1:]
			}
			if len(args) == 0 {
				problems = append(problems, t.text+": no argument found")
				continue
			}
			problems = append(problems, checkMarkup(t.text+"()", args[0])...)
		}
	}
	return problems
}

var (
	// urlProperties and urlAttributes take a URL: a value that starts with the scheme chosen by the
	// attacker ("javascript:") runs code or navigates away.
	urlProperties = map[string]bool{"href": true, "src": true, "action": true, "formAction": true}
	urlAttributes = map[string]bool{"href": true, "src": true, "action": true, "formaction": true, "xlink:href": true, "data": true, "poster": true, "background": true, "srcset": true, "ping": true, "cite": true}
	// locationOwners are the objects whose "location" and "open" are the browser's.
	locationOwners = map[string]bool{"window": true, "document": true, "self": true, "top": true, "parent": true, "globalThis": true}
)

func isScriptReceiver(name string) bool { return strings.Contains(strings.ToLower(name), "script") }

// isScriptName reports whether the tokens are the string "script".
func isScriptName(arg []sinkToken) bool {
	if len(arg) != 1 {
		return false
	}
	name, ok := literalValue(arg[0])
	return ok && strings.EqualFold(name, "script")
}

// literalValue returns the content of a string literal or of a template literal without
// substitution (escape sequences are not interpreted).
func literalValue(t sinkToken) (string, bool) {
	switch {
	case t.kind == tokString && len(t.text) >= 2:
		return t.text[1 : len(t.text)-1], true
	case t.kind == tokTemplate && t.tag == "" && !t.hasSubst && len(t.parts) == 1:
		return t.parts[0], true
	}
	return "", false
}

// normaliseBrackets rewrites member access in bracket notation with a literal name
// (el['innerHTML'], el["inner" + "HTML"]) into dot notation, so that every rule that applies to
// the dotted form applies to it. An array literal is left alone.
func normaliseBrackets(toks []sinkToken) []sinkToken {
	var out []sinkToken
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind == tokPunct && t.text == "[" && len(out) > 0 {
			prev := out[len(out)-1]
			member := prev.kind == tokIdent && !isOperatorWord(prev.text) || prev.kind == tokPunct && (prev.text == ")" || prev.text == "]") || prev.kind == tokString || prev.kind == tokTemplate
			// The matching "]" and the terms in between.
			j, depth := i+1, 0
			for ; j < len(toks); j++ {
				if toks[j].kind != tokPunct {
					continue
				}
				if toks[j].text == "[" {
					depth++
				} else if toks[j].text == "]" {
					if depth == 0 {
						break
					}
					depth--
				}
			}
			if member && j < len(toks) {
				if name, ok := literalConcatenation(toks[i+1 : j]); ok && isIdentifier(name) {
					out = append(out, sinkToken{kind: tokPunct, text: "."}, sinkToken{kind: tokIdent, text: name})
					i = j
					continue
				}
			}
		}
		out = append(out, t)
	}
	return out
}

func isOperatorWord(w string) bool {
	switch w {
	case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "yield", "await":
		return true
	}
	return false
}

func isIdentifier(s string) bool {
	if s == "" || !isIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isIdentStart(s[i]) && !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// literalConcatenation returns the value of tokens that are string literals joined by "+".
func literalConcatenation(toks []sinkToken) (string, bool) {
	if len(toks) == 0 {
		return "", false
	}
	var b strings.Builder
	for i, t := range toks {
		if i%2 == 1 {
			if t.kind != tokPunct || t.text != "+" {
				return "", false
			}
			continue
		}
		v, ok := literalValue(t)
		if !ok {
			return "", false
		}
		b.WriteString(v)
	}
	return b.String(), len(toks)%2 == 1
}

// isStringCode reports whether the first argument of setTimeout or setInterval is a string (or a
// concatenation that contains one) and not a function.
func isStringCode(arg []sinkToken) bool {
	depth := 0
	for _, t := range arg {
		if t.kind == tokIdent && t.text == "function" {
			return false
		}
		if t.kind == tokPunct {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			case ">":
				// An arrow function: its body is code, not a string.
				if depth == 0 {
					return false
				}
			}
			continue
		}
		if depth == 0 && (t.kind == tokString || t.kind == tokTemplate) {
			return true
		}
	}
	return false
}

// checkSetAttribute checks the arguments of setAttribute(name, value).
func checkSetAttribute(args [][]sinkToken) []string {
	if len(args) < 2 {
		return nil
	}
	if len(args[0]) != 1 {
		return []string{"setAttribute with a name built at run time"}
	}
	name, ok := literalValue(args[0][0])
	if !ok {
		return []string{"setAttribute with a name built at run time"}
	}
	lower := strings.ToLower(name)
	switch {
	case strings.HasPrefix(lower, "on"):
		return []string{"setAttribute(" + name + ") sets an event handler attribute: use addEventListener"}
	case lower == "srcdoc":
		return checkMarkup("setAttribute(srcdoc)", args[1])
	case urlAttributes[lower]:
		return checkURL("setAttribute("+name+")", args[1])
	}
	return nil
}

// checkLiteral verifies that the expression is made of string literals only.
func checkLiteral(sink string, expr []sinkToken) []string {
	expr = statement(expr)
	if _, ok := literalConcatenation(expr); !ok {
		return []string{sink + " receives a value that is not a literal: " + describe(expr)}
	}
	return nil
}

func describe(at []sinkToken) string {
	text := ""
	for i, t := range at {
		if i >= 6 {
			return text + " …"
		}
		text += " " + t.text
	}
	return text
}

// safeURLPrefix reports whether a URL that starts with s cannot name another scheme or another
// host, whatever follows: a path of this site, a fragment, or https.
func safeURLPrefix(s string) bool {
	switch {
	case strings.HasPrefix(s, "#"), strings.HasPrefix(s, "https://"), s == "about:blank":
		return true
	case strings.HasPrefix(s, "/") && len(s) > 1 && s[1] != '/' && s[1] != '\\':
		return true
	}
	return false
}

// checkURL verifies that the expression is a URL whose scheme and host are fixed: a literal that
// starts with a safe prefix, followed by literals and encodeURIComponent(…) calls only.
func checkURL(sink string, expr []sinkToken) []string {
	expr = statement(expr)
	bad := func(why string) []string {
		return []string{fmt.Sprintf("%s receives %s:%s", sink, why, describe(expr))}
	}
	if len(expr) == 0 {
		return bad("nothing")
	}
	first, ok := literalValue(expr[0])
	if !ok || !safeURLPrefix(first) {
		return bad("a URL that does not start with a fixed safe prefix")
	}
	i := 1
	for i < len(expr) {
		if expr[i].kind != tokPunct || expr[i].text != "+" || i+1 >= len(expr) {
			return bad("an expression other than a concatenation")
		}
		i++
		t := expr[i]
		if _, ok := literalValue(t); ok {
			i++
			continue
		}
		if t.kind == tokIdent && t.text == "encodeURIComponent" && i+1 < len(expr) && expr[i+1].text == "(" {
			j, depth := i+2, 0
			for ; j < len(expr); j++ {
				if expr[j].kind != tokPunct {
					continue
				}
				if expr[j].text == "(" {
					depth++
				} else if expr[j].text == ")" {
					if depth == 0 {
						break
					}
					depth--
				}
			}
			if j >= len(expr) {
				return bad("an unterminated call")
			}
			i = j + 1
			continue
		}
		return bad("a value that is neither a literal nor encodeURIComponent(…)")
	}
	return nil
}

// checkObjectAssign checks the properties that Object.assign(target, {…}) sets.
func checkObjectAssign(args [][]sinkToken) []string {
	var problems []string
	for _, arg := range args[min(1, len(args)):] {
		if len(arg) == 0 || arg[0].text != "{" {
			continue
		}
		depth := 0
		for i := 0; i < len(arg); i++ {
			t := arg[i]
			if t.kind == tokPunct {
				switch t.text {
				case "{", "(", "[":
					depth++
				case "}", ")", "]":
					depth--
				}
				continue
			}
			if depth != 1 || i+1 >= len(arg) || arg[i+1].text != ":" || (i > 0 && arg[i-1].text != "{" && arg[i-1].text != ",") {
				continue
			}
			name := t.text
			if v, ok := literalValue(t); ok {
				name = v
			}
			value := valueOfEntry(arg[i+2:])
			switch {
			case sinkProperties[name]:
				problems = append(problems, checkMarkup("Object.assign "+name, value)...)
			case urlProperties[name]:
				problems = append(problems, checkURL("Object.assign "+name, value)...)
			case isScriptReceiver(name) || name == "text":
				problems = append(problems, checkLiteral("Object.assign "+name, value)...)
			}
		}
	}
	return problems
}

// valueOfEntry returns the tokens of an object entry's value: up to the "," or "}" that ends it.
func valueOfEntry(toks []sinkToken) []sinkToken {
	depth := 0
	for i, t := range toks {
		if t.kind != tokPunct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				return toks[:i]
			}
			depth--
		case ",":
			if depth == 0 {
				return toks[:i]
			}
		}
	}
	return toks
}

// callArguments splits the tokens after "(" into arguments, up to the matching ")".
func callArguments(toks []sinkToken) [][]sinkToken {
	var args [][]sinkToken
	var cur []sinkToken
	depth := 0
	for _, t := range toks {
		if t.kind == tokPunct {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth == 0 {
					return append(args, cur)
				}
				depth--
			case ",":
				if depth == 0 {
					args = append(args, cur)
					cur = nil
					continue
				}
			}
		}
		cur = append(cur, t)
	}
	return append(args, cur)
}

// statement returns the tokens up to the ";" (or the closing bracket) that ends
// the expression the tokens start.
func statement(toks []sinkToken) []sinkToken {
	depth := 0
	for i, t := range toks {
		if t.kind != tokPunct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth == 0 {
				return toks[:i]
			}
			depth--
		case ";":
			if depth == 0 {
				return toks[:i]
			}
		}
	}
	return toks
}

// checkMarkup verifies that the expression is a "+" separated list of safe terms.
func checkMarkup(sink string, expr []sinkToken) []string {
	if len(expr) > 0 && expr[0].kind == tokPunct && expr[0].text == "=" {
		expr = expr[1:]
	}
	expr = statement(expr)
	bad := func(why string, at []sinkToken) []string {
		text := ""
		for i, t := range at {
			if i >= 6 {
				text += " …"
				break
			}
			text += " " + t.text
		}
		return []string{fmt.Sprintf("%s receives %s:%s", sink, why, text)}
	}
	if len(expr) == 0 {
		return bad("nothing", nil)
	}
	i := 0
	for {
		if i >= len(expr) {
			return bad("an incomplete expression", expr)
		}
		t := expr[i]
		switch {
		case t.kind == tokString:
			i++
		case t.kind == tokTemplate && t.tag == "html":
			i++
		case t.kind == tokTemplate && t.tag == "" && !t.hasSubst:
			i++
		case t.kind == tokTemplate:
			return bad("a template literal that interpolates values without html``", expr[i:])
		case t.kind == tokIdent && escapeHelpers[t.text] && i+1 < len(expr) && expr[i+1].text == "(":
			j := i + 2
			depth := 0
			for ; j < len(expr); j++ {
				if expr[j].kind != tokPunct {
					continue
				}
				if expr[j].text == "(" {
					depth++
				} else if expr[j].text == ")" {
					if depth == 0 {
						break
					}
					depth--
				}
			}
			if j >= len(expr) {
				return bad("an unterminated call", expr[i:])
			}
			i = j + 1
		default:
			return bad("a value that is neither a literal, html``, nor the result of an escaping helper", expr[i:])
		}
		if i == len(expr) {
			return nil
		}
		if expr[i].kind == tokPunct && expr[i].text == "+" {
			i++
			continue
		}
		return bad("an expression other than a concatenation of safe terms", expr[i:])
	}
}

// htmlContext is where a substitution lands in the HTML of an html`…` template.
type htmlContext struct {
	state string // text, rawtext, tagname, intag, attrname, aftername, beforevalue, valueDQ, valueSQ, valueunq
	tag   string // name of the open tag, lower case
	attr  string // name of the attribute being read, lower case
	value string // text of the quoted value read so far
}

// htmlContextAt reads the HTML in prefix (the template text before a substitution, earlier
// substitutions written as \x00) and tells where the next character would land. It is a small state
// machine for the HTML that the scripts of this repository build, not a parser of the HTML standard.
func htmlContextAt(prefix string) htmlContext {
	c := htmlContext{state: "text"}
	var name, attr strings.Builder
	closeTag := false
	finishTag := func() {
		c.state, c.attr, c.value = "text", "", ""
		if !closeTag && (c.tag == "script" || c.tag == "style") {
			c.state = "rawtext"
		}
	}
	for i := 0; i < len(prefix); i++ {
		ch := prefix[i]
		space := ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'
		switch c.state {
		case "text":
			if ch == '<' && i+1 < len(prefix) {
				switch n := prefix[i+1]; {
				case n == '/':
					closeTag = true
					c.state = "tagname"
					c.tag = ""
					name.Reset()
					i++
				case n == '!' || n == '?':
					// A comment or a declaration: read up to ">".
					if j := strings.IndexByte(prefix[i:], '>'); j >= 0 {
						i += j
					} else {
						return htmlContext{state: "comment"}
					}
				case isIdentStart(n):
					closeTag = false
					c.state = "tagname"
					name.Reset()
				}
			}
		case "rawtext":
			if strings.HasPrefix(strings.ToLower(prefix[i:]), "</"+c.tag) {
				closeTag = true
				c.state = "tagname"
				name.Reset()
				i++
			}
		case "tagname":
			switch {
			case space || ch == '/':
				c.tag = strings.ToLower(name.String())
				c.state = "intag"
			case ch == '>':
				c.tag = strings.ToLower(name.String())
				finishTag()
			default:
				name.WriteByte(ch)
				c.tag = strings.ToLower(name.String())
			}
		case "intag":
			switch {
			case space || ch == '/':
			case ch == '>':
				finishTag()
			default:
				c.state = "attrname"
				attr.Reset()
				attr.WriteByte(ch)
				c.attr = strings.ToLower(attr.String())
			}
		case "attrname":
			switch {
			case ch == '=':
				c.state = "beforevalue"
			case space:
				c.state = "aftername"
			case ch == '>':
				finishTag()
			case ch == '/':
				c.state = "intag"
			default:
				attr.WriteByte(ch)
				c.attr = strings.ToLower(attr.String())
			}
		case "aftername":
			switch {
			case space:
			case ch == '=':
				c.state = "beforevalue"
			case ch == '>':
				finishTag()
			default:
				c.state = "attrname"
				attr.Reset()
				attr.WriteByte(ch)
				c.attr = strings.ToLower(attr.String())
			}
		case "beforevalue":
			switch {
			case space:
			case ch == '"':
				c.state, c.value = "valueDQ", ""
			case ch == '\'':
				c.state, c.value = "valueSQ", ""
			case ch == '>':
				finishTag()
			default:
				c.state, c.value = "valueunq", string(ch)
			}
		case "valueDQ", "valueSQ":
			if (c.state == "valueDQ" && ch == '"') || (c.state == "valueSQ" && ch == '\'') {
				c.state = "intag"
			} else {
				c.value += string(ch)
			}
		case "valueunq":
			switch {
			case space:
				c.state = "intag"
			case ch == '>':
				finishTag()
			default:
				c.value += string(ch)
			}
		}
	}
	if c.state == "text" && (strings.HasSuffix(prefix, "<") || strings.HasSuffix(prefix, "</")) {
		c.state = "tagname"
	}
	return c
}

// checkHTMLTemplate verifies each substitution of an html`…` template. The tag escapes the value,
// which protects text and quoted attribute values that the browser reads as text; it does not
// protect an event handler (the browser decodes the entities, then runs the attribute as code), a
// URL attribute (a value that starts with "javascript:" is still one), an unquoted attribute (a
// space ends the value), the name of a tag or of an attribute, or the body of a script or style.
func checkHTMLTemplate(t sinkToken) []string {
	var problems []string
	prefix := ""
	for i := range t.subst {
		prefix += t.parts[i]
		c := htmlContextAt(prefix)
		bad := func(why string) {
			problems = append(problems, fmt.Sprintf("html template: a value is placed %s (…%s${…})", why, tail(t.parts[i], 30)))
		}
		switch c.state {
		case "tagname":
			bad("in the name of a tag")
		case "intag", "attrname", "aftername":
			bad("where an attribute name is expected")
		case "beforevalue", "valueunq":
			bad("in an unquoted attribute value")
		case "rawtext":
			bad("in a script or style element")
		case "valueDQ", "valueSQ":
			switch {
			case strings.HasPrefix(c.attr, "on"):
				bad("in the event handler attribute " + c.attr)
			case c.attr == "srcdoc" || c.attr == "style":
				bad("in the attribute " + c.attr)
			case urlAttributes[c.attr] && !safeURLPrefix(c.value):
				bad("in the URL attribute " + c.attr + " without a fixed safe prefix")
			}
		}
		prefix += "\x00"
	}
	return problems
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

var (
	reGoAction = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	reScript   = regexp.MustCompile(`(?s)<script\b([^>]*)>(.*?)</script>`)
	// helperUse matches a use of the escaping helpers.
	reHelperUse = regexp.MustCompile("(^|[^.\\w$])(html`|escapeHTML\\(|tEsc\\(|tHTML\\(|nHTML\\()")
)

// scriptsOf returns the executable scripts of a template: Go template actions
// are replaced by a neutral identifier, so that a value written by the
// template engine counts as a value like any other.
func scriptsOf(page string) []string {
	var scripts []string
	for _, m := range reScript.FindAllStringSubmatch(page, -1) {
		attrs := strings.ToLower(m[1])
		if strings.Contains(attrs, "application/json") || strings.Contains(attrs, "src=") {
			continue
		}
		scripts = append(scripts, reGoAction.ReplaceAllString(m[2], "__go__"))
	}
	return scripts
}

func TestScripts_HTMLSinksOnlyReceiveEscapedText(t *testing.T) {
	root := os.DirFS(".")
	scanned := 0
	err := fs.WalkDir(root, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		slashed := filepath.ToSlash(path)
		switch {
		case strings.HasPrefix(slashed, "templates/") && strings.HasSuffix(slashed, ".html"):
		case strings.HasPrefix(slashed, "static/") && strings.HasSuffix(slashed, ".js") && !strings.Contains(slashed, ".min."):
		default:
			return nil
		}
		raw, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		var scripts []string
		if strings.HasSuffix(slashed, ".js") {
			scripts = []string{string(raw)}
		} else {
			scripts = scriptsOf(string(raw))
			// A page that uses the helpers must load them.
			uses := false
			for _, s := range scripts {
				uses = uses || reHelperUse.MatchString(s)
			}
			if uses && !strings.Contains(string(raw), `{{template "safe-html-js"`) && !strings.HasPrefix(slashed, "templates/shared/") {
				t.Errorf("%s: its scripts use the escaping helpers but the page does not include the \"safe-html-js\" partial", slashed)
			}
		}
		for n, s := range scripts {
			scanned++
			toks, err := lexJS(s)
			if err != nil {
				t.Errorf("%s (script %d): cannot read the script: %v", slashed, n+1, err)
				continue
			}
			for _, p := range scanSinks(toks) {
				t.Errorf("%s (script %d): %s", slashed, n+1, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 10 {
		t.Fatalf("only %d scripts were scanned: the scanner does not see the templates", scanned)
	}
}

// The scanner itself: it must refuse what made the wizard vulnerable and accept
// what replaced it.
func TestScriptScanner_Verdicts(t *testing.T) {
	tests := []struct {
		name string
		js   string
		bad  bool
	}{
		// The code that was in the wizard.
		{"concatenated claim name", "span.innerHTML = '<strong>' + cl.name + '</strong> <code>' + cl.pathJSON + '</code>';", true},
		{"concatenated label and format", "titleDiv.innerHTML = '<h4>' + att.label + '</h4>' + '<span>' + att.format + '</span>';", true},
		{"template literal with values", "row.innerHTML = `<span>${att.format}</span><code>${att.type}</code>`;", true},
		{"map and join", "el.innerHTML = list.map(e => '<li>' + e + '</li>').join('');", true},
		{"value behind a variable", "const badge = '<b>' + v + '</b>'; el.innerHTML = badge;", true},
		{"catalogue text with unescaped argument", "el.innerHTML = I18N.t('k', att.error);", true},
		{"append", "el.innerHTML += x;", true},
		{"outerHTML", "el.outerHTML = x;", true},
		{"insertAdjacentHTML", "el.insertAdjacentHTML('beforeend', x);", true},
		{"document.write", "document.write('<p>' + x + '</p>');", true},
		{"srcdoc", "frame.srcdoc = x;", true},
		{"sink inside a substitution", "a = html`${list.map(x => { el.innerHTML = x; })}`;", true},
		{"a helper that is only a method of something else", "el.innerHTML = obj.escapeHTML(x);", true},
		{"a tag that is only a property", "el.innerHTML = obj.html`<b>${x}</b>`;", true},
		{"eval", "eval(x);", true},
		{"new Function", "new Function('return ' + x);", true},
		{"no semicolon, trailing value", "el.innerHTML = html`<b></b>` + x\n", true},

		// Bracket notation.
		{"bracket innerHTML", "el['innerHTML'] = x;", true},
		{"bracket innerHTML, double quotes", "el[\"innerHTML\"] = '<b>' + x;", true},
		{"bracket innerHTML append", "el['innerHTML'] += x;", true},
		{"bracket name split in two literals", "el['inner' + 'HTML'] = x;", true},
		{"bracket name in a template", "el[`outerHTML`] = x;", true},
		{"bracket call insertAdjacentHTML", "el['insertAdjacentHTML']('beforeend', x);", true},
		{"bracket call document.write", "document['write'](x);", true},
		{"bracket after a call", "root.querySelector('#a')['innerHTML'] = x;", true},
		{"bracket with a safe value", "el['innerHTML'] = '<b>fixed</b>';", false},
		{"array literal is not member access", "var names = ['innerHTML', 'outerHTML']; f(names);", false},
		{"bracket textContent", "el['textContent'] = x;", false},

		// Attributes and properties that run code or navigate.
		{"setAttribute onclick", "el.setAttribute('onclick', 'go(' + id + ')');", true},
		{"setAttribute onerror with a literal", "img.setAttribute(\"onerror\", 'x()');", true},
		{"setAttribute ONCLICK", "el.setAttribute('OnClick', f);", true},
		{"setAttribute with a dynamic name", "el.setAttribute(name, 'x');", true},
		{"setAttribute href", "a.setAttribute('href', url);", true},
		{"setAttribute src with a prefix and a value", "i.setAttribute('src', '/files/' + name);", true},
		{"setAttribute srcdoc", "f.setAttribute('srcdoc', x);", true},
		{"setAttribute safe", "el.setAttribute('class', c); el.setAttribute('data-id', id); el.setAttribute('href', '/operator/requests/' + encodeURIComponent(id));", false},
		{"href assignment", "a.href = url;", true},
		{"href with a value after a safe prefix", "a.href = '/requests/' + id;", true},
		{"href protocol-relative prefix", "a.href = '//' + host;", true},
		{"href javascript literal", "a.href = 'javascript:alert(1)';", true},
		{"href with a template", "a.href = `/x/${id}`;", true},
		{"src assignment", "img.src = u;", true},
		{"action assignment", "form.action = '/a/' + id;", true},
		{"href append", "a.href += x;", true},
		{"href safe", "a.href = '/operator/requests/' + encodeURIComponent(id) + '?lang=' + encodeURIComponent(l); b.href = '#top'; c.href = 'https://example.org/';", false},
		{"href comparison", "if (a.href == x) { y(); }", false},
		{"location assignment", "location = x;", true},
		{"window.location assignment", "window.location = '/a/' + id;", true},
		{"document.location assignment", "document.location = u;", true},
		{"location.href assignment", "location.href = u;", true},
		{"location.assign", "location.assign(u);", true},
		{"window.location.replace", "window.location.replace(u);", true},
		{"location safe", "location = '/login'; location.assign('/declarant?lang=' + encodeURIComponent(l)); location.reload();", false},
		{"window.open", "window.open(u);", true},
		{"window.open with a value", "window.open('/m/' + id, '_blank');", true},
		{"bare open", "open(u);", true},
		{"window.open safe", "window.open('/operator/requests/' + encodeURIComponent(id) + '/mandate', '_blank', 'noopener');", false},
		{"xhr.open is not window.open", "xhr.open('GET', url);", false},
		{"dialog open", "modal.open();", false},
		{"function named open", "function open(a) { return a; }", false},

		// Code from a string.
		{"setTimeout string", "setTimeout('go(' + id + ')', 10);", true},
		{"setTimeout literal string", "setTimeout(\"go()\", 10);", true},
		{"setInterval template", "setInterval(`go(${id})`, 10);", true},
		{"window.setTimeout string", "window.setTimeout(code, 10); window.setTimeout('x()', 10);", true},
		{"setTimeout function", "setTimeout(function () { go('a'); }, 10); setTimeout(() => go('a'), 10); setTimeout(go, 10); setInterval(() => { tick(\"x\"); }, 5);", false},
		{"createElement script", "var s = document.createElement('script');", true},
		{"createElement SCRIPT", "document.createElement(\"SCRIPT\");", true},
		{"createElement div", "var d = document.createElement('div');", false},
		{"script.text", "script.text = code;", true},
		{"script.textContent", "s.textContent = x;", false},
		{"scriptEl.textContent", "scriptEl.textContent = x;", true},
		{"script.text literal", "script.text = 'window.x = 1;';", false},
		{"option.text", "option.text = label;", false},
		{"Object.assign innerHTML", "Object.assign(el, { innerHTML: x });", true},
		{"Object.assign quoted innerHTML", "Object.assign(el, { 'innerHTML': '<b>' + x });", true},
		{"Object.assign href", "Object.assign(a, { href: u, title: t });", true},
		{"Object.assign script text", "Object.assign(script, { text: code });", true},
		{"Object.assign nested", "Object.assign(el, { title: t, innerHTML: html`<b>${x}</b>` }, { src: u });", true},
		{"Object.assign safe", "Object.assign(el, { className: c, textContent: t, innerHTML: html`<b>${x}</b>`, href: '/a' });", false},
		{"Object.assign to a plain object", "Object.assign(opts, defaults, { headers: h });", false},

		// Values that HTML escaping does not protect, inside the html tag.
		{"html: onclick", "el.innerHTML = html`<button onclick=\"pick('${id}')\">x</button>`;", true},
		{"html: onclick single quotes", "el.innerHTML = html`<button onclick='pick(${id})'>x</button>`;", true},
		{"html: onmouseover after other attributes", "el.innerHTML = html`<a class=\"a\" title=\"t\" onmouseover=\"${f}\">x</a>`;", true},
		{"html: href value only", "el.innerHTML = html`<a href=\"${url}\">x</a>`;", true},
		{"html: href after a protocol-relative prefix", "el.innerHTML = html`<a href=\"//${host}\">x</a>`;", true},
		{"html: href after a host", "el.innerHTML = html`<a href=\"http://${host}\">x</a>`;", true},
		{"html: src", "el.innerHTML = html`<img src=\"${u}\">`;", true},
		{"html: formaction", "el.innerHTML = html`<button formaction=\"${u}\">x</button>`;", true},
		{"html: unquoted attribute", "el.innerHTML = html`<input value=${v}>`;", true},
		{"html: unquoted attribute with a space", "el.innerHTML = html`<input value = ${v} class=a>`;", true},
		{"html: attribute name", "el.innerHTML = html`<input ${attr}>`;", true},
		{"html: attribute name after another", "el.innerHTML = html`<input type=text ${attr}=\"1\">`;", true},
		{"html: tag name", "el.innerHTML = html`<${tag}>x</${tag}>`;", true},
		{"html: style attribute", "el.innerHTML = html`<div style=\"${css}\">x</div>`;", true},
		{"html: srcdoc attribute", "el.innerHTML = html`<iframe srcdoc=\"${doc}\"></iframe>`;", true},
		{"html: script body", "el.innerHTML = html`<script>var a = ${x};</script>`;", true},
		{"html: style body", "el.innerHTML = html`<style>a { color: ${c}; }</style>`;", true},
		{"html: in a nested template", "el.innerHTML = html`<ul>${list.map(e => html`<li><a href=\"${e.url}\">${e.name}</a></li>`)}</ul>`;", true},
		{"html: template that is not assigned", "const row = html`<a onclick=\"f(${id})\">x</a>`; use(row);", true},
		{"html: the second substitution of a value", "el.innerHTML = html`<a href=\"/x/${a}\" onclick=\"${b}\">x</a>`;", true},
		{"html: text and quoted attributes are escaped", "el.innerHTML = html`<a class=\"btn ${c}\" title='${t}' data-id=\"${id}\" value=\"${v}\" placeholder=\"${p}\">${label} <b>${n}</b></a>`;", false},
		{"html: href with a fixed safe prefix", "el.innerHTML = html`<a href=\"/operator/requests/${id}\">x</a><a href=\"#${anchor}\">y</a><a href=\"https://example.org/${p}\">z</a>`;", false},
		{"html: a closed tag, then text", "el.innerHTML = html`<img src=\"/a.png\" alt=\"x\"> ${t} <span title=\"${t}\">${t}</span>`;", false},
		{"html: attribute value spread over substitutions", "el.innerHTML = html`<div class=\"${a} ${b}\">${c}</div>`;", false},
		{"html: a literal onclick", "el.innerHTML = html`<button onclick=\"closeModal()\">${t}</button>`;", false},
		{"html: a comment", "el.innerHTML = html`<!-- ${note} --><b>${x}</b>`;", false},
		{"html: a script element without values", "el.innerHTML = html`<script>run();</script><b>${x}</b>`;", false},

		// What replaced it.
		{"empty string", "el.innerHTML = '';", false},
		{"literal", "el.innerHTML = '<b>fixed</b>' + \"<i>fixed</i>\";", false},
		{"plain template without substitution", "el.innerHTML = `<b>fixed</b>`;", false},
		{"html tag", "el.innerHTML = html`<b>${x}</b> ${list.map(e => html`<li>${e}</li>`)}`;", false},
		{"helpers", "el.innerHTML = '<b>' + tEsc('k') + '</b>' + escapeHTML(a.b) + tHTML('k', x, y) + nHTML('k', 2, x);", false},
		{"helper with a nested call", "el.innerHTML = escapeHTML(I18N.n('k', f(1, (2))));", false},
		{"insertAdjacentHTML with html tag", "el.insertAdjacentHTML('beforeend', html`<p>${x}</p>`);", false},
		{"comparison is not an assignment", "if (el.innerHTML === x) { y(); }", false},
		{"read of innerHTML", "var s = el.innerHTML;", false},
		{"word in a comment and a string", "// el.innerHTML = x;\nvar s = 'el.innerHTML = x';", false},
		{"quote inside a regular expression", "var r = /[\"'`]/g; el.innerHTML = '';", false},
		{"textContent", "el.textContent = '<b>' + x;", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			toks, err := lexJS(tc.js)
			if err != nil {
				t.Fatalf("lex: %v", err)
			}
			problems := scanSinks(toks)
			if tc.bad && len(problems) == 0 {
				t.Errorf("the scanner accepted: %s", tc.js)
			}
			if !tc.bad && len(problems) > 0 {
				t.Errorf("the scanner refused %q: %v", tc.js, problems)
			}
		})
	}
}

// A planted example in a page, including a value written by the template engine, is found by the
// same path as the real templates (scriptsOf, then the lexer, then the scanner).
func TestScriptScanner_FindsAPlantedPageExample(t *testing.T) {
	page := `<div>{{.Title}}</div>
<script>
  var go = {{.Count}};
  row.innerHTML = html` + "`<button onclick=\"pick('${id}')\">x</button>`" + `;
  link['href'] = '/x/' + {{.ID}};
  window.open(u);
</script>
<script type="application/json">{"innerHTML": "not code"}</script>`
	var problems []string
	for _, script := range scriptsOf(page) {
		toks, err := lexJS(script)
		if err != nil {
			t.Fatalf("lex: %v", err)
		}
		problems = append(problems, scanSinks(toks)...)
	}
	if len(problems) != 3 {
		t.Errorf("want 3 problems (onclick, href, window.open), got %d: %v", len(problems), problems)
	}
}
