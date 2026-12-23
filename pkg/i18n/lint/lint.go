// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Package lint finds visible text hard-coded in the registrar's HTML
// templates: text between tags, attributes read by users or assistive
// technology (title, alt, placeholder, aria-label…), string literals of
// template actions passed as labels (dict "Label" "…", cond, printf), and
// strings in the pages' JavaScript (alert, confirm, textContent…).
//
// "Visible text" is a fragment that contains at least one ordinary word:
// codes (ACTIVE, FR-SIREN-…), acronyms (WRPAC, DNS), technical identifiers
// (mso_mdoc, eu.europa.ec.eudi.pid.1), URLs, addresses and numbers are allowed.
// Justified exceptions are listed in exceptions/*.json.
package lint

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"text/template/parse"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// Finding is a hard-coded visible text.
type Finding struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Kind string `json:"kind"` // text, attr, literal, script
	Text string `json:"text"`
}

func (f Finding) String() string {
	return fmt.Sprintf("%s:%d [%s] %q", f.File, f.Line, f.Kind, f.Text)
}

// Exception is a text allowed to stay hard-coded, with its justification.
type Exception struct {
	File   string `json:"file"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

// Justified exceptions: one JSON file per namespace (exceptions/<namespace>.json).
//
//go:embed exceptions/*.json
var exceptionsFS embed.FS

// Exceptions returns the list of justified exceptions.
func Exceptions() ([]Exception, error) {
	files, err := fs.Glob(exceptionsFS, "exceptions/*.json")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []Exception
	for _, f := range files {
		data, err := exceptionsFS.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var list []Exception
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, e := range list {
			if strings.TrimSpace(e.Reason) == "" {
				return nil, fmt.Errorf("%s: exception without justification: %s %q", f, e.File, e.Text)
			}
		}
		out = append(out, list...)
	}
	return out, nil
}

// Filter removes the findings covered by an exception; it also returns the
// exceptions that were never used (to be removed from the list).
func Filter(findings []Finding, exceptions []Exception) (kept []Finding, unused []Exception) {
	used := make([]bool, len(exceptions))
	for _, f := range findings {
		ok := false
		for i, e := range exceptions {
			if e.File == f.File && normalize(e.Text) == normalize(f.Text) {
				used[i] = true
				ok = true
			}
		}
		if !ok {
			kept = append(kept, f)
		}
	}
	for i, e := range exceptions {
		if !used[i] {
			unused = append(unused, e)
		}
	}
	return kept, unused
}

// placeholder stands for a template action in the HTML skeleton.
const placeholder = "\uE000"

// dict keys whose value is technical (never displayed as is).
var technicalKeys = map[string]bool{
	"Type": true, "Variant": true, "Class": true, "ID": true, "Name": true, "Href": true,
	"Target": true, "Rel": true, "Size": true, "Status": true, "Accept": true, "Rows": true,
	"AriaControls": true, "AriaExpanded": true, "Icon": true, "Prefix": true, "Lang": true,
	"Method": true, "Action": true, "Required": true, "Disabled": true, "Value": true,
	"Selected": true, "Active": true, "Step": true, "Key": true, "Style": true, "For": true,
	"CurrentStep": true, "TotalSteps": true, "Pattern": true, "Min": true, "Max": true,
	"Autocomplete": true, "InputMode": true, "Form": true, "Data": true, "Kind": true, "Mode": true,
}

// Functions whose string arguments are keys, codes or comparisons, never
// displayed text.
var technicalFuncs = map[string]bool{
	"T": true, "TN": true, "Tr": true, "TOr": true, "jsT": true, "statusLabel": true, "wrpStatusLabel": true, "userStatusLabel": true,
	"country": true, "TrEntitlement": true, "TrClaim": true, "TrCredentialType": true,
	"eq": true, "ne": true, "lt": true, "le": true, "gt": true, "ge": true, "index": true,
	"langHref": true, "hasPrefix": true, "contains": true, "urlquery": true, "js": true,
	"requestType": true, "pickLang": true, "slice": true, "len": true, "and": true, "or": true, "not": true,
}

// Attributes read by users or by assistive technology.
var visibleAttrs = map[string]bool{
	"title": true, "alt": true, "placeholder": true, "aria-label": true, "aria-description": true,
	"aria-placeholder": true, "aria-roledescription": true, "aria-valuetext": true, "label": true,
	"data-texte-mobile": true, "data-confirm": true, "data-label": true, "data-original-label": true,
	"data-orig-btn-text": true, "data-success": true, "data-error": true, "data-message": true,
}

// Template analyses a template (source src, name file used in the findings).
func Template(file, src string, funcNames []string) ([]Finding, error) {
	funcs := map[string]any{}
	for _, n := range funcNames {
		funcs[n] = func() {}
	}
	trees, err := parse.Parse(file, src, "{{", "}}", funcs, builtins)
	if err != nil {
		return nil, err
	}
	a := &analyzer{file: file, src: src}
	names := make([]string, 0, len(trees))
	for n := range trees {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		t := trees[n]
		if t.Root == nil {
			continue
		}
		a.skel.Reset()
		a.segs = nil
		a.walk(t.Root)
		a.scanHTML()
	}
	sort.SliceStable(a.out, func(i, j int) bool { return a.out[i].Line < a.out[j].Line })
	return a.out, nil
}

var builtins = func() map[string]any {
	m := map[string]any{}
	for _, n := range []string{"and", "call", "html", "index", "slice", "js", "len", "not", "or", "print",
		"printf", "println", "urlquery", "eq", "ge", "gt", "le", "lt", "ne"} {
		m[n] = func() {}
	}
	return m
}()

type segment struct {
	skel int // start in the skeleton
	src  int // position in the source
	n    int
}

type analyzer struct {
	file string
	src  string
	skel bytes.Buffer
	segs []segment
	out  []Finding
}

func (a *analyzer) line(pos int) int {
	if pos < 0 || pos > len(a.src) {
		return 0
	}
	return 1 + strings.Count(a.src[:pos], "\n")
}

// srcPos returns the source position of a byte of the skeleton.
func (a *analyzer) srcPos(skelOff int) int {
	i := sort.Search(len(a.segs), func(i int) bool { return a.segs[i].skel > skelOff }) - 1
	if i < 0 {
		return 0
	}
	s := a.segs[i]
	if skelOff-s.skel < s.n {
		return s.src + (skelOff - s.skel)
	}
	return s.src
}

func (a *analyzer) add(pos int, kind, text string) {
	a.out = append(a.out, Finding{File: a.file, Line: a.line(pos), Kind: kind, Text: normalize(text)})
}

func (a *analyzer) emit(pos int, s string) {
	a.segs = append(a.segs, segment{skel: a.skel.Len(), src: pos, n: len(s)})
	a.skel.WriteString(s)
}

func (a *analyzer) walk(n parse.Node) {
	switch n := n.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, c := range n.Nodes {
			a.walk(c)
		}
	case *parse.TextNode:
		a.emit(int(n.Pos), string(n.Text))
	case *parse.ActionNode:
		a.pipe(n.Pipe)
		a.emit(int(n.Pos), placeholder)
	case *parse.IfNode:
		a.pipe(n.Pipe)
		a.walk(n.List)
		a.walk(n.ElseList)
	case *parse.RangeNode:
		a.pipe(n.Pipe)
		a.walk(n.List)
		a.walk(n.ElseList)
	case *parse.WithNode:
		a.pipe(n.Pipe)
		a.walk(n.List)
		a.walk(n.ElseList)
	case *parse.TemplateNode:
		a.pipe(n.Pipe)
	}
}

func (a *analyzer) pipe(p *parse.PipeNode) {
	if p == nil {
		return
	}
	for _, c := range p.Cmds {
		a.command(c)
	}
}

func (a *analyzer) command(c *parse.CommandNode) {
	if c == nil || len(c.Args) == 0 {
		return
	}
	fn := ""
	if id, ok := c.Args[0].(*parse.IdentifierNode); ok {
		fn = id.Ident
	}
	for i, arg := range c.Args {
		switch x := arg.(type) {
		case *parse.PipeNode:
			a.pipe(x)
		case *parse.StringNode:
			if i == 0 {
				continue
			}
			switch {
			case technicalFuncs[fn]:
				continue
			case fn == "dict":
				if (i-1)%2 == 0 { // the dict key
					continue
				}
				if k, ok := c.Args[i-1].(*parse.StringNode); ok && technicalKeys[k.Text] {
					continue
				}
				if IsHuman(x.Text) {
					a.add(int(x.Pos), "literal", x.Text)
				}
			case fn == "printf":
				if IsHuman(stripVerbs(x.Text)) {
					a.add(int(x.Pos), "literal", x.Text)
				}
			default:
				if IsHuman(x.Text) {
					a.add(int(x.Pos), "literal", x.Text)
				}
			}
		}
	}
}

var verbRe = regexp.MustCompile(`%[-+# 0]*[0-9]*(\.[0-9]+)?[a-zA-Z%]`)

func stripVerbs(s string) string { return verbRe.ReplaceAllString(s, " ") }

// scanHTML walks the HTML skeleton of a define.
func (a *analyzer) scanHTML() {
	data := a.skel.Bytes()
	z := html.NewTokenizer(bytes.NewReader(data))
	off := 0
	var inScript, inStyle bool
	var scriptJSON bool
	for {
		tt := z.Next()
		raw := z.Raw()
		start := off
		off += len(raw)
		switch tt {
		case html.ErrorToken:
			if z.Err() == io.EOF {
				return
			}
			return
		case html.TextToken:
			txt := string(raw)
			switch {
			case inScript && !scriptJSON:
				a.scanJS(txt, start)
			case inScript || inStyle:
			default:
				t := html.UnescapeString(strings.ReplaceAll(txt, placeholder, " "))
				if IsHuman(t) {
					a.add(a.srcPos(start+firstNonSpace(txt)), "text", t)
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				attrs[string(k)] = string(v)
			}
			for k, v := range attrs {
				val := strings.ReplaceAll(v, placeholder, " ")
				switch {
				case visibleAttrs[k], k == "value" && tag == "input" && isButtonInput(attrs["type"]):
					if IsHuman(val) {
						a.add(a.srcPos(start+attrOffset(raw, k)), "attr", k+"="+val)
					}
				case strings.HasPrefix(k, "on"):
					a.scanJS(v, start+attrOffset(raw, k))
				}
			}
			if tt == html.StartTagToken {
				switch tag {
				case "script":
					inScript = true
					t := strings.ToLower(attrs["type"])
					scriptJSON = strings.Contains(t, "json")
				case "style":
					inStyle = true
				}
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "script":
				inScript, scriptJSON = false, false
			case "style":
				inStyle = false
			}
		}
	}
}

func isButtonInput(t string) bool {
	t = strings.ToLower(t)
	return t == "submit" || t == "button" || t == "reset"
}

func attrOffset(raw []byte, name string) int {
	if i := bytes.Index(raw, []byte(name+"=")); i >= 0 {
		return i
	}
	return 0
}

func firstNonSpace(s string) int {
	for i, r := range s {
		if !unicode.IsSpace(r) {
			return i
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// JavaScript
// ---------------------------------------------------------------------------

// scanJS finds the readable string literals of a script (excluding console.*
// and comments).
func (a *analyzer) scanJS(js string, base int) {
	for _, s := range JSStrings(js) {
		if s.Console {
			continue
		}
		if IsHumanJS(s.Text) {
			a.add(a.srcPos(base+s.Off), "script", s.Text)
		}
	}
}

// JSString is a string literal of a script.
type JSString struct {
	Text    string
	Off     int
	Console bool // argument of a console.* call
}

// JSStrings extracts the string literals of a script (simplified lexer:
// comments and strings; ${…} expressions of template literals are removed).
func JSStrings(js string) []JSString {
	var out []JSString
	i := 0
	n := len(js)
	for i < n {
		c := js[i]
		switch {
		case c == '/' && i+1 < n && js[i+1] == '/':
			for i < n && js[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && js[i+1] == '*':
			j := strings.Index(js[i+2:], "*/")
			if j < 0 {
				return out
			}
			i += j + 4
		case c == '\'' || c == '"' || c == '`':
			start := i
			i++
			var b strings.Builder
			depth := 0
			for i < n {
				d := js[i]
				if d == '\\' && i+1 < n {
					b.WriteByte(js[i+1])
					i += 2
					continue
				}
				if c == '`' && d == '$' && i+1 < n && js[i+1] == '{' {
					depth++
					b.WriteString(" ")
					i += 2
					continue
				}
				if c == '`' && depth > 0 {
					if d == '}' {
						depth--
					}
					i++
					continue
				}
				if d == c {
					break
				}
				if d == '\n' && c != '`' {
					break
				}
				b.WriteByte(d)
				i++
			}
			lineStart := strings.LastIndex(js[:start], "\n") + 1
			out = append(out, JSString{Text: b.String(), Off: start, Console: strings.Contains(js[lineStart:start], "console.")})
			i++
		default:
			i++
		}
	}
	return out
}

// Words of CSS values (styles set by the JavaScript).
var cssWords = map[string]bool{
	"solid": true, "dashed": true, "dotted": true, "none": true, "block": true, "flex": true, "inline": true,
	"inline-block": true, "inline-flex": true, "hidden": true, "visible": true, "auto": true, "bold": true,
	"normal": true, "italic": true, "absolute": true, "relative": true, "fixed": true, "center": true,
	"left": true, "right": true, "transparent": true, "inherit": true, "pointer": true, "grid": true,
	"important": true, "smooth": true, "nowrap": true, "wrap": true, "uppercase": true,
}

var (
	unclosedTagRe = regexp.MustCompile(`(<[a-zA-Z][^>]*$)|(^[^<]*>)`)
	tagStripRe    = regexp.MustCompile(`<[^>]*>`)
	cssLikeRe     = regexp.MustCompile(`^[\s;]*[a-z-]+\s*:\s*[^;]+;?(\s*[a-z-]+\s*:\s*[^;]+;?)*\s*$`)
)

// IsHumanJS reports whether a script string will be read by the user. It is
// stricter than IsHuman on single words: a lone word counts only if it starts
// with a capital followed by lower-case letters ("Loading", "Error").
func IsHumanJS(s string) bool {
	t := tagStripRe.ReplaceAllString(s, " ")
	t = strings.TrimSpace(unclosedTagRe.ReplaceAllString(t, " "))
	if t == "" || cssLikeRe.MatchString(t) {
		return false
	}
	if classOrSelectorList(t) {
		return false
	}
	css := true
	for _, w := range strings.Fields(t) {
		if !cssWords[strings.Trim(w, ";!")] && !technicalToken(w) {
			css = false
			break
		}
	}
	if css {
		return false
	}
	if strings.HasPrefix(t, "#") || strings.HasPrefix(t, ".") || strings.HasPrefix(t, "[") || strings.HasPrefix(t, "/") {
		return false
	}
	if !IsHuman(t) {
		return false
	}
	words := strings.Fields(t)
	if len(words) >= 2 {
		return true
	}
	w := []rune(strings.Trim(words[0], ".,:;!?()"))
	return len(w) >= 2 && unicode.IsUpper(w[0]) && unicode.IsLower(w[1])
}

var (
	classTokRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	htmlTags   = map[string]bool{
		"a": true, "b": true, "button": true, "code": true, "div": true, "em": true, "form": true, "i": true,
		"input": true, "label": true, "li": true, "ol": true, "option": true, "p": true, "pre": true,
		"select": true, "small": true, "span": true, "strong": true, "table": true, "tbody": true, "td": true,
		"textarea": true, "th": true, "thead": true, "tr": true, "ul": true, "details": true, "summary": true,
	}
)

// classOrSelectorList reports a list of CSS classes or element selectors
// ("btn text-xs", "input, select, textarea"), which is never displayed.
func classOrSelectorList(t string) bool {
	words := strings.FieldsFunc(t, func(r rune) bool { return r == ' ' || r == ',' })
	if len(words) == 0 {
		return false
	}
	marked := false
	for _, w := range words {
		if !classTokRe.MatchString(w) {
			return false
		}
		if strings.Contains(w, "-") || htmlTags[w] {
			marked = true
		}
	}
	return marked
}

// ---------------------------------------------------------------------------
// Visible text
// ---------------------------------------------------------------------------

// Technical words that are the same in every language.
var technicalWords = map[string]bool{
	"eIDAS": true, "mDL": true, "JAdES": true, "OpenID4VP": true, "OpenID4VCI": true, "iDAKTO": true,
	"Idakto": true, "PuB-EAA": true, "X.509": true, "TS5": true,
	"SD-JWT": true, "dc+sd-jwt": true,
	"mso_mdoc": true, "PKCS#12": true, "PKCS#8": true, "Entra": true, "Keycloak": true, "Google": true,
	"JSON": true, "OAuth": true, "OpenID": true, "Content-Type": true, "Accept": true, "X-CSRF-Token": true,
}

var humanAbbrev = map[string]bool{"e.g": true, "i.e": true, "etc": true, "vs": true}

// IsHuman reports whether the fragment contains at least one ordinary word (to be translated).
func IsHuman(s string) bool {
	s = strings.ReplaceAll(s, placeholder, " ")
	hasLetter := false
	for _, r := range s {
		if unicode.IsLetter(r) {
			hasLetter = true
			break
		}
	}
	if !hasLetter {
		return false
	}
	for _, tok := range strings.Fields(s) {
		if !technicalToken(tok) {
			return true
		}
	}
	return false
}

func technicalToken(tok string) bool {
	tok = strings.Trim(tok, "()[]{},;:!?«»\"'“”‘’…–—•·|*+\u00a0")
	tok = strings.TrimSuffix(tok, ".")
	if tok == "" {
		return true
	}
	if humanAbbrev[strings.ToLower(tok)] {
		return false
	}
	if technicalWords[tok] {
		return true
	}
	letters := 0
	upper := 0
	for _, r := range tok {
		if unicode.IsLetter(r) {
			letters++
			if unicode.IsUpper(r) {
				upper++
			}
		}
	}
	if letters == 0 {
		return true
	}
	if strings.ContainsAny(tok, "_/@=<>{}#%&$\\") || strings.Contains(tok, "://") {
		return true
	}
	if strings.ContainsAny(tok, "0123456789") {
		return true
	}
	if strings.Contains(tok, ".") { // eu.europa.ec, file.p12
		return true
	}
	// Acronym or upper-case code (WRPAC, FR-SIREN, CNIL): up to 6 letters per
	// segment.
	if upper == letters {
		for _, part := range strings.Split(tok, "-") {
			if utf8.RuneCountInString(part) > 6 {
				return false
			}
		}
		return letters >= 2
	}
	return false
}

var spaceRe = regexp.MustCompile(`\s+`)

func normalize(s string) string {
	return strings.TrimSpace(spaceRe.ReplaceAllString(strings.ReplaceAll(s, placeholder, " "), " "))
}

// ---------------------------------------------------------------------------
// Keys in use
// ---------------------------------------------------------------------------

// KeyUse is a catalogue key cited literally by a template, a script or Go
// code.
type KeyUse struct {
	File string
	Line int
	Key  string
}

var jsKeyRe = regexp.MustCompile(`I18N\.[tn]\(\s*["']([a-z][A-Za-z0-9_.:\-]*)["']`)

// TemplateKeys returns the keys cited by a template: the first string argument
// of T, TN, TOr and Tr, and the keys of I18N.t / I18N.n in scripts.
func TemplateKeys(file, src string, funcNames []string) ([]KeyUse, error) {
	funcs := map[string]any{}
	for _, n := range funcNames {
		funcs[n] = func() {}
	}
	trees, err := parse.Parse(file, src, "{{", "}}", funcs, builtins)
	if err != nil {
		return nil, err
	}
	var out []KeyUse
	line := func(pos int) int { return 1 + strings.Count(src[:pos], "\n") }
	var walk func(n parse.Node)
	var pipe func(p *parse.PipeNode)
	cmd := func(c *parse.CommandNode) {
		if len(c.Args) >= 3 {
			if id, ok := c.Args[0].(*parse.IdentifierNode); ok {
				switch id.Ident {
				case "T", "TN", "TOr", "Tr":
					if s, ok := c.Args[2].(*parse.StringNode); ok {
						out = append(out, KeyUse{file, line(int(s.Pos)), s.Text})
					}
				}
			}
		}
		for _, a := range c.Args {
			if p, ok := a.(*parse.PipeNode); ok {
				pipe(p)
			}
		}
	}
	pipe = func(p *parse.PipeNode) {
		if p == nil {
			return
		}
		for _, c := range p.Cmds {
			cmd(c)
		}
	}
	walk = func(n parse.Node) {
		switch n := n.(type) {
		case *parse.ListNode:
			if n == nil {
				return
			}
			for _, c := range n.Nodes {
				walk(c)
			}
		case *parse.ActionNode:
			pipe(n.Pipe)
		case *parse.IfNode:
			pipe(n.Pipe)
			walk(n.List)
			walk(n.ElseList)
		case *parse.RangeNode:
			pipe(n.Pipe)
			walk(n.List)
			walk(n.ElseList)
		case *parse.WithNode:
			pipe(n.Pipe)
			walk(n.List)
			walk(n.ElseList)
		case *parse.TemplateNode:
			pipe(n.Pipe)
		}
	}
	for _, t := range trees {
		if t.Root != nil {
			walk(t.Root)
		}
	}
	for _, m := range jsKeyRe.FindAllStringSubmatchIndex(src, -1) {
		out = append(out, KeyUse{file, line(m[2]), src[m[2]:m[3]]})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out, nil
}

// JSKeys returns the keys cited by a static JavaScript file (I18N.t / I18N.n
// and t("key") calls on a local catalogue).
func JSKeys(file, src string) []KeyUse {
	var out []KeyUse
	for _, m := range jsKeyRe.FindAllStringSubmatchIndex(src, -1) {
		out = append(out, KeyUse{file, 1 + strings.Count(src[:m[2]], "\n"), src[m[2]:m[3]]})
	}
	return out
}
