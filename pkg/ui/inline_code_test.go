// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// The content security policy of the portal allows script from the origin only
// (no 'unsafe-inline'). These tests keep the pages compatible with it: no
// template, in either theme, may contain an inline event-handler attribute, a
// "javascript:" URL or an executable <script> block without a source. Data
// blocks (<script type="application/json">) are not executed and are allowed.
// The rendered pages of the render tests are checked the same way.

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

var reGoActionAnywhere = regexp.MustCompile(`(?s)\{\{.*?\}\}`)

// inlineCodeProblems lists what in a page would run inline code. Template
// actions are replaced by a space first, so that an action cannot glue itself to
// an attribute name and hide it ({{if .X}}onclick="f()"{{end}}) and does not
// break the tokenizer.
func inlineCodeProblems(page string) []string {
	problems := embeddedContentProblems(page)
	page = reGoActionAnywhere.ReplaceAllString(page, " ")
	z := html.NewTokenizer(strings.NewReader(page))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return problems
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				key := strings.ToLower(string(k))
				attrs[key] = string(v)
				if strings.HasPrefix(key, "on") {
					problems = append(problems, "<"+tag+"> has the inline event handler "+key)
				}
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(strings.Map(dropControl, string(v)))), "javascript:") {
					problems = append(problems, "<"+tag+" "+key+"> holds a javascript: URL")
				}
			}
			if tag == "script" && tt == html.StartTagToken {
				if _, hasSrc := attrs["src"]; hasSrc {
					break
				}
				typ := strings.ToLower(strings.TrimSpace(attrs["type"]))
				if typ == "application/json" || typ == "application/ld+json" {
					break
				}
				problems = append(problems, "an executable <script> block without src (type "+typ+")")
			}
		}
	}
}

// actionMarker stands for a template action inside an attribute value, so that a value built
// from an action can be told from a fixed one.
const actionMarker = "\uFFFC"

// isExternalOrData tells a URL that leaves the origin or carries its content: a scheme, a
// protocol-relative URL, or a template action at the start of the value.
func isExternalOrData(v string) bool {
	v = strings.ToLower(strings.TrimSpace(strings.Map(dropControl, v)))
	if strings.HasPrefix(v, "//") || strings.HasPrefix(v, `\\`) || strings.HasPrefix(v, actionMarker) {
		return true
	}
	if i := strings.IndexAny(v, ":/?#"); i > 0 && v[i] == ':' {
		return true // a scheme: http:, https:, data:, blob:, ...
	}
	return false
}

// embeddedContentProblems lists what a page embeds or loads other than from its own origin, and
// what lets a template action choose the handler of a delegated listener. Template actions are
// replaced by a marker without spaces, so that the value of an attribute built from one can be
// recognised.
func embeddedContentProblems(page string) []string {
	page = reGoActionAnywhere.ReplaceAllString(page, actionMarker)
	var problems []string
	z := html.NewTokenizer(strings.NewReader(page))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return problems
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, hasAttr := z.TagName()
		tag := string(name)
		attrs := map[string]string{}
		for hasAttr {
			var k, v []byte
			k, v, hasAttr = z.TagAttr()
			attrs[strings.ToLower(string(k))] = string(v)
		}
		switch tag {
		case "base", "object", "embed", "applet":
			problems = append(problems, "<"+tag+"> is not allowed")
		case "iframe":
			if _, ok := attrs["srcdoc"]; ok {
				problems = append(problems, "<iframe> has a srcdoc")
			}
		case "meta":
			if strings.EqualFold(strings.TrimSpace(attrs["http-equiv"]), "refresh") {
				problems = append(problems, "<meta http-equiv=refresh> is not allowed")
			}
		case "script":
			if src, ok := attrs["src"]; ok && (isExternalOrData(src) || strings.Contains(src, actionMarker)) {
				problems = append(problems, "<script> loads "+strings.ReplaceAll(src, actionMarker, "{{...}}"))
			}
		case "link":
			if rel := strings.ToLower(attrs["rel"]); strings.Contains(rel, "stylesheet") && isExternalOrData(attrs["href"]) {
				problems = append(problems, "<link rel=stylesheet> loads "+strings.ReplaceAll(attrs["href"], actionMarker, "{{...}}"))
			}
		}
		for key, v := range attrs {
			switch key {
			case "href", "action", "formaction", "xlink:href", "src", "data":
				if tag != "img" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(strings.Map(dropControl, v))), "data:") {
					problems = append(problems, "<"+tag+" "+key+"> holds a data: URL")
				}
			case "data-action", "data-on-change":
				// The value names a handler of the delegated listener: it is fixed in the template.
				if strings.Contains(v, actionMarker) {
					problems = append(problems, "<"+tag+" "+key+"> is built from a template action")
				}
			}
			if strings.HasPrefix(key, "data-on-") && strings.Contains(v, actionMarker) {
				problems = append(problems, "<"+tag+" "+key+"> is built from a template action")
			}
		}
	}
}

// dropControl removes the characters a browser ignores inside a URL scheme.
func dropControl(r rune) rune {
	if r == '\t' || r == '\n' || r == '\r' || r < 0x20 {
		return -1
	}
	return r
}

func assertNoInlineCode(t *testing.T, name, page string) {
	t.Helper()
	for _, p := range inlineCodeProblems(page) {
		t.Errorf("%s: %s", name, p)
	}
}

func TestTemplates_NoInlineCode(t *testing.T) {
	root := os.DirFS(".")
	seen := map[string]int{}
	err := fs.WalkDir(root, "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		raw, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		slashed := filepath.ToSlash(path)
		assertNoInlineCode(t, slashed, string(raw))
		switch {
		case strings.HasPrefix(slashed, "templates/themes/idakto/"):
			seen["idakto"]++
		default:
			seen["pages"]++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{"idakto", "pages"} {
		if seen[group] < 5 {
			t.Errorf("only %d templates seen for %s: the scan does not reach the templates", seen[group], group)
		}
	}
}

func TestInlineCodeScanner_Verdicts(t *testing.T) {
	cases := []struct {
		name string
		page string
		bad  bool
	}{
		{"plain page", `<p>hello</p><a href="/x">y</a>`, false},
		{"script with src", `<script src="/static/js/a.js" defer></script>`, false},
		{"json data block", `<script type="application/json" id="d">{"a":1}</script>`, false},
		{"json data block with action", `<script type="application/json">{{.Data}}</script>`, false},
		{"inline script", `<script>alert(1)</script>`, true},
		{"inline script with type", `<script type="text/javascript">alert(1)</script>`, true},
		{"module script without src", `<script type="module">import "/x.js"</script>`, true},
		{"onclick", `<button onclick="f()">x</button>`, true},
		{"onclick upper case", `<button ONCLICK="f()">x</button>`, true},
		{"onsubmit on form", `<form onsubmit="return confirm('x')"></form>`, true},
		{"onchange", `<select onchange="f(this)"></select>`, true},
		{"onload", `<img src="/a.png" onerror="f()">`, true},
		{"handler built by an action", `<button on{{.Event}}="f()">x</button>`, true},
		{"handler in a conditional", `<button {{if .X}}onclick="f()"{{end}}>x</button>`, true},
		{"javascript url", `<a href="javascript:alert(1)">x</a>`, true},
		{"javascript url with spaces", `<a href=" JaVaScRiPt:alert(1)">x</a>`, true},
		{"javascript url with a tab", "<a href=\"java\tscript:alert(1)\">x</a>", true},
		{"javascript url in formaction", `<button formaction="javascript:f()">x</button>`, true},
		{"data attribute is fine", `<button data-action="f" data-on-change="g">x</button>`, false},
		{"text that mentions onclick", `<p>the onclick= attribute</p>`, false},
		{"iframe with srcdoc", `<iframe srcdoc="<p>x</p>"></iframe>`, true},
		{"iframe with a fixed source", `<iframe src="/operator/requests/{{.ID}}/mandate" sandbox=""></iframe>`, false},
		{"data link", `<a href="data:text/html,<p>x</p>">x</a>`, true},
		{"data link with a tab", "<a href=\"da\tta:text/html,x\">x</a>", true},
		{"data form action", `<form action="data:text/html,x"></form>`, true},
		{"external script", `<script src="https://cdn.example.com/a.js"></script>`, true},
		{"protocol-relative script", `<script src="//cdn.example.com/a.js"></script>`, true},
		{"data script", `<script src="data:text/javascript,alert(1)"></script>`, true},
		{"script source from an action", `<script src="{{.Base}}/a.js"></script>`, true},
		{"script source with an action in the tail", `<script src="/static/{{.Theme}}/a.js"></script>`, true},
		{"meta refresh", `<meta http-equiv="refresh" content="0;url=/x">`, true},
		{"meta refresh upper case", `<META HTTP-EQUIV="Refresh" content="0;url=/x">`, true},
		{"meta charset", `<meta charset="utf-8">`, false},
		{"base", `<base href="https://example.com/">`, true},
		{"object", `<object data="/x.swf"></object>`, true},
		{"embed", `<embed src="/x.swf">`, true},
		{"external stylesheet", `<link rel="stylesheet" href="https://cdn.example.com/a.css">`, true},
		{"data stylesheet", `<link rel="stylesheet" href="data:text/css,a{}">`, true},
		{"own stylesheet", `<link rel="stylesheet" href="/static/style.css">`, false},
		{"icon link", `<link rel="icon" href="https://example.com/i.png">`, false},
		{"image from a data URL", `<img src="data:image/png;base64,AAAA">`, false},
		{"handler name from an action", `<button data-action="{{.Name}}">x</button>`, true},
		{"handler name partly from an action", `<select data-on-change="pick{{.Name}}"></select>`, true},
		{"another delegated event from an action", `<button data-on-click="{{.Name}}">x</button>`, true},
		{"data attribute with a value from an action", `<select data-active-wrpacs="{{.N}}" data-action="f"></select>`, false},
	}
	for _, c := range cases {
		if got := len(inlineCodeProblems(c.page)) > 0; got != c.bad {
			t.Errorf("%s: flagged = %v, want %v", c.name, got, c.bad)
		}
	}
}

var (
	reStaticSrc  = regexp.MustCompile(`<script[^>]*\ssrc="(/static/[^"{]+)"`)
	reActionAttr = regexp.MustCompile(`\sdata-(?:action|on-change)="([A-Za-z0-9_]+)"`)
	reActionDef  = regexp.MustCompile(`actions\.([A-Za-z0-9_]+)\s*=`)
)

// Every script a template loads exists, and every handler a template names
// with data-action or data-on-change is registered by a static script.
func TestTemplates_ScriptsAndActionsExist(t *testing.T) {
	defined := map[string]bool{}
	err := fs.WalkDir(os.DirFS("static"), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".js") || strings.Contains(path, ".min.") {
			return err
		}
		raw, err := os.ReadFile(filepath.Join("static", path))
		if err != nil {
			return err
		}
		for _, m := range reActionDef.FindAllStringSubmatch(string(raw), -1) {
			defined[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	loaded := 0
	err = fs.WalkDir(os.DirFS("."), "templates", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range reStaticSrc.FindAllStringSubmatch(string(raw), -1) {
			loaded++
			if _, err := os.Stat(filepath.Join("static", strings.TrimPrefix(m[1], "/static/"))); err != nil {
				t.Errorf("%s loads %s, which does not exist", path, m[1])
			}
		}
		for _, m := range reActionAttr.FindAllStringSubmatch(string(raw), -1) {
			if !defined[m[1]] {
				t.Errorf("%s names the handler %q, which no static script registers", path, m[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if loaded < 5 {
		t.Fatalf("only %d script tags seen", loaded)
	}
}
