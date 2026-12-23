// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// writtenComments finds the comments of the history of a request that the code of the product
// writes: the Comment field of every history entry (a text, a concatenation that starts with a
// text, or fmt.Sprintf with a text) and the comment given to abandonRequest. It returns a sample
// of each, with its variable part replaced by "SAMPLE" (a number by 7), and the names of values
// that are not a text it can read (the test lists those it knows below).
func writtenComments(t *testing.T) (samples map[string]string, unread []string) {
	t.Helper()
	samples = map[string]string{}
	verbs := regexp.MustCompile(`%[sdv]`)
	sample := func(format string) string {
		return verbs.ReplaceAllStringFunc(format, func(v string) string {
			if v == "%d" {
				return "7"
			}
			return "SAMPLE"
		})
	}
	// Constants of the package: a comment may name one.
	consts := map[string]string{}
	fset := token.NewFileSet()
	var files []*ast.File
	err := filepath.Walk("..", func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return perr
		}
		files = append(files, f)
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.CONST {
				for _, s := range g.Specs {
					vs := s.(*ast.ValueSpec)
					for i, n := range vs.Names {
						if i < len(vs.Values) {
							if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								consts[n.Name], _ = strconv.Unquote(lit.Value)
							}
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var read func(e ast.Expr) (string, bool)
	read = func(e ast.Expr) (string, bool) {
		switch x := e.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				s, _ := strconv.Unquote(x.Value)
				return s, true
			}
		case *ast.BinaryExpr:
			if x.Op == token.ADD {
				if l, ok := read(x.X); ok {
					return l + "SAMPLE", true
				}
			}
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Sprintf" && len(x.Args) > 0 {
				if f, ok := read(x.Args[0]); ok {
					return sample(f), true
				}
			}
		case *ast.Ident:
			if s, ok := consts[x.Name]; ok {
				return s, true
			}
		}
		return "", false
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				keys := map[string]ast.Expr{}
				for _, el := range x.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok {
							keys[id.Name] = kv.Value
						}
					}
				}
				c, ok := keys["Comment"]
				_, hasTo := keys["To"]
				if !ok || !hasTo {
					return true
				}
				if s, ok := read(c); ok {
					samples[s] = s
				} else if id, ok := c.(*ast.Ident); ok {
					unread = append(unread, id.Name)
				} else {
					unread = append(unread, "an expression of "+fset.Position(c.Pos()).String())
				}
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.SelectorExpr); ok && id.Sel.Name == "abandonRequest" && len(x.Args) >= 5 {
					if s, ok := read(x.Args[4]); ok {
						samples[s] = s
					} else {
						unread = append(unread, "the comment given to abandonRequest at "+fset.Position(x.Pos()).String())
					}
				}
			}
			return true
		})
	}
	return samples, unread
}

// Every comment that the product writes in the history of a request has its translation: the page
// of the declarant shows it in the language of the page, with its variable part. A comment that is
// added to the code without an entry in the table of history lines fails here.
func TestHistoryComments_EveryLineTheProductWritesIsTranslated(t *testing.T) {
	samples, unread := writtenComments(t)
	if len(samples) < 20 {
		t.Fatalf("only %d comments found in the code: the scan is broken", len(samples))
	}
	// Comments that are a name and not a text, written by code the scan reads by name.
	valuesByName := map[string][]string{
		// operator_domains: the domain names of a service, with the reason of the operator when there is one.
		"historyComment": {
			"The registrar changed the domain names of the service: [SAMPLE]",
			"The registrar changed the domain names of the service: [SAMPLE] (reason: SAMPLE)",
		},
		// The comment given by abandonRequest is read at each call.
		"comment": nil,
	}
	for _, name := range unread {
		vals, known := valuesByName[name]
		if !known {
			t.Errorf("the history comment %s is not a text the scan can read: add it to valuesByName with its possible texts", name)
		}
		for _, v := range vals {
			samples[v] = v
		}
	}
	// Wordings that older requests carry, which the code no longer writes: they stay readable.
	for _, old := range []string{
		"Operator confirmed the issuance of certificates under a measure: SAMPLE",
	} {
		samples[old] = old
	}
	for _, text := range samples {
		for _, lang := range []string{"fr", "el"} {
			got := historyComment(lang, text)
			if got == text {
				t.Errorf("?lang=%s: the history line %q is not translated", lang, text)
				continue
			}
			if strings.Contains(text, "SAMPLE") && !strings.Contains(got, "SAMPLE") {
				t.Errorf("?lang=%s: the translation of %q drops its variable part: %q", lang, text, got)
			}
			if strings.Contains(text, " 7 ") && !strings.Contains(got, "7") {
				t.Errorf("?lang=%s: the translation of %q drops its numbers: %q", lang, text, got)
			}
		}
	}
}
