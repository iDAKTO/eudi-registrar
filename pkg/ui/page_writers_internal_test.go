// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// A page that holds a stored text must go through writeHTMLPage, the one place that marks the
// invisible and text-direction characters. The test walks the functions of the package: one that
// renders a template, builds an HTML document in a string or sets an HTML content type has to call
// writeHTMLPage, and nothing else may set that content type. A new way of writing a page that
// skips the marking is noticed here.
func TestEveryPageIsWrittenThroughWriteHTMLPage(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	pages := 0
	for _, pkg := range pkgs {
		for fileName, file := range pkg.Files {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil || fn.Name.Name == "writeHTMLPage" {
					continue
				}
				writesPage, callsWriter := false, false
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					switch x := n.(type) {
					case *ast.CallExpr:
						if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
							switch sel.Sel.Name {
							case "ExecuteTemplate":
								writesPage = true
							case "writeHTMLPage":
								callsWriter = true
							case "Set":
								if len(x.Args) == 2 && isStringLiteral(x.Args[0], "Content-Type") && isStringPrefix(x.Args[1], "text/html") {
									writesPage = true
								}
							}
						}
					case *ast.BasicLit:
						if x.Kind == token.STRING && (strings.Contains(x.Value, "<!DOCTYPE") || strings.Contains(x.Value, "<html")) {
							writesPage = true
						}
					}
					return true
				})
				if writesPage {
					pages++
					if !callsWriter {
						t.Errorf("%s: %s writes a page without writeHTMLPage, so the invisible and text-direction characters of the texts it shows are not marked", fileName, fn.Name.Name)
					}
				}
			}
		}
	}
	if pages < 3 {
		t.Fatalf("found %d functions that write a page, want at least 3 (the pages, the error page, the statement): the walk no longer sees them", pages)
	}
}

func isStringLiteral(e ast.Expr, want string) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING && strings.Trim(lit.Value, "\"`") == want
}

func isStringPrefix(e ast.Expr, prefix string) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING && strings.HasPrefix(strings.Trim(lit.Value, "\"`"), prefix)
}
