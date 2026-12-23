// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package lint

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
)

// Fields and variables that carry text shown to the UI user.
var textFieldRe = regexp.MustCompile(`^(PageTitle|SuccessMsg|ErrorMsg|SuccessMessage|ErrorMessage|Message|Title|Titre|Detail|Label|Libelle|ConflictMessage|ShortcutBlockedReason|CatalogError|Hint|Placeholder|successMsg|errorMsg|pageTitle|title|message|detail|conflictMessage|msg|flash)$`)

// Functions whose string arguments are displayed: http.Error (2nd argument),
// renderErrorPage (title, message, detail), constructors of the declarant
// service layer's refusals.
var sinkArgs = map[string][]int{
	"Error":           {1}, // http.Error(w, msg, code)
	"renderErrorPage": {3, 4, 5},
	"errText":         {2},
	"errPage":         {2, 3, 4},
}

// GoFile finds readable strings hard-coded where a handler's Go code produces
// UI text. The arguments of log.*, fmt.Errorf and errors.New (logs, internal
// errors) are not targeted.
func GoFile(file string, src []byte) ([]Finding, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []Finding
	report := func(lit *ast.BasicLit) {
		if lit == nil || lit.Kind != token.STRING {
			return
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			return
		}
		t := stripVerbs(s)
		if strings.Contains(t, "?success=") || strings.Contains(t, "&success=") || strings.Contains(t, "?error=") || strings.Contains(t, "&error=") {
			if _, after, ok := strings.Cut(t, "="); ok {
				t = after
			}
		}
		if IsHuman(t) {
			out = append(out, Finding{File: file, Line: fset.Position(lit.Pos()).Line, Kind: "go", Text: normalize(s)})
		}
	}
	// lits returns the string literals of an expression (concatenations, fmt.Sprintf).
	var lits func(e ast.Expr) []*ast.BasicLit
	lits = func(e ast.Expr) []*ast.BasicLit {
		switch x := e.(type) {
		case *ast.BasicLit:
			return []*ast.BasicLit{x}
		case *ast.BinaryExpr:
			return append(lits(x.X), lits(x.Y)...)
		case *ast.ParenExpr:
			return lits(x.X)
		case *ast.CallExpr:
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "fmt" && strings.HasPrefix(sel.Sel.Name, "Sprint") && len(x.Args) > 0 {
					return lits(x.Args[0])
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "url" && sel.Sel.Name == "QueryEscape" && len(x.Args) > 0 {
					return lits(x.Args[0])
				}
			}
		}
		return nil
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			name := ""
			switch fn := x.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
			case *ast.SelectorExpr:
				name = fn.Sel.Name
				if id, ok := fn.X.(*ast.Ident); ok && (id.Name == "log" || id.Name == "errors") {
					return false
				}
				if id, ok := fn.X.(*ast.Ident); ok && id.Name == "fmt" && fn.Sel.Name == "Errorf" {
					return false
				}
				if id, ok := fn.X.(*ast.Ident); ok && id.Name == "http" && fn.Sel.Name == "Redirect" && len(x.Args) >= 3 {
					for _, l := range lits(x.Args[2]) {
						report(l)
					}
				}
			}
			if idx, ok := sinkArgs[name]; ok {
				for _, i := range idx {
					if i < len(x.Args) {
						for _, l := range lits(x.Args[i]) {
							report(l)
						}
					}
				}
			}
		case *ast.KeyValueExpr:
			key := ""
			switch k := x.Key.(type) {
			case *ast.Ident:
				key = k.Name
			case *ast.BasicLit:
				key, _ = strconv.Unquote(k.Value)
			}
			if textFieldRe.MatchString(key) {
				for _, l := range lits(x.Value) {
					report(l)
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				name := ""
				switch l := lhs.(type) {
				case *ast.Ident:
					name = l.Name
				case *ast.SelectorExpr:
					name = l.Sel.Name
				}
				if textFieldRe.MatchString(name) && i < len(x.Rhs) {
					for _, l := range lits(x.Rhs[i]) {
						report(l)
					}
				}
			}
		}
		return true
	})
	return out, nil
}

// GoKeys returns the catalogue keys cited literally by a Go file: i18n.T,
// i18n.N, i18n.HTML (2nd argument), i18n.M (1st argument) and Tr (2nd).
func GoKeys(file string, src []byte) ([]KeyUse, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []KeyUse
	add := func(e ast.Expr) {
		if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if k, err := strconv.Unquote(lit.Value); err == nil && keyLike(k) {
				out = append(out, KeyUse{file, fset.Position(lit.Pos()).Line, k})
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := c.Fun.(type) {
		case *ast.SelectorExpr:
			id, ok := fn.X.(*ast.Ident)
			if !ok || id.Name != "i18n" {
				return true
			}
			switch fn.Sel.Name {
			case "T", "N", "HTML":
				if len(c.Args) >= 2 {
					add(c.Args[1])
				}
			case "M":
				if len(c.Args) >= 1 {
					add(c.Args[0])
				}
			}
		case *ast.Ident:
			if fn.Name == "Tr" && len(c.Args) >= 2 {
				add(c.Args[1])
			}
		}
		return true
	})
	return out, nil
}

var keyLikeRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[A-Za-z0-9_:\-]+)+$`)

func keyLike(s string) bool { return keyLikeRe.MatchString(s) }
