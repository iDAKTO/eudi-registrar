// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

// Command i18n provides tooling for the registrar's translation catalogue.
// Run it from the repository root.
//
//	go run ./cmd/i18n check                      check the catalogue (keys, parameters, plurals, HTML, lengths)
//	go run ./cmd/i18n lint [template…]           visible text hard-coded in templates (all by default)
//	go run ./cmd/i18n lintgo [file.go…]          UI text hard-coded in the Go code of pkg/ui (handlers)
//	go run ./cmd/i18n stats                      number of keys per namespace, language and status
//	go run ./cmd/i18n export -lang el [-o f.csv] review file (UTF-8 CSV): key, English, translation, context; -captures DIR adds a screenshots column
//	go run ./cmd/i18n import -lang el f.csv      load a review file back into the catalogue
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"eudi-registrar/pkg/i18n"
	"eudi-registrar/pkg/i18n/lint"
	"eudi-registrar/pkg/ui"
)

const (
	templatesDir = "pkg/ui/templates"
	localesDir   = "pkg/i18n/locales"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	code := 0
	switch os.Args[1] {
	case "check":
		code, err = check()
	case "lint":
		code, err = lintCmd(os.Args[2:])
	case "lintgo":
		code, err = lintGoCmd(os.Args[2:])
	case "stats":
		err = stats()
	case "export":
		err = exportCmd(os.Args[2:])
	case "import":
		err = importCmd(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "i18n:", err)
		os.Exit(2)
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: go run ./cmd/i18n check | lint [template…] | lintgo [file.go…] | stats | export -lang <l> [-o file.csv] | import -lang <l> file.csv")
	os.Exit(2)
}

func loadCatalog() (*i18n.Catalog, error) {
	return i18n.Load(os.DirFS(localesDir), ".")
}

func check() (int, error) {
	c, err := loadCatalog()
	if err != nil {
		return 1, err
	}
	probs := c.Validate()
	for _, p := range probs {
		fmt.Println(p)
	}
	fmt.Printf("%d keys, %d problem(s)\n", len(c.Keys()), len(probs))
	if len(probs) > 0 {
		return 1, nil
	}
	return 0, nil
}

// templates returns the templates to analyse (paths relative to pkg/ui/templates).
func templates() ([]string, error) {
	var out []string
	err := filepath.WalkDir(templatesDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".html") {
			rel, _ := filepath.Rel(templatesDir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func lintCmd(args []string) (int, error) {
	files := args
	if len(files) == 0 {
		var err error
		if files, err = templates(); err != nil {
			return 1, err
		}
	}
	exc, err := lint.Exceptions()
	if err != nil {
		return 1, err
	}
	names := ui.TemplateFuncNames()
	total := 0
	for _, f := range files {
		rel := strings.TrimPrefix(filepath.ToSlash(f), templatesDir+"/")
		data, err := os.ReadFile(filepath.Join(templatesDir, rel))
		if err != nil {
			return 1, err
		}
		found, err := lint.Template(rel, string(data), names)
		if err != nil {
			return 1, err
		}
		kept, _ := lint.Filter(found, exc)
		for _, k := range kept {
			fmt.Println(k)
		}
		total += len(kept)
	}
	fmt.Printf("%d hard-coded visible text(s) in %d template(s)\n", total, len(files))
	if total > 0 {
		return 1, nil
	}
	return 0, nil
}

// goFiles returns the Go files of the UI handlers (tests excluded).
func goFiles() ([]string, error) {
	m, err := filepath.Glob("pkg/ui/*.go")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range m {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out, nil
}

func lintGoCmd(args []string) (int, error) {
	files := args
	if len(files) == 0 {
		var err error
		if files, err = goFiles(); err != nil {
			return 1, err
		}
	}
	exc, err := lint.Exceptions()
	if err != nil {
		return 1, err
	}
	total := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return 1, err
		}
		found, err := lint.GoFile(filepath.ToSlash(f), data)
		if err != nil {
			return 1, err
		}
		kept, _ := lint.Filter(found, exc)
		for _, k := range kept {
			fmt.Println(k)
		}
		total += len(kept)
	}
	fmt.Printf("%d hard-coded UI text(s) in %d Go file(s)\n", total, len(files))
	if total > 0 {
		return 1, nil
	}
	return 0, nil
}

func stats() error {
	c, err := loadCatalog()
	if err != nil {
		return err
	}
	src := c.Keys()
	byNS := map[string]int{}
	var nss []string
	for _, k := range src {
		ns := c.Source(k).File
		if byNS[ns] == 0 {
			nss = append(nss, ns)
		}
		byNS[ns]++
	}
	sort.Strings(nss)
	fmt.Printf("%-12s %6s\n", "namespace", "keys")
	for _, ns := range nss {
		fmt.Printf("%-12s %6d\n", ns, byNS[ns])
	}
	fmt.Printf("%-12s %6d\n", "total", len(src))
	for _, l := range c.Langs() {
		st := map[string]int{}
		n := 0
		for _, k := range src {
			if m := c.Get(l, k); m != nil {
				st[m.Status]++
				n++
			}
		}
		var parts []string
		for _, s := range []string{i18n.StatusSource, i18n.StatusProvisional, i18n.StatusTranslated, i18n.StatusReviewed} {
			if st[s] > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", s, st[s]))
			}
		}
		fmt.Printf("%s: %d/%d keys (%s)\n", l, n, len(src), strings.Join(parts, ", "))
	}
	return nil
}

func exportCmd(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	lang := fs.String("lang", "", "translation language (fr, el…)")
	out := fs.String("o", "", "CSV file (default: standard output)")
	shots := fs.String("captures", "", "directory of the screenshots to cite in a \"screenshots\" column (none by default: they are not published; e.g. proofs/i18n/captures)")
	_ = fs.Parse(args)
	if *lang == "" || !i18n.Supported(*lang) || *lang == i18n.Source {
		return fmt.Errorf("-lang: a target language (fr, el)")
	}
	c, err := loadCatalog()
	if err != nil {
		return err
	}
	w := os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	return writeReview(w, c, *lang, *shots)
}

func importCmd(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	lang := fs.String("lang", "", "translation language (fr, el…)")
	_ = fs.Parse(args)
	if *lang == "" || !i18n.Supported(*lang) || *lang == i18n.Source || fs.NArg() != 1 {
		return fmt.Errorf("usage: import -lang <fr|el> file.csv")
	}
	n, err := readReview(fs.Arg(0), *lang)
	if err != nil {
		return err
	}
	fmt.Printf("%d entry(ies) updated in %s/%s\n", n, localesDir, *lang)
	return nil
}
