// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"eudi-registrar/pkg/i18n"
)

// Columns of the review file. The last one, "screenshots", is written only when a directory of
// screenshots is given: the screenshots are generated locally and are not published, so the
// published file does not point to them.
var reviewHeader = []string{"key", "form", "namespace", "context", "max", "html", "english", "translation", "status", "note", "screenshots"}

// Screenshots to consult for a namespace.
var captures = map[string]string{
	"common":    "*",
	"theme":     "*",
	"public":    "*-public-*",
	"legal":     "*-public-*",
	"declarant": "*-declarant-*",
	"newreq":    "*-declarant-new-request*",
	"operator":  "*-operator-*",
	"admin":     "*-admin-*",
	"server":    "*",
	"notify":    "(e-mails: no screenshot)",
}

func shotsFor(dir, lang, ns string) string {
	p, ok := captures[ns]
	if !ok {
		return ""
	}
	if strings.HasPrefix(p, "(") {
		return p
	}
	return filepath.ToSlash(filepath.Join(dir, lang+p+".png"))
}

// writeReview writes the review file of a language: one row per text (one per
// plural form), with the English, the translation, its status, the context and
// the screenshots to consult when shotDir is not empty. UTF-8 with a BOM (for spreadsheets).
func writeReview(w io.Writer, c *i18n.Catalog, lang, shotDir string) error {
	if _, err := w.Write([]byte("\ufeff")); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	header := reviewHeader
	if shotDir == "" {
		header = header[:len(header)-1]
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, k := range c.Keys() {
		s := c.Source(k)
		t := c.Get(lang, k)
		forms := []string{""}
		if s.Plural() {
			forms = nil
			for _, f := range []string{"zero", "one", "two", "few", "many", "other"} {
				if _, ok := s.Forms[f]; ok {
					forms = append(forms, f)
				} else if t != nil && t.Forms != nil {
					if _, ok := t.Forms[f]; ok {
						forms = append(forms, f)
					}
				}
			}
		}
		for _, f := range forms {
			en, tr, status, note := s.Text, "", "", ""
			if f != "" {
				en = s.Forms[f]
			}
			if t != nil {
				tr = t.Text
				if f != "" {
					tr = t.Forms[f]
				}
				status, note = t.Status, t.Note
			}
			max := ""
			if s.Max > 0 {
				max = strconv.Itoa(s.Max)
			}
			html := ""
			if s.HTML {
				html = "html"
			}
			row := []string{k, f, s.File, s.Context, max, html, en, tr, status, note}
			if shotDir != "" {
				row = append(row, shotsFor(shotDir, lang, s.File))
			}
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

// readReview loads a review file: for each row, the translation, status and
// note replace those of the language's catalogue. The JSON files are rewritten
// in key order.
func readReview(path, lang string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	r := csv.NewReader(bytes.NewReader(data))
	rows, err := r.ReadAll()
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, fmt.Errorf("empty file")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	for _, need := range []string{"key", "form", "namespace", "translation", "status"} {
		if _, ok := col[need]; !ok {
			return 0, fmt.Errorf("column %q missing", need)
		}
	}
	type upd struct {
		form, text, status, note string
	}
	byFile := map[string]map[string][]upd{}
	for _, row := range rows[1:] {
		get := func(n string) string {
			if i, ok := col[n]; ok && i < len(row) {
				return row[i]
			}
			return ""
		}
		k, ns := get("key"), get("namespace")
		if k == "" || ns == "" {
			continue
		}
		if byFile[ns] == nil {
			byFile[ns] = map[string][]upd{}
		}
		byFile[ns][k] = append(byFile[ns][k], upd{get("form"), get("translation"), get("status"), get("note")})
	}
	n := 0
	for ns, keys := range byFile {
		file := filepath.Join(localesDir, lang, ns+".json")
		entries, meta, err := readOrdered(file)
		if err != nil {
			return n, err
		}
		for k, ups := range keys {
			e := entries.get(k)
			if e == nil {
				e = &entry{Key: k}
				entries.list = append(entries.list, e)
			}
			for _, u := range ups {
				if u.form == "" {
					e.Text = u.text
					e.Forms = nil
				} else {
					if e.Forms == nil {
						e.Forms = map[string]string{}
					}
					e.Forms[u.form] = u.text
				}
				e.Status, e.Note = u.status, u.note
			}
			n++
		}
		if err := writeOrdered(file, entries, meta); err != nil {
			return n, err
		}
	}
	return n, nil
}

type entry struct {
	Key    string
	Text   string
	Forms  map[string]string
	Status string
	Note   string
}

type ordered struct{ list []*entry }

func (o *ordered) get(k string) *entry {
	for _, e := range o.list {
		if e.Key == k {
			return e
		}
	}
	return nil
}

func readOrdered(file string) (*ordered, json.RawMessage, error) {
	o := &ordered{}
	data, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return o, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil {
		return nil, nil, err
	}
	var meta json.RawMessage
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		k := tok.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, nil, err
		}
		if k == "_meta" {
			meta = raw
			continue
		}
		e := &entry{Key: k}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			e.Text = s
		} else {
			var m map[string]string
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, nil, fmt.Errorf("%s: %s: %w", file, k, err)
			}
			e.Text, e.Status, e.Note = m["text"], m["status"], m["note"]
			for _, f := range []string{"zero", "one", "two", "few", "many", "other"} {
				if v, ok := m[f]; ok {
					if e.Forms == nil {
						e.Forms = map[string]string{}
					}
					e.Forms[f] = v
				}
			}
		}
		o.list = append(o.list, e)
	}
	return o, meta, nil
}

func jsonString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// writeOrdered writes a translation file: "_meta" first, then the entries in
// order; a simple entry without its own status is written as "key": "text".
func writeOrdered(file string, o *ordered, meta json.RawMessage) error {
	var b strings.Builder
	b.WriteString("{\n")
	first := true
	sep := func() {
		if !first {
			b.WriteString(",\n")
		}
		first = false
	}
	defStatus := ""
	if len(meta) > 0 {
		sep()
		var m struct {
			Status string `json:"status"`
		}
		_ = json.Unmarshal(meta, &m)
		defStatus = m.Status
		// json.Indent keeps the order of the header fields.
		var mb bytes.Buffer
		if err := json.Indent(&mb, meta, "  ", "  "); err != nil {
			return err
		}
		b.WriteString(`  "_meta": ` + mb.String())
	}
	for _, e := range o.list {
		sep()
		b.WriteString("  " + jsonString(e.Key) + ": ")
		if e.Status == defStatus {
			e.Status = "" // the file's default status
		}
		if e.Forms == nil && e.Status == "" && e.Note == "" {
			b.WriteString(jsonString(e.Text))
			continue
		}
		var parts []string
		if e.Forms == nil {
			parts = append(parts, `"text": `+jsonString(e.Text))
		}
		for _, f := range []string{"zero", "one", "two", "few", "many", "other"} {
			if v, ok := e.Forms[f]; ok {
				parts = append(parts, jsonString(f)+": "+jsonString(v))
			}
		}
		if e.Status != "" {
			parts = append(parts, `"status": `+jsonString(e.Status))
		}
		if e.Note != "" {
			parts = append(parts, `"note": `+jsonString(e.Note))
		}
		b.WriteString("{\n    " + strings.Join(parts, ",\n    ") + "\n  }")
	}
	b.WriteString("\n}\n")
	return os.WriteFile(file, []byte(b.String()), 0o644)
}
