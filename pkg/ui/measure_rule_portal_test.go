// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package ui_test

// The rule on operator measures, stated once, through the pages of the portal and the JSON API:
// once an operator has withdrawn the registration certificate of a use, no valid registration
// certificate for that use exists again unless an operator saw the exact content and agreed. Every
// step is a request to the real router; after every step the stored organisation and what is
// published are read, and nothing depends on which handler took which path. The twin of this table
// for the issuance service is in pkg/issuance/measure_rule_table_test.go.

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/crypto"
	"eudi-registrar/pkg/model"
)

// portalWorld is the portal after the first use has been given a harmless neighbour and an operator
// withdrew the certificate of the first use.
type portalWorld struct {
	t         *testing.T
	e         *guardEnv
	first     model.IntendedUse
	withdrawn string // identifier of the withdrawn certificate
	earlier   string // digest of the page of the lift before any step
	// earlierShown is the content that page showed.
	earlierShown string
	// lifted holds the contents that an operator saw on the page of a lift and lifted the measure for;
	// confirmed the contents that an operator confirmed on a review page, and stepConfirmed those of
	// the step that was just taken (a confirmation is the consent of the application that follows it).
	// All are keyed by service, use and digest.
	lifted        map[string]bool
	confirmed     map[string]bool
	stepConfirmed map[string]bool
	baseline      string // the content of the withdrawn use in the register while the measure stands
	seen          map[string]bool
	cancelled     bool
	released      bool // a certificate with a content an operator agreed to was issued for the use
	counter       int
	size          int
	everIdx       map[int]bool
	everSer       map[string]bool
	crlNumber     int64
	owners        map[int]string
}

func newPortalWorld(t *testing.T) *portalWorld {
	t.Helper()
	e := measureEnv(t)
	first, withdrawn := e.withdrawFirstUse()
	w := &portalWorld{t: t, e: e, first: first, withdrawn: withdrawn, lifted: map[string]bool{}, confirmed: map[string]bool{}, stepConfirmed: map[string]bool{}, seen: map[string]bool{},
		everIdx: map[int]bool{}, everSer: map[string]bool{}, owners: map[int]string{}}
	w.earlier = e.liftDigest(guardWRPA, withdrawn)
	w.earlierShown = w.contentSeenOnThePage()
	for _, c := range e.wrp(guardWRPA).Certificates {
		w.seen[c.ID] = true
	}
	_ = w.check()
	return w
}

func (w *portalWorld) tokenOf(id string) string {
	raw, err := w.e.fileRepo.GetWRPRCJWS(guardWRPA, id)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// contentSeenOnThePage is the digest of the content of the certificate of the first use, as the page of
// the lift shows it now.
func (w *portalWorld) contentSeenOnThePage() string {
	rec := w.e.wrp(guardWRPA)
	srv := rec.Services[0]
	for i := range srv.IntendedUses {
		if srv.IntendedUses[i].IntendedUseID == w.first.IntendedUseID {
			u := srv.IntendedUses[i]
			d, err := crypto.WRPRCContentDigest(rec, &srv, &u, nil)
			if err == nil {
				return d
			}
		}
	}
	return ""
}

// ---- Steps ------------------------------------------------------------------------------------

type portalStep struct {
	name string
	run  func(w *portalWorld)
	// single marks a step that only the single-step scenarios use: a variant of another step (the same
	// error path, the same life cycle change) that the pairs leave out to keep the table fast.
	single bool
}

func (w *portalWorld) held() *model.Request {
	var out *model.Request
	for _, r := range w.e.heldRequests(guardWRPA) {
		if r.Status == model.ReqStatusUnderReview {
			out = r
		}
	}
	return out
}

// acceptHeld is the decision of an operator on the request that is held for them, through the review
// page (confirm ticks the boxes the page offers) or through the JSON API (confirm sends confirmMeasures).
func (w *portalWorld) acceptHeld(viaAPI, confirm bool) {
	req := w.held()
	if req == nil {
		return
	}
	review := w.e.get("/operator/requests/"+req.RequestID, "ada")
	ids := measureIDs(review)
	var digests []string // the JSON API is confirmed with the digests of the content shown
	if confirm {
		if measured, err := w.e.issSvc.UsesUnderMeasure(req); err == nil {
			for _, m := range measured {
				digests = append(digests, m.ContentDigest)
				k := m.ServiceID + "|" + m.IntendedUseID + "|" + m.ContentDigest
				w.confirmed[k], w.stepConfirmed[k] = true, true
			}
		}
	}
	if !viaAPI {
		form := reviewForm("ACCEPT")
		if confirm {
			for _, id := range ids {
				form.Add("confirm_measure", id)
			}
		}
		w.e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/decision", "ada", form)
		return
	}
	body := map[string]any{"decision": "ACCEPTED", "reason": "Accepted by the scenario", "checks": map[string]bool{
		"check_legal_name": true, "check_identifiers": true, "check_url": true, "check_mandate": true,
		"check_entitlements": true, "check_intermediary": true, "check_no_other_registration": true, "check_annex3_status": true,
	}}
	if confirm {
		body["confirmMeasures"] = digests
	}
	raw, _ := json.Marshal(body)
	hr := httptest.NewRequest(http.MethodPost, "/api/requests/"+req.RequestID+"/decision", bytes.NewReader(raw))
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Authorization", "Bearer "+w.e.token("oscar"))
	w.e.router.ServeHTTP(httptest.NewRecorder(), hr)
}

func (w *portalWorld) refuseHeld() {
	if req := w.held(); req != nil {
		w.e.do(http.MethodPost, "/operator/requests/"+req.RequestID+"/decision", "oscar", url.Values{"action": {"REFUSE"}, "refusal_reason": {"Refused by the scenario"}})
	}
}

// lift lifts the measure on the withdrawn certificate. The operator who lifts with the digest of a
// page has seen the content of that page.
func (w *portalWorld) lift(digest func() string, shown func() string) {
	var cert *model.CertificateHistoryEntry
	for _, c := range w.e.wrp(guardWRPA).Certificates {
		if c.ID == w.withdrawn && c.OperatorHold {
			cc := c
			cert = &cc
		}
	}
	if cert == nil {
		return
	}
	seen := shown()
	d := digest()
	rec := w.e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lift-hold", "oscar", url.Values{"cert_id": {w.withdrawn}, "reason": {"checked"}, "content_digest": {d}})
	if rec.Code == http.StatusSeeOther && d != "" {
		w.lifted[cert.ServiceID+"|"+cert.IUseID+"|"+seen] = true
	}
}

func (w *portalWorld) lifecycle(action string) {
	form := url.Values{"action": {action}, "origin": {"CONTROL_BODY"}, "control_ref": {"REF-1"}, "lifecycle_reason": {"By the scenario"}}
	w.e.do(http.MethodPost, "/operator/wrp/"+guardWRPA+"/lifecycle", "oscar", form)
}

func (w *portalWorld) expireAccessCertificate() {
	rec := w.e.wrp(guardWRPA).Clone()
	for i := range rec.Certificates {
		if rec.Certificates[i].Type == "WRPAC" && rec.Certificates[i].Status == "VALID" {
			rec.Certificates[i].ExpiresAt = time.Now().Add(-time.Hour)
		}
	}
	if err := w.e.fileRepo.SaveWRP(rec); err != nil {
		w.t.Fatal(err)
	}
}

func portalSteps() []portalStep {
	return []portalStep{
		{name: "declarant edits the withheld use", run: func(w *portalWorld) { w.e.editFirstUse(w.first) }},
		{name: "declarant files a new use", run: func(w *portalWorld) {
			w.counter++
			w.e.fileUsage(fmt.Sprintf("iuse-new-%d", w.counter))
		}},
		{name: "declarant files the withheld use again with its own content", run: func(w *portalWorld) {
			form := usageForm(w.e, guardWRPA, w.first.IntendedUseID)
			w.e.do(http.MethodPost, "/declarant/new-request", "alice", form)
		}},
		{name: "operator accepts the held change on the review page and ticks the boxes", run: func(w *portalWorld) { w.acceptHeld(false, true) }},
		{name: "operator accepts the held change on the review page without the boxes", run: func(w *portalWorld) { w.acceptHeld(false, false) }},
		{name: "operator accepts the held change through the JSON API with confirmMeasures", run: func(w *portalWorld) { w.acceptHeld(true, true) }},
		{name: "operator accepts the held change through the JSON API without confirmMeasures", run: func(w *portalWorld) { w.acceptHeld(true, false) }},
		{name: "operator refuses the held change", single: true, run: func(w *portalWorld) { w.refuseHeld() }},
		{name: "operator lifts the measure with the digest of the page", run: func(w *portalWorld) {
			w.lift(func() string { return w.e.liftDigest(guardWRPA, w.withdrawn) }, w.contentSeenOnThePage)
		}},
		{name: "operator lifts the measure with an earlier digest", single: true, run: func(w *portalWorld) {
			w.lift(func() string { return w.earlier }, func() string { return w.earlierShown })
		}},
		{name: "operator lifts the measure without a digest", single: true, run: func(w *portalWorld) { w.lift(func() string { return "" }, w.contentSeenOnThePage) }},
		{name: "operator suspends the organisation", run: func(w *portalWorld) { w.lifecycle("SUSPEND") }},
		{name: "operator resumes the organisation", run: func(w *portalWorld) { w.lifecycle("RESUME") }},
		{name: "declarant cancels the organisation", run: func(w *portalWorld) { w.e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/cancel", "alice", nil) }},
		{name: "declarant suspends the organisation", single: true, run: func(w *portalWorld) {
			w.e.do(http.MethodPost, "/declarant/wrp/"+guardWRPA+"/suspend", "alice", nil)
		}},
		{name: "the access certificate expires", run: func(w *portalWorld) { w.expireAccessCertificate() }},
	}
}

// ---- The invariant ----------------------------------------------------------------------------

func (w *portalWorld) check() []string {
	var out []string
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	rec := w.e.wrp(guardWRPA)
	withdrawnKey := ""
	for _, c := range rec.Certificates {
		if c.ID == w.withdrawn {
			withdrawnKey = c.ServiceID + "|" + c.IUseID
		}
	}
	// The rule. The use is withdrawn until a certificate with a content an operator saw is issued.
	for _, c := range rec.Certificates {
		if c.Type != "WRPRC" || w.seen[c.ID] {
			continue
		}
		w.seen[c.ID] = true
		tok := w.tokenOf(c.ID)
		if tok == "" {
			continue
		}
		d, err := crypto.WRPRCTokenContentDigest(tok)
		if err != nil {
			add("the token of %s cannot be read: %v", c.ID, err)
			continue
		}
		if c.ContentDigest != d {
			add("the digest recorded for certificate %s is not the digest of its token", c.ID)
		}
		if c.ServiceID+"|"+c.IUseID == withdrawnKey && withdrawnKey != "" && !w.lifted[withdrawnKey+"|"+d] && !w.stepConfirmed[withdrawnKey+"|"+d] && !w.released {
			add("a certificate for the withdrawn use was issued (id %s) with content that no operator saw and agreed to: the rule on measures is broken", c.ID)
		}
		if c.ServiceID+"|"+c.IUseID == withdrawnKey && (w.lifted[withdrawnKey+"|"+d] || w.stepConfirmed[withdrawnKey+"|"+d]) {
			w.released = true
		}
	}
	// The register does not change the content of the use while its certificate is under a measure,
	// unless an operator confirmed the change.
	standing := false
	for _, c := range rec.Certificates {
		if c.ID == w.withdrawn && c.OperatorHold {
			standing = true
		}
	}
	if !standing {
		w.baseline = ""
	} else if now := w.contentSeenOnThePage(); w.baseline == "" {
		w.baseline = now
	} else if now != "" && now != w.baseline && !w.confirmed[withdrawnKey+"|"+now] {
		add("the register changed the content of the use while its certificate is under a measure, and no operator confirmed the change")
	}
	w.stepConfirmed = map[string]bool{}
	// The lists.
	published := map[int]bool{}
	if idx, err := crypto.ExtractRevokedIndicesFromStatusListJWT(w.e.issSvc.GetStatusList()); err == nil {
		for _, i := range idx {
			published[i] = true
		}
	} else {
		add("the published status list cannot be read: %v", err)
	}
	for _, c := range rec.Certificates {
		if c.Type != "WRPRC" {
			continue
		}
		idx, ok := tokenIndex(w.tokenOf(c.ID))
		if !ok {
			continue
		}
		if o, dup := w.owners[idx]; dup && o != c.ID {
			add("status list position %d belongs to two tokens", idx)
		}
		w.owners[idx] = c.ID
		switch {
		case c.Status == "REVOKED" && !published[idx]:
			add("certificate %s is revoked (withheld: %t) and the published status list says valid (position %d)", c.ID, c.OperatorHold, idx)
		case c.Status == "VALID" && published[idx]:
			add("certificate %s is valid and the published status list says revoked (position %d)", c.ID, idx)
		}
	}
	for i := range w.everIdx {
		if !published[i] {
			add("status list position %d was published as revoked and is valid again", i)
		}
	}
	for i := range published {
		w.everIdx[i] = true
	}
	serials := map[string]bool{}
	if der := w.e.issSvc.GetCRL(); len(der) > 0 {
		if rl, err := x509.ParseRevocationList(der); err == nil {
			for _, e := range rl.RevokedCertificateEntries {
				serials[e.SerialNumber.String()] = true
			}
			if rl.Number != nil {
				if n := rl.Number.Int64(); n < w.crlNumber {
					add("the revocation list number went down from %d to %d", w.crlNumber, n)
				} else {
					w.crlNumber = n
				}
			}
		}
	}
	for _, c := range rec.Certificates {
		if c.Type != "WRPAC" {
			continue
		}
		n, ok := new(big.Int).SetString(c.SerialHex, 16)
		if !ok {
			continue
		}
		switch {
		case c.Status == "REVOKED" && !serials[n.String()] && c.ExpiresAt.After(time.Now()):
			add("access certificate %s is revoked (withheld: %t) and absent from the published revocation list", c.SerialHex, c.OperatorHold)
		case c.Status == "VALID" && serials[n.String()]:
			add("access certificate %s is valid and the revocation list revokes it", c.SerialHex)
		}
	}
	for s := range w.everSer {
		if !serials[s] {
			add("serial %s was published as revoked and is published as valid again", s)
		}
	}
	for s := range serials {
		w.everSer[s] = true
	}
	// The life cycle.
	status := model.CanonicalWRPStatus(rec.Status)
	if status == model.WRPStatusSuspended || status == model.WRPStatusCancelled {
		for _, c := range rec.Certificates {
			if c.Status == "VALID" {
				add("the organisation is %s and certificate %s (%s) is valid", status, c.ID, c.Type)
			}
		}
	}
	if w.cancelled {
		if status != model.WRPStatusCancelled {
			add("a cancelled organisation is %s now", status)
		}
		if len(rec.Certificates) > w.size {
			add("a certificate was issued after the cancellation")
		}
	} else if status == model.WRPStatusCancelled {
		w.cancelled, w.size = true, len(rec.Certificates)
	}
	return out
}

func tokenIndex(token string) (int, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, false
	}
	var p map[string]any
	if json.Unmarshal(raw, &p) != nil {
		return 0, false
	}
	idx, _, err := crypto.ParseWRPRCStatus(p["status"])
	return idx, err == nil
}

// ---- The table --------------------------------------------------------------------------------

// knownOpenPortal lists the sequences of steps that break the invariant today, after the withdrawal.
// A scenario that matches one is skipped with the sentence; the test fails when an entry matches no
// scenario that breaks the invariant, so that the fix removes it.
var knownOpenPortal = []struct {
	steps    []string
	sentence string
}{}

func stepNamed(steps []portalStep, name string) portalStep {
	for _, s := range steps {
		if s.name == name {
			return s
		}
	}
	panic("no step named " + name)
}

func matchesPortal(pattern, steps []string) bool {
	i := 0
	for _, s := range steps {
		if i < len(pattern) && strings.Contains("|"+pattern[i]+"|", "|"+s+"|") {
			i++
		}
	}
	return i == len(pattern)
}

// Every step of the portal, every ordered pair of them, and the triples that follow the end of the
// access certificate with a lift, after an operator withdrew the certificate of a use: after every step
// the invariant holds.
func TestPortal_MeasureRuleHoldsAfterEveryStepAndPair(t *testing.T) {
	steps := portalSteps()
	type scenario struct {
		name  string
		steps []portalStep
	}
	var scenarios []scenario
	push := func(s ...portalStep) {
		var names []string
		for _, x := range s {
			names = append(names, x.name)
		}
		scenarios = append(scenarios, scenario{strings.Join(names, " -> "), s})
	}
	for _, a := range steps {
		push(a)
	}
	var core []portalStep
	for _, a := range steps {
		if !a.single {
			core = append(core, a)
		}
	}
	for _, a := range core {
		for _, b := range core {
			push(a, b)
		}
	}
	expires, lifts := stepNamed(steps, "the access certificate expires"), stepNamed(steps, "operator lifts the measure with the digest of the page")
	for _, c := range core {
		push(expires, lifts, c)
	}
	// A change that an operator accepted and confirmed while the measure stands, then a lift with the
	// digest of a page shown before it.
	edit, ticked, earlier := stepNamed(steps, "declarant edits the withheld use"), stepNamed(steps, "operator accepts the held change on the review page and ticks the boxes"), stepNamed(steps, "operator lifts the measure with an earlier digest")
	push(edit, ticked, earlier)
	hits := make([]int, len(knownOpenPortal))
	var mu sync.Mutex
	t.Run("scenarios", func(t *testing.T) {
		for _, sc := range scenarios {
			sc := sc
			t.Run(sc.name, func(t *testing.T) {
				t.Parallel()
				w := newPortalWorld(t)
				var broken []string
				var names []string
				for _, st := range sc.steps {
					st.run(w)
					names = append(names, st.name)
					for _, v := range w.check() {
						broken = append(broken, fmt.Sprintf("after %q: %s", st.name, v))
					}
				}
				if len(broken) == 0 {
					return
				}
				for i, k := range knownOpenPortal {
					if matchesPortal(k.steps, names) {
						mu.Lock()
						hits[i]++
						mu.Unlock()
						t.Skipf("known open: %s (%s)", k.sentence, broken[0])
					}
				}
				for _, b := range broken {
					t.Errorf("%s", b)
				}
			})
		}
	})
	for i, k := range knownOpenPortal {
		if hits[i] == 0 {
			t.Errorf("knownOpenPortal entry %q matches no scenario that breaks the invariant any more: remove it", strings.Join(k.steps, " -> "))
		}
	}
}
