// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package issuance_test

import (
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"eudi-registrar/pkg/model"
)

// A step is one thing somebody does after the operator withdrew the certificate of the use U.
type measureStep struct {
	name string
	run  func(w *measureWorld)
	// extra marks a step that only the single-step and the sampled triple scenarios use: it is a
	// variant of a step that the pairs already have (another reason code, the same change by the second
	// instance), left out of the pairs to keep the table fast.
	extra bool
	// replica is set when the step runs on the second instance, which then starts with the scenario.
	replica bool
}

const (
	nearExpiry = 340 * 24 * time.Hour // the registration certificates expire within the renewal window
	pastExpiry = 400 * 24 * time.Hour // they expired
)

// measureSteps is the whole vocabulary, built once from small pieces. A step that does not apply to
// the state it meets (nothing to lift, no held request) does nothing: the pair is still checked.
func measureSteps() []measureStep {
	var steps []measureStep
	add := func(name string, run func(w *measureWorld)) {
		steps = append(steps, measureStep{name: name, run: run, replica: strings.HasPrefix(name, "second instance")})
	}
	addExtra := func(name string, run func(w *measureWorld)) {
		steps = append(steps, measureStep{name: name, run: run, extra: true, replica: strings.HasPrefix(name, "second instance")})
	}

	// The declarant files a change.
	for _, c := range declarantChanges {
		c := c
		addStep := add
		switch c.name {
		case "edit the privacy policy of the withheld use", "switch to another intermediary", "remove the intermediaries",
			"deactivate the service", "reactivate the service", "use both intermediaries", "rename the service identifier", "declare a provider service":
			addStep = addExtra
		}
		addStep("declarant: "+c.name, func(w *measureWorld) { w.file(w.a, c) })
	}
	// An operator decides, or the declarant gives up, on the change that is held.
	add("operator: accepts the held change and confirms the measure", func(w *measureWorld) { w.decide(w.a, true) })
	add("operator: accepts the held change without confirming the measure", func(w *measureWorld) { w.decide(w.a, false) })
	addExtra("operator: refuses the held change", func(w *measureWorld) { w.closeHeld(model.ReqStatusRefused) })
	addExtra("declarant: abandons the held change", func(w *measureWorld) { w.closeHeld(model.ReqStatusAbandoned) })
	// An operator withdraws a certificate, with each reason code.
	for _, code := range []string{"privilegeWithdrawn", "keyCompromise", "cessationOfOperation", "affiliationChanged", "superseded"} {
		code := code
		addStep := add
		if code != "privilegeWithdrawn" {
			addStep = addExtra
		}
		addStep("operator: withdraws the certificate of the use ("+code+")", func(w *measureWorld) { w.withdraw(w.a, worldUse, code) })
	}
	add("operator: withdraws the certificate of the other use", func(w *measureWorld) { w.withdraw(w.a, worldOther, "privilegeWithdrawn") })
	add("operator: withdraws the access certificate", func(w *measureWorld) { w.withdraw(w.a, "WRPAC", "keyCompromise") })
	// The same use identifier under the second service (see "declare the withheld content in a second service").
	addExtra("operator: withdraws the certificate of the use under the second service", func(w *measureWorld) {
		w.withdrawIn(w.a, worldSecondSrv, worldUse, "privilegeWithdrawn")
	})
	// An operator lifts a measure.
	add("operator: lifts the measure with the digest of the page", func(w *measureWorld) { w.lift(w.a, worldUse, liftWithPageDigest) })
	add("operator: lifts the measure with an earlier digest", func(w *measureWorld) { w.lift(w.a, worldUse, liftWithEarlierDigest) })
	addExtra("operator: lifts the measure without a digest", func(w *measureWorld) { w.lift(w.a, worldUse, liftWithoutDigest) })
	addExtra("operator: lifts the measure on the other use", func(w *measureWorld) { w.lift(w.a, worldOther, liftWithPageDigest) })
	add("operator: lifts the measure on the access certificate", func(w *measureWorld) { w.lift(w.a, "WRPAC", liftWithPageDigest) })
	addExtra("operator: lifts the measure on the use under the second service", func(w *measureWorld) {
		w.liftIn(w.a, worldSecondSrv, worldUse, liftWithPageDigest)
	})
	// The certificate of a provider service (no intended use) is withdrawn and lifted too.
	addExtra("operator: withdraws the certificate of the provider service", func(w *measureWorld) { w.withdraw(w.a, "", "privilegeWithdrawn") })
	addExtra("operator: lifts the measure on the provider service", func(w *measureWorld) { w.lift(w.a, "", liftWithPageDigest) })
	// Life cycle. The organisation cancels itself through the same function as an operator does.
	add("operator: suspends the organisation", func(w *measureWorld) { w.end(w.a, model.WRPStatusSuspended) })
	add("operator: resumes the organisation", func(w *measureWorld) { w.resume(w.a) })
	addExtra("operator: resumes the organisation, the resumption is not recorded", func(w *measureWorld) { w.resumeNotRecorded(w.a) })
	add("operator or organisation: cancels the organisation", func(w *measureWorld) { w.end(w.a, model.WRPStatusCancelled) })
	// Jobs and time.
	add("job: renewal near the expiry of the certificates", func(w *measureWorld) { w.renew(w.a, nearExpiry) })
	add("job: renewal after the certificates expired", func(w *measureWorld) { w.renew(w.a, pastExpiry) })
	addExtra("job: seeding runs again", func(w *measureWorld) { w.seed(w.a) })
	add("time: the access certificate expires", func(w *measureWorld) { w.expireAccessCertificate() })
	// The signer refuses the next registration certificate it is asked for (once).
	addExtra("signer: refuses the next registration certificate", func(w *measureWorld) {
		w.a.SetIssuer(&failingNthIssuer{Issuer: w.a.Issuer(), failOn: 1})
	})
	// A second instance of the service over the same store does any of these in between.
	add("second instance: the declarant's edit of the withheld use", func(w *measureWorld) { w.file(w.on(true), declarantChanges[0]) })
	addExtra("second instance: declares the withheld use again", func(w *measureWorld) { w.file(w.on(true), declarantChanges[10]) })
	addExtra("second instance: adds an intermediary", func(w *measureWorld) { w.file(w.on(true), declarantChanges[6]) })
	add("second instance: lifts the measure with the digest of the page", func(w *measureWorld) { w.lift(w.on(true), worldUse, liftWithPageDigest) })
	add("second instance: accepts the held change and confirms the measure", func(w *measureWorld) { w.decide(w.on(true), true) })
	addExtra("second instance: withdraws the certificate of the other use", func(w *measureWorld) { w.withdraw(w.on(true), worldOther, "privilegeWithdrawn") })
	add("second instance: renewal near the expiry of the certificates", func(w *measureWorld) { w.renew(w.on(true), nearExpiry) })
	addExtra("second instance: suspends the organisation", func(w *measureWorld) { w.end(w.on(true), model.WRPStatusSuspended) })
	addExtra("second instance: resumes the organisation", func(w *measureWorld) { w.resume(w.on(true)) })
	add("second instance: cancels the organisation", func(w *measureWorld) { w.end(w.on(true), model.WRPStatusCancelled) })
	return steps
}

// knownOpen lists the sequences of steps, after the withdrawal of the certificate of the use U, that
// break the invariant today. A sequence is matched when its steps appear, in this order, in the
// scenario (not necessarily next to each other). The scenario is run all the same: if it breaks the
// invariant it is skipped with the sentence, and the test fails when an entry matches no scenario
// that breaks the invariant any more, so that whoever fixes the path removes the entry.
type openPath struct {
	steps    []string
	sentence string
}

// A step of a sequence may list alternatives separated by "|".
var knownOpen = []openPath{}

// longSequences are scenarios of more than three steps that the pairs and the sampled triples cannot
// reach: the certificates of one use through two intermediaries both withdrawn, the certificate of a
// provider service, a service identifier renamed, a use withdrawn again after a lift.
var longSequences = [][]string{
	{"declarant: use both intermediaries", "operator: accepts the held change and confirms the measure",
		"operator: lifts the measure with the digest of the page", "operator: withdraws the certificate of the use (privilegeWithdrawn)", "operator: withdraws the certificate of the use (privilegeWithdrawn)",
		"operator: lifts the measure with the digest of the page", "job: renewal near the expiry of the certificates"},
	{"declarant: use both intermediaries", "operator: accepts the held change and confirms the measure",
		"operator: lifts the measure with the digest of the page", "operator: withdraws the certificate of the use (privilegeWithdrawn)", "operator: withdraws the certificate of the use (privilegeWithdrawn)",
		"operator: lifts the measure with an earlier digest", "declarant: edit the purpose of the withheld use",
		"operator: accepts the held change without confirming the measure"},
	{"declarant: use both intermediaries", "operator: accepts the held change and confirms the measure",
		"operator: lifts the measure with the digest of the page", "operator: withdraws the certificate of the use (privilegeWithdrawn)", "operator: withdraws the certificate of the use (privilegeWithdrawn)",
		"declarant: edit the privacy policy of the withheld use", "operator: accepts the held change and confirms the measure",
		"operator: lifts the measure with an earlier digest", "second instance: lifts the measure with the digest of the page"},
	{"declarant: declare a provider service", "operator: accepts the held change and confirms the measure",
		"operator: withdraws the certificate of the provider service", "declarant: edit a field of the service",
		"operator: accepts the held change without confirming the measure", "operator: lifts the measure on the provider service",
		"job: renewal near the expiry of the certificates"},
	{"declarant: declare a provider service", "operator: accepts the held change and confirms the measure",
		"operator: withdraws the certificate of the provider service", "operator: withdraws the certificate of the use (privilegeWithdrawn)",
		"operator: suspends the organisation", "operator: resumes the organisation", "operator: lifts the measure on the provider service",
		"operator: lifts the measure with the digest of the page"},
	{"declarant: rename the service identifier", "operator: accepts the held change and confirms the measure",
		"operator: lifts the measure with the digest of the page", "operator: withdraws the certificate of the use (privilegeWithdrawn)",
		"operator: lifts the measure with an earlier digest"},
	{"declarant: rename the service identifier", "operator: accepts the held change without confirming the measure",
		"operator: lifts the measure with the digest of the page", "job: renewal after the certificates expired"},
	{"operator: lifts the measure with the digest of the page", "operator: withdraws the certificate of the use (privilegeWithdrawn)",
		"declarant: edit the purpose of the withheld use", "operator: accepts the held change without confirming the measure",
		"job: renewal after the certificates expired", "operator: lifts the measure with the digest of the page"},
	{"operator: lifts the measure with the digest of the page", "operator: withdraws the certificate of the use (privilegeWithdrawn)",
		"declarant: declare the withheld content in a second service", "operator: accepts the held change without confirming the measure",
		"operator: lifts the measure with an earlier digest"},
	// One use identifier under two services, withdrawn under both: a lift clears the measure of its own
	// service and use only, whichever of the two is lifted first.
	{"declarant: declare the withheld content in a second service", "operator: accepts the held change and confirms the measure",
		"operator: withdraws the certificate of the use under the second service", "operator: lifts the measure on the use under the second service",
		"job: renewal near the expiry of the certificates", "operator: lifts the measure with the digest of the page"},
	{"declarant: declare the withheld content in a second service", "operator: accepts the held change and confirms the measure",
		"operator: withdraws the certificate of the use under the second service", "operator: lifts the measure with the digest of the page",
		"declarant: edit the purpose of the withheld use", "operator: accepts the held change without confirming the measure",
		"operator: lifts the measure on the use under the second service", "job: renewal after the certificates expired"},
}

// ---- Scenario generation ----------------------------------------------------------------------

// The table is capped so that the package stays fast: every single step, every ordered pair of the
// steps that are not marked extra, the triples that start with a state-changing pair (the access
// certificate gone, a second measure, a suspension, the certificates expired, followed by a lift) and a
// sample of the other triples that a seed fixes.
const (
	tripleSample = 60
	tripleSeed   = 20261223
)

type scenario struct {
	name  string
	steps []measureStep
}

func scenarioName(steps []measureStep) string {
	var parts []string
	for _, s := range steps {
		parts = append(parts, s.name)
	}
	return strings.Join(parts, " -> ")
}

func stepsNamed(all []measureStep, names ...string) []measureStep {
	var out []measureStep
	for _, n := range names {
		found := false
		for _, s := range all {
			if s.name == n {
				out = append(out, s)
				found = true
			}
		}
		if !found {
			panic("no step named " + n)
		}
	}
	return out
}

func generateScenarios(all []measureStep) []scenario {
	var out []scenario
	seen := map[string]bool{}
	push := func(steps ...measureStep) {
		if n := scenarioName(steps); !seen[n] {
			seen[n] = true
			out = append(out, scenario{name: n, steps: steps})
		}
	}
	var core []measureStep
	for _, a := range all {
		push(a)
		if !a.extra {
			core = append(core, a)
		}
	}
	for _, a := range core {
		for _, b := range core {
			push(a, b)
		}
	}
	// A state that changes what the next steps meet, then a lift, then anything a person does next.
	preps := stepsNamed(all,
		"time: the access certificate expires",
		"operator: withdraws the access certificate",
		"operator: suspends the organisation",
		"job: renewal after the certificates expired",
		"signer: refuses the next registration certificate",
	)
	lifts := stepsNamed(all, "operator: lifts the measure with the digest of the page")
	var next []measureStep
	for _, a := range core {
		if strings.HasPrefix(a.name, "declarant: ") || strings.HasPrefix(a.name, "operator: accepts") ||
			strings.HasPrefix(a.name, "job: ") || strings.HasPrefix(a.name, "operator: resumes") {
			next = append(next, a)
		}
	}
	for _, a := range preps {
		for _, b := range lifts {
			for _, c := range next {
				push(a, b, c)
			}
		}
	}
	// The lift with the digest of an earlier page, after the access certificate is gone.
	for _, c := range next {
		push(preps[0], stepsNamed(all, "operator: lifts the measure with an earlier digest")[0], c)
	}
	// A change that an operator accepted and confirmed while the measure stands, then a lift with the digest
	// of a page shown before it.
	confirm := stepsNamed(all, "operator: accepts the held change and confirms the measure")[0]
	for _, a := range core {
		if strings.HasPrefix(a.name, "declarant: ") {
			push(a, confirm, stepsNamed(all, "operator: lifts the measure with an earlier digest")[0])
		}
	}
	for _, names := range longSequences {
		push(stepsNamed(all, names...)...)
	}
	r := rand.New(rand.NewSource(tripleSeed))
	for n := 0; n < tripleSample; n++ {
		push(all[r.Intn(len(all))], all[r.Intn(len(all))], all[r.Intn(len(all))])
	}
	return out
}

func matches(pattern, steps []string) bool {
	i := 0
	for _, s := range steps {
		if i < len(pattern) && containsString(strings.Split(pattern[i], "|"), s) {
			i++
		}
	}
	return i == len(pattern)
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func scenarioStepNames(s scenario) []string {
	var out []string
	for _, st := range s.steps {
		out = append(out, st.name)
	}
	return out
}

// runScenario runs the steps on a fresh world and returns what broke the invariant, with the step
// after which it was seen first.
func runScenario(t *testing.T, tpl *measureTemplate, steps []measureStep) []string {
	replica := false
	for _, st := range steps {
		replica = replica || st.replica
	}
	w := newMeasureWorld(t, tpl, replica)
	var out []string
	for _, st := range steps {
		st.run(w)
		for _, v := range w.obs.check() {
			out = append(out, fmt.Sprintf("after %q: %s", st.name, v))
		}
	}
	return out
}

// Every ordered pair of steps, and a sample of triples, after an operator withdrew the certificate
// of a use: after every step the invariant holds (the rule on measures, the published lists, the life
// cycle). A scenario that breaks it today is in knownOpen and is skipped with the sentence.
func TestMeasureRule_EveryPathAfterAWithdrawal(t *testing.T) {
	quietLogs(t)
	tpl := newMeasureTemplate(t)
	scenarios := generateScenarios(measureSteps())
	t.Logf("%d scenarios", len(scenarios))

	var mu sync.Mutex
	hits := make([]int, len(knownOpen))
	t.Run("scenarios", func(t *testing.T) {
		for _, sc := range scenarios {
			sc := sc
			t.Run(sc.name, func(t *testing.T) {
				t.Parallel()
				broken := runScenario(t, tpl, sc.steps)
				if len(broken) == 0 {
					return
				}
				names := scenarioStepNames(sc)
				for i, k := range knownOpen {
					if matches(k.steps, names) {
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
	for i, k := range knownOpen {
		if hits[i] == 0 {
			t.Errorf("knownOpen entry %q no longer breaks the invariant in any scenario: remove it", strings.Join(k.steps, " -> "))
		}
	}
}

// The long sequences reach the states they are written for (a step that finds nothing to do would
// leave them passing for nothing): two holds on the use through two intermediaries, a hold on the
// certificate of a provider service, and an oracle that forgets what was consented to for a use
// whose certificate is withdrawn again.
func TestMeasureRule_SequencesReachTheirStates(t *testing.T) {
	quietLogs(t)
	tpl := newMeasureTemplate(t)
	all := measureSteps()
	play := func(w *measureWorld, names ...string) {
		for _, st := range stepsNamed(all, names...) {
			st.run(w)
			for _, v := range w.obs.check() {
				t.Errorf("after %q: %s", st.name, v)
			}
		}
	}
	holdsOf := func(w *measureWorld, use string) int {
		n := 0
		for _, c := range w.rec().Certificates {
			if c.Type == "WRPRC" && c.OperatorHold && c.IUseID == use {
				n++
			}
		}
		return n
	}
	withdrawUse := "operator: withdraws the certificate of the use (privilegeWithdrawn)"

	t.Run("two holds on one use", func(t *testing.T) {
		w := newMeasureWorld(t, tpl, false)
		play(w, "declarant: use both intermediaries", "operator: accepts the held change and confirms the measure",
			"operator: lifts the measure with the digest of the page", withdrawUse, withdrawUse)
		if n := holdsOf(w, worldUse); n != 2 {
			t.Fatalf("want two holds on the use through two intermediaries, got %d", n)
		}
		play(w, "operator: lifts the measure with the digest of the page")
		if n := holdsOf(w, worldUse); n != 0 {
			t.Errorf("a lift clears the measure on the use through every intermediary, %d hold(s) left", n)
		}
	})
	t.Run("hold on a provider service", func(t *testing.T) {
		w := newMeasureWorld(t, tpl, false)
		play(w, "declarant: declare a provider service", "operator: accepts the held change and confirms the measure", "operator: withdraws the certificate of the provider service")
		if n := holdsOf(w, ""); n != 1 {
			t.Fatalf("want one hold on the certificate of the provider service, got %d", n)
		}
		play(w, "operator: lifts the measure on the provider service")
		if n := holdsOf(w, ""); n != 0 {
			t.Errorf("the measure on the provider service was not lifted")
		}
	})
	t.Run("the oracle forgets a consent when the use is withdrawn again", func(t *testing.T) {
		w := newMeasureWorld(t, tpl, false)
		play(w, "operator: lifts the measure with the digest of the page")
		if len(w.obs.lifted[useKey(worldSrv, worldUse)]) == 0 {
			t.Fatal("the lift did not record the consent")
		}
		play(w, withdrawUse)
		if n := len(w.obs.lifted[useKey(worldSrv, worldUse)]); n != 0 {
			t.Errorf("a new withdrawal of the use must make the oracle forget the earlier consent, %d digest(s) kept", n)
		}
	})
	t.Run("one use under two services", func(t *testing.T) {
		w := newMeasureWorld(t, tpl, false)
		play(w, "declarant: declare the withheld content in a second service", "operator: accepts the held change and confirms the measure",
			"operator: withdraws the certificate of the use under the second service")
		if w.heldCertIn(worldSrv, worldUse) == nil || w.heldCertIn(worldSecondSrv, worldUse) == nil {
			t.Fatalf("want a measure on the same use under both services")
		}
		play(w, "operator: lifts the measure on the use under the second service")
		if w.heldCertIn(worldSecondSrv, worldUse) != nil {
			t.Errorf("the measure that was lifted is still there")
		}
		if w.heldCertIn(worldSrv, worldUse) == nil {
			t.Errorf("a lift cleared the measure on the same use identifier under the other service")
		}
	})
	t.Run("a renamed service identifier", func(t *testing.T) {
		w := newMeasureWorld(t, tpl, false)
		play(w, "declarant: rename the service identifier")
		if len(w.pending) != 1 && w.rec().Services[0].ServiceIdentifier != "srv-renamed" {
			t.Fatalf("the change is neither held nor applied")
		}
		play(w, "operator: accepts the held change without confirming the measure")
		for _, c := range w.rec().Certificates {
			if c.Type == "WRPRC" && validStatus(c.Status) && c.IUseID == worldUse {
				t.Errorf("a certificate for the use is valid after a rename that nobody confirmed: %s", c.ID)
			}
		}
	})
}
