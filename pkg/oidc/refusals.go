// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package oidc

import (
	"strconv"
	"sync"
	"time"
)

// Bounds of the refused sign-ins that reach the audit log.
//
// A sign-in refused after the provider vouched for an identity cannot be told apart from noise
// by the registrar alone: anyone with an account at a provider can repeat it as often as they
// like. The audit log is append-only and cannot be pruned, so these events are bounded:
//
//   - a refusal of an identity with no account (unknown address, missing address) never writes a
//     row of its own: it goes to the application log, and is counted in a summary row;
//   - a refusal tied to an account (disabled, provider not allowed, not invited, duplicate link)
//     writes one row per account and reason in each window; the rows that are left out are
//     counted, and the count is carried by the next row of that account and by the summary;
//   - one summary row per window gives the administrators the number of refusals by reason, so a
//     burst is visible in the audit log without one row per attempt. Every class of refusal is
//     counted in it, including the callbacks that carry no valid sign-in state. For the refusals
//     tied to an account it also keeps a bounded sample of the distinct identities and addresses
//     that tried.
const (
	refusalKeyWindow     = 10 * time.Minute
	refusalSummaryWindow = time.Hour
	maxRefusalKeys       = 2048
	// maxRefusalSamples bounds, for each reason, the distinct attempts kept as a sample in the
	// summary row and in the next row of an account; maxSampleLen bounds one sample.
	maxRefusalSamples = 5
	maxSampleLen      = 160
)

// addSample appends the sample to the list unless the list is full or already holds it.
func addSample(list []string, sample string) []string {
	if len(list) >= maxRefusalSamples {
		return list
	}
	if runes := []rune(sample); len(runes) > maxSampleLen {
		sample = string(runes[:maxSampleLen])
	}
	for _, have := range list {
		if have == sample {
			return list
		}
	}
	return append(list, sample)
}

// refusalLimiter lets one event through per key and window, and counts the others.
type refusalLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	maxKeys int
	seen    map[string]*refusalKey
}

type refusalKey struct {
	at         time.Time
	suppressed int
	samples    []string
}

func newRefusalLimiter(window time.Duration, maxKeys int) *refusalLimiter {
	return &refusalLimiter{window: window, maxKeys: maxKeys, seen: make(map[string]*refusalKey)}
}

// allow reports whether the event of this key is written now, how many events of the key were
// left out since the last one that was written, and a bounded sample of the distinct attempts
// among them (sample is what the caller describes the event with). A new key is refused when the
// table is full of keys still inside their window, so that the memory stays bounded.
func (l *refusalLimiter) allow(key, sample string, now time.Time) (ok bool, suppressed int, samples []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k, found := l.seen[key]; found {
		if now.Sub(k.at) < l.window {
			k.suppressed++
			k.samples = addSample(k.samples, sample)
			return false, 0, nil
		}
		suppressed, samples = k.suppressed, k.samples
		k.at, k.suppressed, k.samples = now, 0, nil
		return true, suppressed, samples
	}
	if len(l.seen) >= l.maxKeys {
		for name, k := range l.seen {
			if now.Sub(k.at) >= l.window {
				delete(l.seen, name)
			}
		}
		if len(l.seen) >= l.maxKeys {
			return false, 0, nil
		}
	}
	l.seen[key] = &refusalKey{at: now}
	return true, 0, nil
}

// refusalReport is what a summary window holds: the number of refusals by reason and, for the
// reasons tied to an account, a bounded sample of the distinct attempts.
type refusalReport struct {
	counts  map[string]int
	samples map[string][]string
}

// refusalSummary counts the refused sign-ins by reason and hands the report to flush once per
// window, from the first refusal of the window on.
type refusalSummary struct {
	mu     sync.Mutex
	window time.Duration
	flush  func(start, end time.Time, report refusalReport)
	start  time.Time
	cur    *refusalReport
}

func newRefusalSummary(window time.Duration, flush func(start, end time.Time, report refusalReport)) *refusalSummary {
	return &refusalSummary{window: window, flush: flush}
}

// add counts one refusal of the class; a non-empty sample is kept (within the bound) in the report.
func (s *refusalSummary) add(action, sample string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		s.cur = &refusalReport{counts: make(map[string]int), samples: make(map[string][]string)}
		s.start = now
		time.AfterFunc(s.window, s.flushNow)
	}
	s.cur.counts[action]++
	if sample != "" {
		s.cur.samples[action] = addSample(s.cur.samples[action], sample)
	}
}

func (s *refusalSummary) flushNow() {
	s.mu.Lock()
	cur, start := s.cur, s.start
	s.cur = nil
	s.mu.Unlock()
	if cur != nil && len(cur.counts) > 0 && s.flush != nil {
		s.flush(start, time.Now(), *cur)
	}
}

// sampleDetails adds the samples to audit details, one detail per sample ("<prefix>_1", ...): a
// detail value is bounded in length, and one value for all the samples would be cut.
func sampleDetails(d map[string]string, prefix string, samples []string) {
	for i, sample := range samples {
		d[prefix+"_"+strconv.Itoa(i+1)] = sample
	}
}

// summaryDetails renders the report as audit details: one count per reason ("reason": "count")
// and, for a reason with a sample, "sample_<reason>_<n>" for each distinct attempt kept.
func summaryDetails(start, end time.Time, report refusalReport) map[string]string {
	d := map[string]string{
		"window_start": start.UTC().Format(time.RFC3339),
		"window_end":   end.UTC().Format(time.RFC3339),
	}
	for a, n := range report.counts {
		d[a] = strconv.Itoa(n)
	}
	for a, list := range report.samples {
		sampleDetails(d, "sample_"+a, list)
	}
	return d
}

// actionGates is a rate gate per event class, so that a flood of one class leaves the budget of
// the others untouched. The classes are the fixed set of event names of the callback.
type actionGates struct {
	mu     sync.Mutex
	window time.Duration
	max    int
	gates  map[string]*rateGate
}

func newActionGates(window time.Duration, max int) *actionGates {
	return &actionGates{window: window, max: max, gates: make(map[string]*rateGate)}
}

func (g *actionGates) allow(action string, now time.Time) bool {
	g.mu.Lock()
	gate, ok := g.gates[action]
	if !ok {
		gate = newRateGate(g.window, g.max)
		g.gates[action] = gate
	}
	g.mu.Unlock()
	return gate.allow(now)
}
