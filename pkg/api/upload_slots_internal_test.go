// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package api

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// One account holds at most maxUploadsPerAccount slots, one address at most maxUploadsPerAddress,
// and no more than maxConcurrentUploads are held in all; a slot given back can be taken again.
func TestUploadSlots_AccountAddressAndTotalShares(t *testing.T) {
	u := newUploadSlots()
	var releases []func()
	take := func(account, addr string) int {
		status, rel := u.acquire(account, addr)
		if status == 0 {
			releases = append(releases, rel)
		}
		return status
	}
	if take("a", "1.1.1.1") != 0 {
		t.Fatal("first slot refused")
	}
	if got := take("a", "1.1.1.2"); got != http.StatusTooManyRequests {
		t.Errorf("second slot of one account: %d, want 429 (an account holds %d)", got, maxUploadsPerAccount)
	}
	for i, acc := range []string{"b", "c"} {
		if got := take(acc, "1.1.1.1"); got != 0 {
			t.Fatalf("slot %d of one address: %d", i+2, got)
		}
	}
	if got := take("d", "1.1.1.1"); got != http.StatusTooManyRequests {
		t.Errorf("fourth slot of one address: %d, want 429 (an address holds %d)", got, maxUploadsPerAddress)
	}
	if maxUploadsPerAccount*4 > maxConcurrentUploads {
		t.Errorf("one account may hold %d of %d slots: more than a quarter", maxUploadsPerAccount, maxConcurrentUploads)
	}
	// Fill the total with distinct accounts and addresses.
	for i := 0; len(releases) < maxConcurrentUploads; i++ {
		if got := take(strings.Repeat("x", i+1), "9.9.9."+strings.Repeat("9", i+1)); got != 0 {
			t.Fatalf("slot %d: %d", len(releases)+1, got)
		}
	}
	if got := take("zz", "8.8.8.8"); got != http.StatusServiceUnavailable {
		t.Errorf("slot past the total: %d, want 503", got)
	}
	releases[0]()
	if got := take("a", "1.1.1.1"); got != 0 {
		t.Errorf("slot after one was given back: %d", got)
	}
}

type stalledReader struct{}

func (stalledReader) Read([]byte) (int, error) { return 0, io.EOF }
func (stalledReader) Close() error             { return nil }

// Every read moves the deadline forward by the idle time, never past the end of the whole upload.
func TestDeadlineBody_MovesTheDeadlineAndNeverPastTheEnd(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var set []time.Time
	d := &deadlineBody{ReadCloser: stalledReader{}, idle: 20 * time.Second, end: now.Add(30 * time.Second), now: func() time.Time { return now },
		set: func(t time.Time) error { set = append(set, t); return errors.New("not supported") }}
	buf := make([]byte, 8)
	_, _ = d.Read(buf)
	now = now.Add(15 * time.Second)
	_, _ = d.Read(buf)
	if len(set) != 2 || !set[0].Equal(time.Date(2026, 1, 1, 0, 0, 20, 0, time.UTC)) || !set[1].Equal(time.Date(2026, 1, 1, 0, 0, 30, 0, time.UTC)) {
		t.Errorf("deadlines %v, want 00:00:20 then 00:00:30 (capped by the end)", set)
	}
}
