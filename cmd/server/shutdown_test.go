// Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
// SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2

package main

import (
	"net"
	"net/http"
	"os"
	"syscall"
	"testing"
	"time"
)

func startServer(t *testing.T, h http.Handler, timeout time.Duration) (url string, stop chan os.Signal, done chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	stop = make(chan os.Signal, 1)
	done = make(chan error, 1)
	go func() { done <- runServer(&http.Server{Handler: h}, ln, stop, timeout) }()
	return "http://" + ln.Addr().String(), stop, done
}

// SIGTERM lets the requests in progress finish, then the server returns (it does not exit the process).
func TestRunServer_GracefulShutdownFinishesRequestsInProgress(t *testing.T) {
	started := make(chan struct{})
	url, stop, done := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("finished"))
	}), 5*time.Second)

	type result struct {
		code int
		err  error
	}
	res := make(chan result, 1)
	go func() {
		resp, err := http.Get(url)
		if err != nil {
			res <- result{err: err}
			return
		}
		defer resp.Body.Close()
		res <- result{code: resp.StatusCode}
	}()
	<-started
	stop <- syscall.SIGTERM

	if r := <-res; r.err != nil || r.code != http.StatusOK {
		t.Fatalf("the request in progress must complete during the shutdown: %+v", r)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a graceful shutdown returns nil, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runServer did not return after the shutdown")
	}
	if _, err := http.Get(url); err == nil {
		t.Fatal("the server still accepts connections after the shutdown")
	}
}

// A request that outlasts the timeout is cut and reported.
func TestRunServer_ShutdownTimeoutCutsStuckRequests(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	url, stop, done := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
	}), 200*time.Millisecond)
	go func() {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
		}
	}()
	<-started
	stop <- syscall.SIGTERM
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a shutdown that timed out must be reported")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runServer did not return after the timeout")
	}
}
