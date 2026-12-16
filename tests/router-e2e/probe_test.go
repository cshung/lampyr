// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRelayOpenIncludesPeerInitiatedHalfClose(t *testing.T) {
	for _, state := range []string{"01", "0A", "08", "04", "05", "06", "09", "0B"} {
		rows := []string{fmt.Sprintf("0: 00000000:7530 00000000:0000 %s", state)}
		want := state == "01" || state == "0A" || state == "08"
		if got := relayOpen(rows); got != want {
			t.Errorf("TCP state %s: open=%v, want %v", state, got, want)
		}
	}
	if relayOpen(nil) {
		t.Fatal("absent relay reported open")
	}
}

func TestFrame(t *testing.T) {
	for _, tt := range []struct {
		name string
		wire []byte
		want string
		fail bool
	}{
		{"text", []byte{0x81, 2, 'o', 'k'}, "ok", false},
		{"extended", []byte{0x81, 126, 0, 2, 'o', 'k'}, "ok", false},
		{"truncated", []byte{0x81, 2, 'o'}, "", true},
		{"masked-server-frame", []byte{0x81, 0x80}, "", true},
		{"unbounded-size", []byte{0x81, 127}, "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := frame(bufio.NewReader(bytes.NewReader(tt.wire)))
			if (err != nil) != tt.fail || (!tt.fail && string(got) != tt.want) {
				t.Fatalf("frame = %q, %v", got, err)
			}
		})
	}
	_, err := frame(bufio.NewReader(bytes.NewReader([]byte{0x88, 0})))
	if !errors.Is(err, errCloseFrame) {
		t.Fatalf("close frame = %v", err)
	}
}

func TestPayloadIdentity(t *testing.T) {
	data := []byte(`{"workload":"B","id":"original-payload"}`)
	if _, err := checkPayload(data, "A", "original-payload"); err == nil {
		t.Fatal("accepted the wrong workload")
	}
	if _, err := checkPayload(data, "B", "another-payload"); err == nil {
		t.Fatal("accepted the wrong request ID")
	}
	if _, err := checkPayload(data, "B", "original-payload"); err != nil {
		t.Fatal(err)
	}
}

func TestTrafficResponses(t *testing.T) {
	const valid = `{"workload":"A","id":"request","instance":"fiber"}`
	for _, tt := range []struct {
		name, phase, body         string
		status                    int
		allow, allowUnready, fail bool
	}{
		{"warm-success", "warm", valid, 200, false, false, false},
		{"fault-success", "fault", valid, 200, true, false, false},
		{"wrong-workload", "fault", `{"workload":"B","id":"request","instance":"fiber"}`, 200, true, false, true},
		{"wrong-id", "fault", `{"workload":"A","id":"other","instance":"fiber"}`, 200, true, false, true},
		{"missing-instance", "fault", `{"workload":"A","id":"request"}`, 200, true, false, true},
		{"invalid-json", "fault", `{`, 200, true, false, true},
		{"unexpected-status", "fault", valid, 500, true, false, true},
		{"no-fiber", "fault", "no Fiber is available for this Revision\n", 503, true, false, false},
		{"inexact-no-fiber", "fault", "no Fiber is available for this Revision", 503, true, false, true},
		{"revision-not-ready", "fault", "Knative Revision is not ready\n", 503, true, true, false},
		{"recovering-revision", "recovery", "Knative Revision is not ready\n", 503, true, true, false},
		{"unpermitted-revision-not-ready", "fault", "Knative Revision is not ready\n", 503, true, false, true},
		{"blocked-revision-not-ready", "blocked", "Knative Revision is not ready\n", 503, true, true, true},
		{"inexact-not-ready", "fault", "Knative Revision is not ready", 503, true, true, true},
		{"warm-not-ready", "warm", "Knative Revision is not ready\n", 503, true, true, true},
		{"strict-not-ready", "fault", "Knative Revision is not ready\n", 503, false, true, true},
		{"other-503", "blocked", "unavailable\n", 503, true, false, true},
		{"blocked-502", "blocked", "bad gateway", 502, true, false, false},
		{"recovery-502", "recovery", "", 502, true, false, false},
		{"warm-502", "warm", "", 502, true, false, true},
		{"warm-503", "warm", "no Fiber is available for this Revision\n", 503, true, false, true},
		{"strict-502", "fault", "", 502, false, false, true},
		{"strict-503", "fault", "no Fiber is available for this Revision\n", 503, false, false, true},
		{"redirect", "fault", "", 302, true, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/" || r.URL.Query().Get("id") != "request" ||
					r.Host != "rev.ns.svc.cluster.local" {
					t.Error("incorrect request routing or identity")
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer server.Close()
			sample, err := sampleTraffic(server.Client(), server.URL, "ns", "rev", "A", tt.phase, "request", tt.allow, tt.allowUnready)
			if (err != nil) != tt.fail {
				t.Fatalf("sample = %+v, error = %v", sample, err)
			}
			if sample.Phase != tt.phase || sample.ID != "request" || sample.Status != tt.status {
				t.Fatalf("missing sample context: %+v", sample)
			}
			if !tt.fail && tt.status == 503 && sample.Error != strings.TrimSuffix(tt.body, "\n") {
				t.Fatalf("unavailability reason changed: %+v", sample)
			}
			if tt.fail || tt.status != 200 {
				if sample.Error == "" {
					t.Fatalf("failure/unavailability not logged: %+v", sample)
				}
			} else if sample.Instance != "fiber" || sample.Error != "" {
				t.Fatalf("invalid successful sample: %+v", sample)
			}
		})
	}
}

type trafficTransport func(*http.Request) (*http.Response, error)

func (f trafficTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trafficErrorBody struct{ err error }

func (b trafficErrorBody) Read([]byte) (int, error) { return 0, b.err }
func (b trafficErrorBody) Close() error             { return nil }

func TestTrafficNetworkErrors(t *testing.T) {
	for _, networkErr := range []error{context.DeadlineExceeded, io.EOF, io.ErrUnexpectedEOF, syscall.ECONNRESET, syscall.ECONNREFUSED, errors.New("other error")} {
		for _, phase := range []string{"warm", "fault", "blocked", "recovery"} {
			for _, allow := range []bool{false, true} {
				for _, status := range []int{0, 200, 502, 503, 500} {
					t.Run(fmt.Sprintf("%v/%s/%t/%d", networkErr, phase, allow, status), func(t *testing.T) {
						client := &http.Client{Transport: trafficTransport(func(*http.Request) (*http.Response, error) {
							if status == 0 {
								return nil, networkErr
							}
							return &http.Response{StatusCode: status, Body: trafficErrorBody{networkErr}}, nil
						})}
						sample, err := sampleTraffic(client, "http://router", "ns", "rev", "A", phase, "request", allow, false)
						permittedError := networkErr == context.DeadlineExceeded || networkErr == io.EOF ||
							networkErr == io.ErrUnexpectedEOF || networkErr == syscall.ECONNRESET
						wantOK := allow && phase != "warm" && permittedError && (status == 0 || status == 200 || status == 502)
						if status == 200 && networkErr == io.EOF {
							// A clean body EOF is not a transport failure; the empty JSON must fail.
							wantOK = false
						}
						if (err == nil) != wantOK || sample.Error == "" {
							t.Fatalf("sample = %+v, error = %v; want allowed = %t", sample, err, wantOK)
						}
					})
				}
			}
		}
	}
}

func trafficTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(".", fmt.Sprintf(".probe-test-%d", time.Now().UnixNano()))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func writeTrafficFile(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestTrafficFiles(t *testing.T) {
	dir := trafficTestDir(t)
	phase, stop := filepath.Join(dir, "phase"), filepath.Join(dir, "stop")
	if err := traffic("", "ns", "rev", "A", phase, stop, false, false); err == nil {
		t.Fatal("accepted missing router")
	}
	if err := traffic("http://router", "ns", "rev", "A", phase, stop, false, false); err == nil || !strings.Contains(err.Error(), "phase file") {
		t.Fatalf("missing phase file: %v", err)
	}
	writeTrafficFile(t, phase, "unknown")
	if err := traffic("http://router", "ns", "rev", "A", phase, stop, false, false); err == nil || !strings.Contains(err.Error(), "invalid traffic phase") {
		t.Fatalf("invalid phase: %v", err)
	}
	if err := traffic("http://router", "ns", "rev", "A", phase, phase+"/stop", false, false); err == nil || !strings.Contains(err.Error(), "stop file") {
		t.Fatalf("stop file stat error: %v", err)
	}
	if err := traffic("http://router", "ns", "rev", "A", dir, stop, false, false); err == nil || !strings.Contains(err.Error(), "phase file") {
		t.Fatalf("unreadable phase file: %v", err)
	}
	writeTrafficFile(t, stop, "")
	if err := traffic("http://router", "ns", "rev", "A", phase, stop, false, false); err != nil {
		t.Fatalf("existing stop file: %v", err)
	}
}

func TestTrafficLoop(t *testing.T) {
	dir := trafficTestDir(t)
	phase, stop := filepath.Join(dir, "phase"), filepath.Join(dir, "stop")
	writeTrafficFile(t, phase, "warm\n")
	ids := make(map[string]bool)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "" || ids[id] {
			t.Error("request ID missing or repeated")
		}
		ids[id] = true
		switch len(ids) {
		case 1:
			writeTrafficFile(t, phase, "fault")
			_ = json.NewEncoder(w).Encode(payload{Workload: "A", ID: id, Instance: "fiber"})
		case 2:
			writeTrafficFile(t, phase, "recovery")
			w.WriteHeader(502)
		case 3:
			writeTrafficFile(t, stop, "")
			_ = json.NewEncoder(w).Encode(payload{Workload: "A", ID: id, Instance: "replacement"})
		default:
			t.Error("traffic continued after stop")
		}
	}))
	defer server.Close()
	if err := traffic(server.URL, "ns", "rev", "A", phase, stop, true, false); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 3 {
		t.Fatalf("got %d requests, want 3", len(ids))
	}
}

func TestTrafficTimeout(t *testing.T) {
	dir := trafficTestDir(t)
	phase, stop := filepath.Join(dir, "phase"), filepath.Join(dir, "stop")
	writeTrafficFile(t, phase, "warm")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	start := time.Now()
	err := traffic(server.URL, "ns", "rev", "A", phase, stop, true, false)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("warm timeout = %v", err)
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("HTTP timeout took %s, want about 1s", elapsed)
	}
}

func TestRevokeWithoutTraffic(t *testing.T) {
	if err := revoke("", nil); err == nil {
		t.Fatal("accepted missing root")
	}
	root := trafficTestDir(t)
	grants := filepath.Join(root, "run/fiberd/grants")
	private := filepath.Join(root, "var/lib/fiberd/private")
	for _, dir := range []string{grants, private} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}

	if err := revoke(root, nil); err == nil {
		t.Fatal("accepted missing grant")
	}
	grant := filepath.Join(grants, "test-grant.jwt")
	writeTrafficFile(t, grant, "token")
	if err := revoke(root, nil); err == nil {
		t.Fatal("accepted missing audit file")
	}
	if _, err := os.Stat(grant); err != nil {
		t.Fatalf("removed grant without opening audit: %v", err)
	}
	auditPath := filepath.Join(private, "audit.jsonl")
	writeTrafficFile(t, auditPath, "")
	writeTrafficFile(t, filepath.Join(private, "revoked.json"), `{"test-grant":"2026-01-01T00:00:00Z"}`)
	done := make(chan error, 1)
	go func() {
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			if _, err := os.Stat(grant); errors.Is(err, os.ErrNotExist) {
				done <- os.WriteFile(auditPath, []byte("{\"event\":\"revoke\",\"fence\":{\"GrantUID\":\"test-grant\"}}\n"), 0600)
				return
			} else if err != nil {
				done <- err
				return
			}
			time.Sleep(time.Millisecond)
		}
		done <- fmt.Errorf("grant not removed")
	}()
	if err := revoke(root, nil); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(grant); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("grant still exists: %v", err)
	}
}

func TestControlDial(t *testing.T) {
	for _, tt := range []struct {
		name    string
		dialErr error
		blocked bool
		fail    bool
	}{
		{"reachable", nil, false, false},
		{"unexpectedly-reachable", nil, true, true},
		{"blocked-timeout", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ETIMEDOUT}, true, false},
		{"control-timeout", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ETIMEDOUT}, false, true},
		{"refused-is-not-blocked", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, true, true},
		{"unreachable-is-not-blocked", syscall.ENETUNREACH, true, true},
		{"eof-is-not-blocked", io.EOF, true, true},
		{"invalid-address-is-not-blocked", &net.AddrError{Err: "missing port", Addr: "invalid"}, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			err := control("192.0.2.1:8484", tt.blocked, func(network, address string, timeout time.Duration) (net.Conn, error) {
				if network != "tcp" || address != "192.0.2.1:8484" || timeout != 2*time.Second {
					t.Fatal("incorrect control dial")
				}
				if tt.dialErr != nil {
					return nil, tt.dialErr
				}
				return client, nil
			})
			if (err != nil) != tt.fail {
				t.Fatalf("control error = %v, want failure = %t", err, tt.fail)
			}
			if tt.dialErr == nil {
				if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("control connection not closed: %v", err)
				}
			}
		})
	}
}
