// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package sharedhome

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/fiberd/pkg/home"
	"github.com/Azure/fiberd/pkg/home/grantdir"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

func grantsSecret(grants map[string]string) *unstructured.Unstructured {
	data := map[string]any{}
	for name, token := range grants {
		data[name] = base64.StdEncoding.EncodeToString([]byte(token))
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"namespace": "lampyr-system", "name": "lampyr-home-grants"},
		"data":     data,
	}}
}

func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	held := map[string]string{}
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		held[entry.Name()] = string(raw)
	}
	return held
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// startMirror mirrors secret out of a fake API server until the test ends.
func startMirror(t *testing.T, secret *unstructured.Unstructured) (*dynamicfake.FakeDynamicClient, string) {
	t.Helper()
	api := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), secret)
	mirror := &Mirror{
		API: api, Namespace: "lampyr-system", Name: "lampyr-home-grants", Dir: t.TempDir(), ReadyAfter: time.Hour,
		Warm: func(context.Context, ...string) (Warm, error) { return Warm{}, errors.New("not asked") },
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); mirror.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })
	return api, mirror.Dir
}

func update(t *testing.T, api *dynamicfake.FakeDynamicClient, grants map[string]string) {
	t.Helper()
	if err := api.Tracker().Update(secretResource, grantsSecret(grants), "lampyr-system"); err != nil {
		t.Fatal(err)
	}
}

func TestMirrorFollowsTheSecret(t *testing.T) {
	api, dir := startMirror(t, grantsSecret(map[string]string{"a.jwt": "one"}))
	holds := func(want map[string]string) {
		t.Helper()
		eventually(t, "the files to match", func() bool { return maps.Equal(files(t, dir), want) })
	}
	holds(map[string]string{"a.jwt": "one"})
	// The fake drops changes made before its watch starts.
	eventually(t, "the watch", func() bool {
		return slices.ContainsFunc(api.Actions(), func(action clienttesting.Action) bool { return action.GetVerb() == "watch" })
	})
	time.Sleep(20 * time.Millisecond)

	update(t, api, map[string]string{"a.jwt": "one", "b.jwt": "two", "README": "not a grant"})
	holds(map[string]string{"a.jwt": "one", "b.jwt": "two"})
	info, err := os.Stat(filepath.Join(dir, "b.jwt"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != 0o600 {
		t.Errorf("a grant's mode is %v, want 0600", info.Mode())
	}

	update(t, api, map[string]string{"a.jwt": "renewed", "b.jwt": "two"})
	holds(map[string]string{"a.jwt": "renewed", "b.jwt": "two"})
	if after, err := os.Stat(filepath.Join(dir, "b.jwt")); err != nil || !after.ModTime().Equal(info.ModTime()) {
		t.Errorf("a grant that did not change was written again: %v", err)
	}

	update(t, api, map[string]string{"b.jwt": "two"})
	holds(map[string]string{"b.jwt": "two"})

	for _, action := range api.Actions() {
		if watching, ok := action.(clienttesting.WatchAction); ok &&
			watching.GetWatchRestrictions().Fields.String() != "metadata.name=lampyr-home-grants" {
			t.Errorf("watched %v, which RBAC by name refuses", watching.GetWatchRestrictions())
		}
	}
}

// While the API server is away the grants stay, and what changed meanwhile,
// removals included, is caught up with once it is back.
func TestMirrorCatchesUpAfterAnOutage(t *testing.T) {
	var down atomic.Bool
	var failed atomic.Int32
	streams := make(chan *watch.FakeWatcher, 16)
	api := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme(), grantsSecret(map[string]string{"a.jwt": "one", "b.jwt": "two"}))
	api.PrependReactor("get", "secrets", func(clienttesting.Action) (bool, runtime.Object, error) {
		if down.Load() {
			failed.Add(1)
			return true, nil, errors.New("connection refused")
		}
		return false, nil, nil
	})
	api.PrependWatchReactor("secrets", func(clienttesting.Action) (bool, watch.Interface, error) {
		stream := watch.NewFake()
		streams <- stream
		return true, stream, nil
	})
	dir := t.TempDir()
	// A grant taken back, and a write cut short, while no mirror ran.
	for name, body := range map[string]string{"gone.jwt": "old", partialPrefix + "123": "ol"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mirror := &Mirror{API: api, Namespace: "lampyr-system", Name: "lampyr-home-grants", Dir: dir, ReadyAfter: time.Hour,
		Warm: func(context.Context, ...string) (Warm, error) { return Warm{}, errors.New("not asked") }}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); mirror.Run(ctx) }()
	defer func() { stop(); <-done }()

	before := map[string]string{"a.jwt": "one", "b.jwt": "two"}
	stream := <-streams
	if held := files(t, dir); !maps.Equal(held, before) {
		t.Fatalf("held %v at the start, want %v", held, before)
	}
	down.Store(true)
	update(t, api, map[string]string{"b.jwt": "two", "c.jwt": "three"})
	stream.Stop()
	eventually(t, "a failed read", func() bool { return failed.Load() > 0 })
	if held := files(t, dir); !maps.Equal(held, before) {
		t.Fatalf("held %v during the outage, want %v", held, before)
	}
	down.Store(false)
	stream = <-streams
	want := map[string]string{"b.jwt": "two", "c.jwt": "three"}
	if held := files(t, dir); !maps.Equal(held, want) {
		t.Fatalf("held %v after the outage, want %v", held, want)
	}

	// Deleting the Secret takes no grant back.
	stream.Delete(grantsSecret(nil))
	<-streams
	if held := files(t, dir); !maps.Equal(held, want) {
		t.Fatalf("held %v after the Secret was deleted, want %v", held, want)
	}
}

// A reader never finds a grant missing or in part while it is rewritten.
func TestMirrorReplacesAGrantInOneStep(t *testing.T) {
	mirror := &Mirror{Dir: t.TempDir()}
	tokens := []string{strings.Repeat("a", 64<<10), strings.Repeat("b", 96<<10)}
	if err := mirror.apply(grantsSecret(map[string]string{"a.jwt": tokens[0]})); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	failure := make(chan error, 1)
	go func() {
		defer close(failure)
		for !stop.Load() {
			raw, err := os.ReadFile(filepath.Join(mirror.Dir, "a.jwt"))
			if err != nil {
				failure <- err
				return
			}
			if !bytes.Equal(raw, []byte(tokens[0])) && !bytes.Equal(raw, []byte(tokens[1])) {
				failure <- errors.New("read part of a grant")
				return
			}
		}
	}()
	for i := range 500 {
		if err := mirror.apply(grantsSecret(map[string]string{"a.jwt": tokens[i%2]})); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	if err := <-failure; err != nil {
		t.Fatal(err)
	}
}

// Against fiberd's own reader of the directory: a retry is a new delivery
// of the same token, made only for a grant known not to be warm, less and
// less often.
func TestMirrorDeliversAColdGrantAgain(t *testing.T) {
	var warm []string
	var unknown error
	mirror := &Mirror{Dir: t.TempDir(), Address: "10.0.0.2", Warm: func(context.Context, ...string) (Warm, error) {
		return Warm{Homes: map[string][]string{"10.0.0.2": append([]string{}, warm...)}}, unknown
	}}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	events, err := grantdir.Poll(ctx, mirror.Dir, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	delivered := func(want ...string) {
		t.Helper()
		var got []string
		for timeout := time.After(150 * time.Millisecond); ; {
			select {
			case event := <-events:
				if event.Kind != home.GrantAdded {
					t.Fatalf("grant removed: %+v", event)
				}
				got = append(got, string(event.Token))
				continue
			case <-timeout:
			}
			break
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("fiberd was delivered %q, want %q", got, want)
		}
	}
	if err := mirror.apply(grantsSecret(map[string]string{"cold.jwt": "cold", "warm.jwt": "warm"})); err != nil {
		t.Fatal(err)
	}
	delivered("cold", "warm")

	warm = []string{"warm"}
	start := time.Now()
	check := func(after time.Duration) {
		t.Helper()
		if err := mirror.check(ctx, start.Add(after)); err != nil && unknown == nil {
			t.Fatal(err)
		}
	}
	check(firstRetry / 2)
	delivered()
	unknown = errors.New("router restarting")
	check(firstRetry + time.Second)
	delivered()
	unknown = nil
	check(firstRetry + time.Second)
	delivered("cold")
	check(firstRetry + 2*time.Second)
	delivered()
	check(3*firstRetry + 2*time.Second)
	delivered("cold")
	if wait := mirror.retries["cold.jwt"].wait; wait != 4*firstRetry {
		t.Errorf("next wait is %s, want %s", wait, 4*firstRetry)
	}
	// A renewed grant that fiberd refused stays warm on its old lease, so a
	// warm grant is delivered again too, seldom.
	check(renewEvery + time.Second)
	delivered("cold", "warm")
	check(renewEvery + 2*time.Second)
	delivered()
	for i := range 10 {
		check(time.Duration(i+1) * time.Hour)
	}
	if wait := mirror.retries["cold.jwt"].wait; wait != maxRetry {
		t.Errorf("the wait grew to %s, want at most %s", wait, maxRetry)
	}
	// A renewed grant is a new one, with a first wait of its own.
	if err := mirror.apply(grantsSecret(map[string]string{"cold.jwt": "renewed", "warm.jwt": "warm"})); err != nil {
		t.Fatal(err)
	}
	if wait := mirror.retries["cold.jwt"].wait; wait != firstRetry {
		t.Errorf("a renewed grant waits %s, want %s", wait, firstRetry)
	}
}

// A rollout deletes the old Pod once the new one is ready, so the new one
// waits for every grant the old one serves, but not for one that no Pod does,
// nor for ever. With no old Pod it waits for none, as it is all there is.
func TestMirrorIsReadyOnceNothingIsLostWithTheOldPod(t *testing.T) {
	const limit = 5 * time.Minute
	type step struct {
		after time.Duration
		here  []string
		old   []string
		// silent is that the router does not hear from the old Pod.
		silent bool
		err    error
		ready  bool
	}
	for _, test := range []struct {
		name  string
		steps []step
	}{
		{"all warm", []step{{here: []string{"a", "b"}, old: []string{"a", "b"}, ready: true}}},
		{"one warm, one behind", []step{
			{here: []string{"a"}, old: []string{"a", "b"}},
			{after: time.Minute, here: []string{"a"}, old: []string{"a", "b"}},
			{after: 2 * time.Minute, here: []string{"a", "b"}, old: []string{"a", "b"}, ready: true},
		}},
		{"one that no Pod serves", []step{{here: []string{"a"}, old: []string{"a"}, ready: true}}},
		{"one that only the old Pod can warm", []step{
			{after: limit - time.Second, here: []string{"a"}, old: []string{"a", "b"}},
			{after: limit + time.Second, here: []string{"a"}, old: []string{"a", "b"}, ready: true},
		}},
		{"an old Pod that is dead", []step{
			{here: []string{"a"}, silent: true},
			{after: unheardFor - time.Second, here: []string{"a"}, silent: true},
			{after: unheardFor, here: []string{"a"}, silent: true, ready: true},
		}},
		{"an old Pod that is heard from again", []step{
			{here: []string{"a"}, silent: true},
			{after: unheardFor - time.Second, here: []string{"a"}, old: []string{"a", "b"}},
			{after: unheardFor + time.Second, here: []string{"a"}, silent: true},
			{after: unheardFor + 3*time.Second, here: []string{"a", "b"}, old: []string{"a", "b"}, ready: true},
		}},
		{"a router that does not answer", []step{
			{after: time.Minute, err: errors.New("connection refused")},
			{after: limit + time.Second, err: errors.New("connection refused"), ready: true},
		}},
		{"for good", []step{
			{here: []string{"a", "b"}, old: []string{"a", "b"}, ready: true},
			{after: time.Minute, old: []string{"a", "b"}, ready: true},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var now step
			mirror := &Mirror{Dir: t.TempDir(), Address: "10.0.0.2", ReadyAfter: limit, Warm: func(context.Context, ...string) (Warm, error) {
				warm := Warm{Homes: map[string][]string{"10.0.0.2": append([]string{}, now.here...)}}
				if now.silent {
					warm.Unheard = []string{"10.0.0.1"}
				} else {
					warm.Homes["10.0.0.1"] = now.old
				}
				return warm, now.err
			}}
			if mirror.Ready() == nil {
				t.Fatal("ready before anything was checked")
			}
			// Long after its start, with no Secret to read.
			_ = mirror.check(context.Background(), time.Now().Add(time.Hour))
			if mirror.Ready() == nil {
				t.Fatal("ready before the Secret was read")
			}
			if err := mirror.apply(grantsSecret(map[string]string{"a.jwt": "a", "b.jwt": "b"})); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			for _, now = range test.steps {
				if err := mirror.check(context.Background(), start.Add(now.after)); !errors.Is(err, now.err) {
					t.Fatal(err)
				}
				if err := mirror.Ready(); (err == nil) != now.ready {
					t.Fatalf("after %s: ready = %v, want %v: %v", now.after, err == nil, now.ready, err)
				}
			}
		})
	}

	// A Home with no Revisions has none to lose.
	empty := &Mirror{Dir: t.TempDir(), Address: "10.0.0.2", ReadyAfter: limit}
	if err := errors.Join(empty.apply(grantsSecret(nil)), empty.check(context.Background(), time.Now()), empty.Ready()); err != nil {
		t.Fatalf("an empty Home is not ready: %v", err)
	}
}

// A sidecar that restarts does not take its Pod out of service again, with
// neither the router nor the API server there to ask.
func TestMirrorStaysReadyAcrossARestart(t *testing.T) {
	dir := t.TempDir()
	first := &Mirror{Dir: dir, Address: "10.0.0.2", ReadyAfter: time.Minute}
	if err := errors.Join(first.apply(grantsSecret(nil)), first.check(context.Background(), time.Now()), first.Ready()); err != nil {
		t.Fatal(err)
	}
	api := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	again := &Mirror{API: api, Namespace: "lampyr-system", Name: "lampyr-home-grants", Dir: dir, Address: "10.0.0.2", ReadyAfter: time.Minute}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); again.Run(ctx) }()
	defer func() { stop(); <-done }()
	eventually(t, "the restarted mirror to be ready", func() bool { return again.Ready() == nil })
}

// How long one Pod has been silent says nothing of another, and nothing is
// learned of any while the router does not answer.
func TestMirrorWaitsForEachUnheardPod(t *testing.T) {
	unknown := errors.New("connection refused")
	here := map[string][]string{"10.0.0.3": {"a"}}
	for _, test := range []struct {
		name  string
		first Warm
		then  error
	}{
		{"another Pod was dead", Warm{Homes: map[string][]string{"10.0.0.3": {"a"}, "10.0.0.2": {"a", "b"}}, Unheard: []string{"10.0.0.1"}}, nil},
		{"the router was away", Warm{Homes: here, Unheard: []string{"10.0.0.2"}}, unknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			answer, failure := test.first, error(nil)
			mirror := &Mirror{Dir: t.TempDir(), Address: "10.0.0.3", ReadyAfter: time.Hour, Warm: func(context.Context, ...string) (Warm, error) {
				return answer, failure
			}}
			if err := mirror.apply(grantsSecret(map[string]string{"a.jwt": "a", "b.jwt": "b"})); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			_ = mirror.check(context.Background(), start)
			failure = test.then
			_ = mirror.check(context.Background(), start.Add(unheardFor))
			answer, failure = Warm{Homes: here, Unheard: []string{"10.0.0.2"}}, nil
			_ = mirror.check(context.Background(), start.Add(unheardFor+2*time.Second))
			if mirror.Ready() == nil {
				t.Fatal("ready without waiting for the Pod that may serve b")
			}
			_ = mirror.check(context.Background(), start.Add(2*unheardFor+2*time.Second))
			if err := mirror.Ready(); err != nil {
				t.Fatalf("still waiting: %v", err)
			}
		})
	}
}

// A grant written while the router was asked about the others was not asked
// about, and may be served elsewhere.
func TestMirrorIsNotReadyOnAnAnswerThatMissesAGrant(t *testing.T) {
	mirror := &Mirror{Dir: t.TempDir(), Address: "10.0.0.2", ReadyAfter: time.Hour}
	write := func(grants map[string]string) {
		t.Helper()
		if err := mirror.apply(grantsSecret(grants)); err != nil {
			t.Fatal(err)
		}
	}
	write(map[string]string{"a.jwt": "a"})
	mirror.Warm = func(context.Context, ...string) (Warm, error) {
		write(map[string]string{"a.jwt": "a", "b.jwt": "b"})
		return Warm{Homes: map[string][]string{"10.0.0.2": {"a"}, "10.0.0.1": {"a"}}}, nil
	}
	for want := range 2 {
		if err := mirror.check(context.Background(), time.Now()); err != nil {
			t.Fatal(err)
		}
		if ready := mirror.Ready() == nil; ready != (want == 1) {
			t.Fatalf("check %d: ready = %v", want, ready)
		}
	}
}
