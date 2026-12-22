// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package fiberdintegration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	grantv1 "github.com/Azure/fiberd/api/grant/v1"
	"github.com/Azure/fiberd/pkg/handoff"
	consumer "github.com/Azure/fiberd/sdk/go/client"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/emptypb"
)

type invalidReverifyEndpointHome struct {
	*watchedCountingHome
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

type blockingValidReverifyHome struct {
	*watchedCountingHome
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (home *blockingValidReverifyHome) Clone(
	ctx context.Context,
	token, session string,
	deadline time.Duration,
	payload []byte,
) (consumer.Fiber, error) {
	if home.calls.Add(1) == 2 {
		close(home.entered)
		<-home.release
	}
	return home.watchedCountingHome.Clone(ctx, token, session, deadline, payload)
}

func (home *invalidReverifyEndpointHome) Clone(
	ctx context.Context,
	token, session string,
	deadline time.Duration,
	payload []byte,
) (consumer.Fiber, error) {
	fiber, err := home.watchedCountingHome.Clone(ctx, token, session, deadline, payload)
	if err != nil {
		return fiber, err
	}
	if home.calls.Add(1) == 2 {
		close(home.entered)
		<-home.release
		fiber.Endpoint = "not-a-fiber-endpoint"
	}
	return fiber, nil
}

func TestLeaseLifecycleAndCachedReuseMetrics(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	forgets := new(atomic.Int32)
	watched := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	router.homes = forgetfulHomes{
		testHomeResolver: testHomeResolver{client: watched},
		forgets:          forgets,
	}

	var observed []RequestMetric
	var obsMu sync.Mutex
	router.Observe(func(m RequestMetric) {
		obsMu.Lock()
		observed = append(observed, m)
		obsMu.Unlock()
	})

	for i := 1; i <= 5; i++ {
		lease, failure := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/test")
		if failure != nil {
			t.Fatalf("request %d failed acquisition: %+v", i, failure)
		}
		wantKind := consumer.Create.String()
		if i > 1 {
			wantKind = consumer.Attach.String()
		}
		if lease.CloneKind != wantKind {
			t.Fatalf("request %d CloneKind = %q, want %q", i, lease.CloneKind, wantKind)
		}
		if lease.EndpointHostPort == "" || strings.Contains(lease.EndpointHostPort, "://") {
			t.Fatalf("unexpected EndpointHostPort %q", lease.EndpointHostPort)
		}
		lease.Finish(http.StatusOK, LeaseOK)
		// Calling Finish a second time must be a safe no-op.
		lease.Finish(http.StatusInternalServerError, LeaseDestroySlot)
	}
	if got := watched.clones.Load(); got != 1 {
		t.Fatalf("warm cached reuse made %d Clone RPCs across 5 leases, want 1", got)
	}
	if hits := testutil.ToFloat64(reuseCacheTotal.WithLabelValues(revision.Namespace, revision.Revision, "hit")); hits != 4 {
		t.Fatalf("reuse_cache_total{result=hit} = %v, want 4", hits)
	}
	if misses := testutil.ToFloat64(reuseCacheTotal.WithLabelValues(revision.Namespace, revision.Revision, "miss")); misses != 1 {
		t.Fatalf("reuse_cache_total{result=miss} = %v, want 1", misses)
	}

	// Single-seat client cancellation forces next request through Clone(ATTACH)
	// without forgetting the Home Pod.
	cancelLease, failure := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/canceled")
	if failure != nil {
		t.Fatalf("failed acquisition before cancel: %+v", failure)
	}
	cancelLease.Finish(499, LeaseClientCanceled)
	if forgets.Load() != 0 {
		t.Fatalf("client cancel forgot healthy home %d times, want 0", forgets.Load())
	}

	reverified, failure := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/reverify")
	if failure != nil {
		t.Fatalf("failed acquisition on reverify: %+v", failure)
	}
	defer reverified.Finish(http.StatusOK, LeaseOK)
	if got := watched.clones.Load(); got != 2 {
		t.Fatalf("Clone RPCs after client cancel reverify = %d, want 2", got)
	}
	reverified.Finish(http.StatusOK, LeaseOK)

	// Cached upstream failure invalidates cached endpoint without forgetting home.
	cachedAgain, failure := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/broken")
	if failure != nil {
		t.Fatalf("failed acquisition before upstream failure: %+v", failure)
	}
	cachedAgain.Finish(http.StatusBadGateway, LeaseUpstreamFailed)
	if forgets.Load() != 0 {
		t.Fatalf("cached upstream failure forgot home %d times, want 0", forgets.Load())
	}

	nextLease, failure := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/recovered")
	if failure != nil {
		t.Fatalf("failed acquisition after recovery: %+v", failure)
	}
	nextLease.Finish(http.StatusOK, LeaseOK)
	if got := watched.clones.Load(); got != 3 {
		t.Fatalf("Clone RPCs after upstream failure recovery = %d, want 3", got)
	}

	obsMu.Lock()
	totalObserved := len(observed)
	obsMu.Unlock()
	if totalObserved != 9 {
		t.Fatalf("observed %d RequestMetrics, want 9 (one per Lease despite duplicate Finish calls)", totalObserved)
	}

	// BeginUpgradeAcquisition synchronously re-verifies cached reuse slots via
	// Clone(ATTACH) and records result="reverify".
	upLease, failure := router.BeginUpgradeAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/ws")
	if failure != nil {
		t.Fatalf("BeginUpgradeAcquisition failed: %+v", failure)
	}
	upLease.Finish(http.StatusOK, LeaseOK)
	if got := watched.clones.Load(); got != 4 {
		t.Fatalf("Clone RPCs after BeginUpgradeAcquisition = %d, want 4", got)
	}
	// Cached lease exposes Cached()=true and supports on-demand Reverify() when a
	// caller's per-Fiber connection pool misses.
	missLease, failure := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/pool-miss")
	if failure != nil {
		t.Fatalf("BeginAcquisition failed: %+v", failure)
	}
	defer missLease.Finish(http.StatusOK, LeaseOK)
	if !missLease.Cached() {
		t.Fatal("expected Cached()=true on warm reuse lease")
	}
	verifiedSnap, revFail := missLease.Reverify(context.Background())
	if revFail != nil || verifiedSnap.EndpointHostPort == "" {
		t.Fatalf("Lease.Reverify failed: snap=%+v fail=%+v", verifiedSnap, revFail)
	}
	if missLease.Cached() {
		t.Fatal("expected Cached()=false after Reverify")
	}
	missLease.Finish(http.StatusOK, LeaseOK)
	if got := watched.clones.Load(); got != 5 {
		t.Fatalf("Clone RPCs after Lease.Reverify = %d, want 5", got)
	}
	if rev := testutil.ToFloat64(reuseCacheTotal.WithLabelValues(revision.Namespace, revision.Revision, "reverify")); rev != 2 {
		t.Fatalf("reuse_cache_total{result=reverify} = %v, want 2", rev)
	}

	// Concurrent Reverify vs Finish on cached leases must never race or leak proxying/busy gauges.
	for range 10 {
		raceLease, raceFail := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/race-rev-fin")
		if raceFail != nil {
			t.Fatal(raceFail)
		}
		var rwg sync.WaitGroup
		rwg.Go(func() { _, _ = raceLease.Reverify(context.Background()) })
		rwg.Go(func() { raceLease.Finish(http.StatusOK, LeaseOK) })
		rwg.Wait()
	}
	if busy := testutil.ToFloat64(fibersBusy.WithLabelValues(revision.Namespace, revision.Revision)); busy != 0 {
		t.Fatalf("fibers_busy leaked after concurrent Reverify/Finish = %v, want 0", busy)
	}
}

func TestRevisionsReturnsIndependentConcurrencyPointers(t *testing.T) {
	router, _, revision := routerFixture(t, project.ExecutionReuse)
	key := revision.Namespace + "/" + revision.Revision
	concurrency := int64(0)
	target := 70.0
	router.mu.Lock()
	configured := router.revisions[key]
	configured.ContainerConcurrency = &concurrency
	configured.TargetConcurrency = &target
	router.revisions[key] = configured
	router.mu.Unlock()

	snapshot := router.Revisions()
	*snapshot[key].ContainerConcurrency = 4
	*snapshot[key].TargetConcurrency = 2

	router.mu.RLock()
	live := router.revisions[key]
	router.mu.RUnlock()
	if *live.ContainerConcurrency != 0 || *live.TargetConcurrency != 70 {
		t.Fatalf(
			"mutating snapshot changed live route: containerConcurrency=%d targetConcurrency=%v",
			*live.ContainerConcurrency,
			*live.TargetConcurrency,
		)
	}
}

func TestLeaseDeadlineMatchesEarlierClientDeadline(t *testing.T) {
	router, _, revision := routerFixture(t, project.ExecutionFresh)
	clientDeadline := time.Now().Add(2 * time.Second)
	clientCtx, cancel := context.WithDeadline(context.Background(), clientDeadline)
	defer cancel()

	lease, failure := router.BeginAcquisition(
		clientCtx,
		revision.Namespace,
		revision.Revision,
		http.MethodGet,
		"/short-client-deadline",
	)
	if failure != nil {
		t.Fatal(failure)
	}
	defer lease.Finish(http.StatusOK, LeaseOK)

	contextDeadline, ok := lease.Context().Deadline()
	if !ok {
		t.Fatal("Lease.Context has no deadline")
	}
	if delta := lease.Deadline.Sub(contextDeadline); delta < -time.Millisecond || delta > time.Millisecond {
		t.Fatalf("Lease.Deadline differs from context deadline by %v", delta)
	}
	if delta := lease.Deadline.Sub(clientDeadline); delta < -time.Millisecond || delta > time.Millisecond {
		t.Fatalf("Lease.Deadline differs from client deadline by %v", delta)
	}
}

func TestHandoffStreamEndsWhileSharedReverifyIsPending(t *testing.T) {
	router, _, rev := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	rev.ContainerConcurrency = new(int64)
	rev.Handoff = true
	router.SetRevisions(map[string]RevisionRoute{rev.Namespace + "/" + rev.Revision: rev})
	home := &blockingValidReverifyHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: &handoffFakeHome{endpoint: "127.0.0.1:8485"}},
		},
		entered: make(chan struct{}), release: make(chan struct{}),
	}
	router.homes = testHomeResolver{client: home}
	unblock := sync.OnceFunc(func() { close(home.release) })
	defer unblock()
	acquire := func() *Lease {
		t.Helper()
		l, fail := router.BeginAcquisition(t.Context(), rev.Namespace, rev.Revision, "GET", "/")
		if fail != nil {
			t.Fatal(fail)
		}
		return l
	}
	acquire().Finish(200, LeaseOK)
	leader, follower := acquire(), acquire()
	defer follower.Finish(200, LeaseOK)
	done := make(chan struct{})
	go func() {
		defer close(done)
		leader.Reverify(t.Context())
	}()
	select {
	case <-home.entered:
	case <-time.After(time.Second):
		t.Fatal("recheck never reached the Home")
	}
	leader.Finish(502, LeaseInvalidateEndpoint)
	<-done
	if !router.hasLiveReuseFiber(rev.Namespace, rev.Revision, follower.FiberID) {
		t.Fatal("closing ext_proc during recheck destroyed the shared slot")
	}
	unblock()
	if checked, fail := follower.Reverify(t.Context()); fail != nil || checked.FiberID != follower.FiberID {
		t.Fatalf("second reader lost its Fiber: %q, %v", checked.FiberID, fail)
	}
}

func TestLeaseDestroyOutcomeWinsConcurrentFinishDuringReverify(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	home := &invalidReverifyEndpointHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: client},
			status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
		entered: entered,
		release: release,
	}
	router.homes = testHomeResolver{client: home}

	warm, failure := router.BeginAcquisition(
		context.Background(),
		revision.Namespace,
		revision.Revision,
		http.MethodGet,
		"/warm",
	)
	if failure != nil {
		t.Fatal(failure)
	}
	warm.Finish(http.StatusOK, LeaseOK)

	lease, failure := router.BeginAcquisition(
		context.Background(),
		revision.Namespace,
		revision.Revision,
		http.MethodGet,
		"/race",
	)
	if failure != nil {
		t.Fatal(failure)
	}
	if !lease.Cached() {
		t.Fatal("expected cached lease before reverify")
	}

	reverifyDone := make(chan *AcquireFailure, 1)
	go func() {
		_, failed := lease.Reverify(context.Background())
		reverifyDone <- failed
	}()
	<-entered
	finishDone := make(chan struct{})
	go func() {
		lease.Finish(http.StatusOK, LeaseOK)
		close(finishDone)
	}()
	deadline := time.Now().Add(time.Second)
	for {
		lease.mu.Lock()
		finishing := lease.finished
		lease.mu.Unlock()
		if finishing {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Finish did not claim the Lease before reverify completed")
		}
		time.Sleep(time.Millisecond)
	}
	unblock()

	if failed := <-reverifyDone; failed == nil || failed.Status != http.StatusBadGateway {
		t.Fatalf("reverify failure = %+v, want 502", failed)
	}
	<-finishDone

	next, failure := router.BeginAcquisition(
		context.Background(),
		revision.Namespace,
		revision.Revision,
		http.MethodGet,
		"/after-race",
	)
	if failure != nil {
		t.Fatal(failure)
	}
	defer next.Finish(http.StatusOK, LeaseOK)
	if next.CloneKind != consumer.Create.String() {
		t.Fatalf("next CloneKind = %q, want CREATE after invalid slot destruction", next.CloneKind)
	}
}

func TestLeaseZeroStatusDestroyCannotBeDowngradedWhileReverifyFinishes(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	home := &blockingValidReverifyHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: client},
			status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
		entered: entered,
		release: release,
	}
	router.homes = testHomeResolver{client: home}

	warm, failure := router.BeginAcquisition(
		context.Background(),
		revision.Namespace,
		revision.Revision,
		http.MethodGet,
		"/warm-zero-status",
	)
	if failure != nil {
		t.Fatal(failure)
	}
	warm.Finish(http.StatusOK, LeaseOK)

	lease, failure := router.BeginAcquisition(
		context.Background(),
		revision.Namespace,
		revision.Revision,
		http.MethodGet,
		"/zero-status-race",
	)
	if failure != nil {
		t.Fatal(failure)
	}

	reverifyDone := make(chan struct{})
	go func() {
		_, _ = lease.Reverify(context.Background())
		close(reverifyDone)
	}()
	<-entered

	destroyDone := make(chan struct{})
	go func() {
		lease.Finish(0, LeaseDestroySlot)
		close(destroyDone)
	}()
	deadline := time.Now().Add(time.Second)
	for {
		lease.mu.Lock()
		finishing := lease.finished
		lease.mu.Unlock()
		if finishing {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("destroy Finish did not claim the Lease")
		}
		time.Sleep(time.Millisecond)
	}
	// This is the completion merge performed before a later concurrent Finish
	// blocks on the first call's sync.Once.
	lease.mergeFinish(http.StatusOK, LeaseOK)
	unblock()
	<-reverifyDone
	<-destroyDone

	next, failure := router.BeginAcquisition(
		context.Background(),
		revision.Namespace,
		revision.Revision,
		http.MethodGet,
		"/after-zero-status-race",
	)
	if failure != nil {
		t.Fatal(failure)
	}
	defer next.Finish(http.StatusOK, LeaseOK)
	if next.CloneKind != consumer.Create.String() {
		t.Fatalf("next CloneKind = %q, want CREATE after zero-status destroy", next.CloneKind)
	}
}

func TestLeaseMultiConcurrentCoalescing(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	poolKey := revision.Namespace + "/" + revision.Revision
	zero := int64(0)
	target := 8.0
	router.mu.Lock()
	rev := router.revisions[poolKey]
	rev.ContainerConcurrency = &zero
	rev.TargetConcurrency = &target
	router.revisions[poolKey] = rev
	router.mu.Unlock()

	baseHome := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	releaseCold := make(chan struct{})
	var releaseColdOnce sync.Once
	unblockCold := func() { releaseColdOnce.Do(func() { close(releaseCold) }) }
	t.Cleanup(unblockCold)
	var entered atomic.Int32
	bothEntered := make(chan struct{})
	home := &gatedCloneHome{
		watchedCountingHome: baseHome,
		onClone: func(ctx context.Context) {
			if entered.Add(1) == 2 {
				close(bothEntered)
			}
			select {
			case <-releaseCold:
			case <-ctx.Done():
			}
		},
	}
	router.homes = testHomeResolver{client: home}

	const concurrency = 16
	var wg sync.WaitGroup
	errs := make(chan string, concurrency)
	allLeased := make(chan struct{})
	var leasedCount atomic.Int32
	barrier := make(chan struct{})
	var barrierOnce sync.Once
	unblockBarrier := func() { barrierOnce.Do(func() { close(barrier) }) }
	t.Cleanup(unblockBarrier)
	for range concurrency {
		wg.Go(func() {
			l, fail := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/multi")
			if fail != nil {
				errs <- fmt.Sprintf("%+v", fail)
				return
			}
			if !l.AllowConcurrent {
				errs <- "expected AllowConcurrent=true on multi-concurrent reuse lease"
			}
			if leasedCount.Add(1) == concurrency {
				close(allLeased)
			}
			<-barrier
			l.Finish(http.StatusOK, LeaseOK)
		})
	}
	select {
	case <-bothEntered:
	case e := <-errs:
		unblockCold()
		unblockBarrier()
		t.Fatalf("cold clone failed before both slots entered: %s", e)
	case <-time.After(2 * time.Second):
		unblockCold()
		unblockBarrier()
		t.Fatal("timed out waiting for both cold Clone RPCs to enter")
	}
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		router.mu.RLock()
		pool := router.pools[poolKey]
		router.mu.RUnlock()
		var active int
		if pool != nil {
			pool.mu.Lock()
			for _, s := range pool.slots {
				active += s.active
			}
			pool.mu.Unlock()
		}
		if active == concurrency {
			break
		}
		if time.Now().After(waitDeadline) {
			unblockCold()
			unblockBarrier()
			t.Fatalf("timed out waiting for %d seats to join 2 slots (got %d)", concurrency, active)
		}
		time.Sleep(time.Millisecond)
	}
	unblockCold()
	select {
	case <-allLeased:
	case e := <-errs:
		unblockBarrier()
		t.Fatalf("multi-concurrent lease failed before barrier: %s", e)
	case <-time.After(2 * time.Second):
		unblockBarrier()
		t.Fatalf("timed out waiting for %d leases to complete acquisition", concurrency)
	}
	if busy := testutil.ToFloat64(fibersBusy.WithLabelValues(revision.Namespace, revision.Revision)); busy != 2 {
		unblockBarrier()
		t.Fatalf("fibers_busy during 16 concurrent leases = %v, want 2", busy)
	}
	unblockBarrier()
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("multi-concurrent lease failed: %s", e)
	}
	if got := baseHome.clones.Load(); got != 2 {
		t.Fatalf("Clone RPCs for 16 concurrent leases across 2 slots = %d, want 2", got)
	}
	if busy := testutil.ToFloat64(fibersBusy.WithLabelValues(revision.Namespace, revision.Revision)); busy != 0 {
		t.Fatalf("fibers_busy after leases finished = %v, want 0", busy)
	}
}

func TestLeaseWebSocketSessionMetrics(t *testing.T) {
	router, _, revision := routerFixture(t, project.ExecutionFresh)

	// 1. Clean client-closed WebSocket session -> outcome="closed".
	clientCtx, cancelClient := context.WithCancel(context.Background())
	l1, f1 := router.BeginAcquisition(clientCtx, revision.Namespace, revision.Revision, http.MethodGet, "/ws")
	if f1 != nil {
		t.Fatal(f1)
	}
	l1.OnWebSocketSwitch()
	if active := testutil.ToFloat64(websocketSessions.WithLabelValues(revision.Namespace, revision.Revision)); active != 1 {
		t.Fatalf("websocket_sessions while open = %v, want 1", active)
	}
	cancelClient()
	l1.Finish(http.StatusSwitchingProtocols, LeaseClientCanceled)
	if active := testutil.ToFloat64(websocketSessions.WithLabelValues(revision.Namespace, revision.Revision)); active != 0 {
		t.Fatalf("websocket_sessions after Finish = %v, want 0", active)
	}

	// 2. Upstream error on WebSocket -> outcome="error".
	l2, f2 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/ws")
	if f2 != nil {
		t.Fatal(f2)
	}
	l2.OnWebSocketSwitch()
	l2.Finish(http.StatusBadGateway, LeaseUpstreamFailed)
	// Calling OnWebSocketSwitch after Finish must not leak websocket_sessions.
	l2.OnWebSocketSwitch()
	if active := testutil.ToFloat64(websocketSessions.WithLabelValues(revision.Namespace, revision.Revision)); active != 0 {
		t.Fatalf("websocket_sessions leaked after late OnWebSocketSwitch = %v, want 0", active)
	}

	body := scrape()
	for _, want := range []string{
		fmt.Sprintf(`lampyr_router_websocket_session_duration_seconds_count{namespace=%q,outcome="closed",revision=%q} 1`, revision.Namespace, revision.Revision),
		fmt.Sprintf(`lampyr_router_websocket_session_duration_seconds_count{namespace=%q,outcome="error",revision=%q} 1`, revision.Namespace, revision.Revision),
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %s in:\n%s", want, lines(body, revision.Revision))
		}
	}

	// 3. Concurrent OnWebSocketSwitch vs Finish must be race-free and end at 0.
	l3, f3 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/ws-race")
	if f3 != nil {
		t.Fatal(f3)
	}
	var rwg sync.WaitGroup
	rwg.Go(func() { l3.OnWebSocketSwitch() })
	rwg.Go(func() { l3.Finish(http.StatusOK, LeaseOK) })
	rwg.Wait()
	if active := testutil.ToFloat64(websocketSessions.WithLabelValues(revision.Namespace, revision.Revision)); active != 0 {
		t.Fatalf("websocket_sessions after concurrent switch/finish = %v, want 0", active)
	}
}

func TestProbeHandlerReadinessAndProxyRejection(t *testing.T) {
	router, _, revision := routerFixture(t, project.ExecutionFresh)
	h := router.ProbeHandler()

	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if healthRec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", healthRec.Code)
	}

	router.SetReady(false)
	notReadyRec := httptest.NewRecorder()
	h.ServeHTTP(notReadyRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if notReadyRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz when SetReady(false) = %d, want 503", notReadyRec.Code)
	}

	router.SetReady(true)
	readyRec := httptest.NewRecorder()
	h.ServeHTTP(readyRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if readyRec.Code != http.StatusOK {
		t.Fatalf("/readyz when SetReady(true) = %d, want 200", readyRec.Code)
	}

	genRec := httptest.NewRecorder()
	h.ServeHTTP(genRec, httptest.NewRequest(http.MethodGet, "/__lampyr_config_gen/42", nil))
	if genRec.Code != http.StatusOK {
		t.Fatalf("/__lampyr_config_gen/42 = %d, want 200", genRec.Code)
	}

	proxyReq := revisionRequest(http.MethodGet, "/secret", revision)
	proxyRec := httptest.NewRecorder()
	h.ServeHTTP(proxyRec, proxyReq)
	if proxyRec.Code != http.StatusNotFound {
		t.Fatalf("ProbeHandler served proxy request with status %d, want 404", proxyRec.Code)
	}

	// Controller-driven NewRouter(homes, "") must start unready until SetReady(true).
	ctrlRouter, err := NewRouter(testHomeResolver{client: &testFiberClient{}}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlRouter.Close()
	ctrlRec := httptest.NewRecorder()
	ctrlRouter.ProbeHandler().ServeHTTP(ctrlRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if ctrlRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("NewRouter(homes, \"\") /readyz = %d before initial sync, want 503", ctrlRec.Code)
	}
}

func TestLeaseReverifyPostFinishStageAndServerSpanKind(t *testing.T) {
	spanRecorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spanRecorder))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.Background())
	})

	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	revEntered := make(chan struct{})
	releaseRev := make(chan struct{})
	var blockNext atomic.Bool
	baseHome := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	var reverifySawSpan atomic.Bool
	gated := &gatedCloneHome{
		watchedCountingHome: baseHome,
		onClone: func(ctx context.Context) {
			if trace.SpanFromContext(ctx).SpanContext().IsValid() {
				reverifySawSpan.Store(true)
			}
			if blockNext.CompareAndSwap(true, false) {
				close(revEntered)
				select {
				case <-releaseRev:
				case <-ctx.Done():
				}
			}
		},
	}
	router.homes = testHomeResolver{client: gated}

	// Warm slot so subsequent BeginAcquisition returns a cached Lease.
	warm, fail := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/warm")
	if fail != nil {
		t.Fatal(fail)
	}
	warm.Finish(http.StatusOK, LeaseOK)

	// Verify SpanKindServer on lampyr.router.request.
	var foundServerSpan bool
	for _, sp := range spanRecorder.Ended() {
		if sp.Name() == "lampyr.router.request" {
			foundServerSpan = true
			if sp.SpanKind() != trace.SpanKindServer {
				t.Fatalf("lampyr.router.request SpanKind = %v, want SpanKindServer", sp.SpanKind())
			}
		}
	}
	if !foundServerSpan {
		t.Fatal("missing lampyr.router.request span")
	}

	// 1. After Reverify succeeds and Finish runs, calling Reverify again must fail.
	l1, fail := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/post-finish")
	if fail != nil {
		t.Fatal(fail)
	}
	defer l1.Finish(http.StatusOK, LeaseOK)
	// Verify idleOnly pool miss helper rejects unpooled cached dial before Reverify,
	// and WithFiberPoolContext(..., false) clears idleOnly on a derived context.
	missCtx := WithFiberPoolContext(l1.Context(), l1.FiberID, true)
	guardedBody, wasRead := NewVerifyBodyGuard(http.NoBody)
	missReq, err := http.NewRequestWithContext(missCtx, http.MethodGet, "http://"+l1.EndpointHostPort+"/probe", guardedBody)
	if err != nil {
		t.Fatal(err)
	}
	if _, rtErr := router.HTTP1Transport().RoundTrip(missReq); !IsCachedPoolMiss(rtErr) || wasRead() {
		t.Fatalf("idleOnly RoundTrip err = %v wasRead=%v, want IsCachedPoolMiss", rtErr, wasRead())
	}
	reverifySawSpan.Store(false)
	revSnap1, revFail := l1.Reverify(context.Background())
	if revFail != nil {
		t.Fatalf("initial Reverify failed: %+v", revFail)
	}
	if !reverifySawSpan.Load() {
		t.Fatal("Reverify dropped acquisition trace span from Clone context")
	}
	retryCtx := WithFiberPoolContext(missCtx, revSnap1.FiberID, false)
	retryReq, err := http.NewRequestWithContext(retryCtx, http.MethodGet, "http://"+revSnap1.EndpointHostPort+"/probe", nil)
	if err != nil {
		t.Fatal(err)
	}
	retryResp, rtErr := router.HTTP1Transport().RoundTrip(retryReq)
	if rtErr != nil {
		t.Fatalf("RoundTrip after clearing idleOnly failed: %v", rtErr)
	}
	_ = retryResp.Body.Close()
	l1.Finish(http.StatusOK, LeaseOK)
	if _, postFail := l1.Reverify(context.Background()); postFail == nil {
		t.Fatal("Reverify after Finish succeeded on a finished Lease")
	}

	// 2. Evict session in fake client so Reverify creates a replacement Fiber
	// (Kind=CREATE, new ID/Endpoint) and verify stage proxy -> acquire -> proxy.
	client.mu.Lock()
	clear(client.sessions)
	client.mu.Unlock()

	l2, fail := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/stage-and-meta")
	if fail != nil {
		t.Fatal(fail)
	}
	origID := l2.FiberID
	origHost := l2.EndpointHostPort
	blockNext.Store(true)
	type revOut struct {
		snap ReverifiedLease
		fail *AcquireFailure
	}
	revCh := make(chan revOut, 1)
	go func() {
		time.Sleep(5 * time.Millisecond)
		s, rf := l2.Reverify(context.Background())
		revCh <- revOut{snap: s, fail: rf}
	}()
	<-revEntered
	if !l2.Cached() {
		close(releaseRev)
		t.Fatal("Cached() turned false while Reverify was still in flight")
	}
	if got := testutil.ToFloat64(requestsInFlight.WithLabelValues(revision.Namespace, revision.Revision, "acquire")); got != 1 {
		close(releaseRev)
		t.Fatalf("requests_in_flight{stage=acquire} during Reverify = %v, want 1", got)
	}
	if got := testutil.ToFloat64(requestsInFlight.WithLabelValues(revision.Namespace, revision.Revision, "proxy")); got != 0 {
		close(releaseRev)
		t.Fatalf("requests_in_flight{stage=proxy} during Reverify = %v, want 0", got)
	}
	close(releaseRev)
	out := <-revCh
	if out.fail != nil {
		l2.Finish(http.StatusBadGateway, LeaseDestroySlot)
		t.Fatalf("Reverify failed: %+v", out.fail)
	}
	if out.snap.FiberID == "" || out.snap.FiberID == origID || out.snap.EndpointHostPort == "" || out.snap.EndpointHostPort == origHost || out.snap.CloneKind != consumer.Create.String() {
		l2.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("Reverify snapshot = %+v, want new FiberID (!=%s), new host (!=%s), Kind=CREATE", out.snap, origID, origHost)
	}
	if got := testutil.ToFloat64(requestsInFlight.WithLabelValues(revision.Namespace, revision.Revision, "proxy")); got != 1 {
		l2.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("requests_in_flight{stage=proxy} after Reverify = %v, want 1", got)
	}
	l2.Finish(http.StatusOK, LeaseOK)
	if got := testutil.ToFloat64(requestsInFlight.WithLabelValues(revision.Namespace, revision.Revision, "proxy")); got != 0 {
		t.Fatalf("requests_in_flight{stage=proxy} after Finish = %v, want 0", got)
	}
	if got := testutil.ToFloat64(requestsInFlight.WithLabelValues(revision.Namespace, revision.Revision, "acquire")); got != 0 {
		t.Fatalf("requests_in_flight{stage=acquire} after Finish = %v, want 0", got)
	}
}

type handoffFakeHome struct {
	endpoint string
	id       handoff.Identity
	seq      atomic.Uint64
	mu       sync.Mutex
	bySess   map[string]consumer.Fiber
}

func (h *handoffFakeHome) Clone(ctx context.Context, _ string, session string, _ time.Duration, _ []byte) (consumer.Fiber, error) {
	RecordCloneServerPubCertPEM(ctx, string(h.id.CertPEM))
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.bySess == nil {
		h.bySess = make(map[string]consumer.Fiber)
	}
	if session != "" {
		if existing, ok := h.bySess[session]; ok {
			existing.Kind = consumer.Attach
			return existing, nil
		}
	}
	n := h.seq.Add(1)
	f := consumer.Fiber{
		ID:              fmt.Sprintf("grant-1/1/%d", n),
		Endpoint:        "tcp://" + h.endpoint,
		RoutingKey:      fmt.Sprintf("rk%024d", n),
		ServerKeySHA256: h.id.KeySHA256,
		Fence:           consumer.Fence{GrantUID: "grant-1", Epoch: 1, Seq: n},
		Kind:            consumer.Create,
	}
	if session != "" {
		h.bySess[session] = f
	}
	return f, nil
}

func (h *handoffFakeHome) Release(_ context.Context, _ string, _ bool) error { return nil }

func (h *handoffFakeHome) WatchSnapshot(string) (consumer.Status, bool) {
	n := h.seq.Load()
	return consumer.Status{
		GrantUID: "grant-1",
		Running:  uint32(n),
		Latest:   consumer.Fence{GrantUID: "grant-1", Epoch: 1, Seq: n},
	}, true
}

func newCallerTLSForTest(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestHandoffLeaseReuseSlotsAndDialFiberEndToEnd(t *testing.T) {
	srvID, err := handoff.Derive(bytes.Repeat([]byte{9}, 32), "grant-1")
	if err != nil {
		t.Fatal(err)
	}
	serverPair, err := tls.X509KeyPair(srvID.CertPEM, srvID.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	callerCert, callerX5T := newCallerTLSForTest(t)

	// Start a real TLS 1.3 handoff listener verifying caller x5t#S256 and echoing SNI.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := tls.NewListener(rawLn, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverPair},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return fmt.Errorf("missing client cert")
			}
			sum := sha256.Sum256(raw[0])
			if base64.RawURLEncoding.EncodeToString(sum[:]) != callerX5T {
				return fmt.Errorf("unexpected caller cert")
			}
			return nil
		},
	})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil {
				http.Error(w, "no tls", http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, r.TLS.ServerName)
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	fakeHome := &handoffFakeHome{endpoint: rawLn.Addr().String(), id: srvID}
	router, _, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.ClientCert = func() (tls.Certificate, error) { return callerCert, nil }
	router.homes = testHomeResolver{client: fakeHome}

	// Acquire TWO concurrent reuse slots on the SAME `:8485` endpoint; sibling
	// creation must NOT mark the first slot unverified because RoutingKey differs.
	l1, f1 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/a")
	if f1 != nil {
		t.Fatalf("l1 acquire failed: %+v", f1)
	}
	l2, f2 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/b")
	if f2 != nil {
		l1.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("l2 acquire failed: %+v", f2)
	}
	if !l1.IsHandoff() || !l2.IsHandoff() || l1.RoutingKey == l2.RoutingKey {
		t.Fatalf("handoff leases = (%+v, %+v), want distinct non-empty RoutingKeys", l1, l2)
	}
	if l1.ServerPubCertPEM != string(srvID.CertPEM) {
		t.Fatalf("l1 ServerPubCertPEM = %q, want CertPEM", l1.ServerPubCertPEM)
	}
	l1.Finish(http.StatusOK, LeaseOK)
	l2.Finish(http.StatusOK, LeaseOK)

	// Next BeginAcquisition must be a cached reuse hit preserving ServerPubCertPEM!
	l3, f3 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/cached")
	if f3 != nil {
		t.Fatalf("l3 acquire failed: %+v", f3)
	}
	if !l3.Cached() || !l3.IsHandoff() || l3.ServerPubCertPEM != string(srvID.CertPEM) {
		l3.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("cached handoff lease = %+v, want Cached=true and ServerPubCertPEM preserved", l3)
	}
	l3.Finish(http.StatusOK, LeaseOK)

	// Verify Router.ServeHTTP proxies over mTLS with SNI `<routing_key>.fiberd`.
	req := httptest.NewRequest(http.MethodGet, "http://demo.default.example.com/echo", nil)
	req.Header.Set("Knative-Serving-Namespace", revision.Namespace)
	req.Header.Set("Knative-Serving-Revision", revision.Revision)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ServeHTTP status = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	if !strings.HasSuffix(rec.Body.String(), handoff.Suffix) {
		t.Fatalf("ServeHTTP body = %q, want SNI ending in %q", rec.Body.String(), handoff.Suffix)
	}
}

type realGRPCFibersServer struct {
	grantv1.UnimplementedFibersServer
	handoffAddr   string
	id            handoff.Identity
	seq           atomic.Uint64
	pinnedByKey   sync.Map // routingKey -> expected caller x5t#S256
	mu            sync.Mutex
	bySession     map[string]*grantv1.CloneResponse
	blockFirst    bool
	clone1Started chan struct{}
	releaseClone1 chan struct{}
}

func (s *realGRPCFibersServer) Clone(ctx context.Context, req *grantv1.CloneRequest) (*grantv1.CloneResponse, error) {
	pr, ok := peer.FromContext(ctx)
	if !ok {
		return nil, fmt.Errorf("missing peer")
	}
	ti, ok := pr.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.PeerCertificates) == 0 {
		return nil, fmt.Errorf("missing client cert")
	}
	sum := sha256.Sum256(ti.State.PeerCertificates[0].Raw)
	callerX5T := base64.RawURLEncoding.EncodeToString(sum[:])

	if sess := req.GetSession(); sess != "" {
		s.mu.Lock()
		if existing, ok := s.bySession[sess]; ok {
			attached := &grantv1.CloneResponse{
				FiberId:         existing.GetFiberId(),
				Endpoint:        existing.GetEndpoint(),
				RoutingKey:      existing.GetRoutingKey(),
				ServerKeySha256: existing.GetServerKeySha256(),
				ServerCert:      existing.GetServerCert(),
				Kind:            grantv1.CloneKind_ATTACH,
				Fence:           existing.GetFence(),
			}
			s.mu.Unlock()
			return attached, nil
		}
		s.mu.Unlock()
	}

	n := s.seq.Add(1)
	if s.blockFirst && n == 1 {
		close(s.clone1Started)
		select {
		case <-s.releaseClone1:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	rk := fmt.Sprintf("grpcroute%018d", n)
	s.pinnedByKey.Store(rk, callerX5T)
	resp := &grantv1.CloneResponse{
		FiberId:         fmt.Sprintf("grant-1/1/%d", n),
		Endpoint:        "tcp://" + s.handoffAddr,
		RoutingKey:      rk,
		ServerKeySha256: s.id.KeySHA256,
		ServerCert:      s.id.Cert,
		Kind:            grantv1.CloneKind_CREATE,
		Fence:           &grantv1.Fence{GrantUid: "grant-1", Epoch: 1, Seq: n},
	}
	if sess := req.GetSession(); sess != "" {
		s.mu.Lock()
		if s.bySession == nil {
			s.bySession = make(map[string]*grantv1.CloneResponse)
		}
		s.bySession[sess] = resp
		s.mu.Unlock()
	}
	return resp, nil
}

func (s *realGRPCFibersServer) Release(context.Context, *grantv1.ReleaseRequest) (*emptypb.Empty, error) {
	return &emptypb.Empty{}, nil
}

type splicedListener struct{ net.Listener }

type plainConn struct{ net.Conn }

func (l splicedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return plainConn{Conn: c}, nil
}

func TestHandoffRealGRPCInterceptorCertRenewalFreshAndH2C(t *testing.T) {
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	// Home gRPC TLS server certificate.
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"fiberd-demo.default.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	// Router client key stays fixed across cert-manager renewals.
	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyPKCS8, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8}), 0o600); err != nil {
		t.Fatal(err)
	}
	writeClientLeaf := func(serial int64) string {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &clientKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	x5tV1 := writeClientLeaf(10)

	handoffID, err := handoff.Derive(bytes.Repeat([]byte{4}, 32), "grant-1")
	if err != nil {
		t.Fatal(err)
	}
	handoffPair, err := tls.X509KeyPair(handoffID.CertPEM, handoffID.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	// Handoff listener supporting BOTH HTTP/1.1 and cleartext HTTP/2 (h2c) inside TLS 1.3,
	// enforcing per-RoutingKey x5t#S256 pin recorded at Clone time!
	rawHandoffLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSvc := &realGRPCFibersServer{handoffAddr: rawHandoffLn.Addr().String(), id: handoffID}
	handoffTLSLn := tls.NewListener(rawHandoffLn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			rk := strings.TrimSuffix(hello.ServerName, handoff.Suffix)
			wantPinAny, ok := grpcSvc.pinnedByKey.Load(rk)
			if !ok {
				return nil, fmt.Errorf("unknown routing key %q", rk)
			}
			wantPin := wantPinAny.(string)
			return &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{handoffPair},
				ClientAuth:   tls.RequireAnyClientCert,
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) == 0 {
						return fmt.Errorf("missing caller cert")
					}
					sum := sha256.Sum256(raw[0])
					if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != wantPin {
						return fmt.Errorf("caller pin %q != Clone pin %q", got, wantPin)
					}
					return nil
				},
			}, nil
		},
	})
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	handoffHTTP := &http.Server{
		Protocols: protos,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, "proto=%s", r.Proto)
		}),
	}
	go func() { _ = handoffHTTP.Serve(splicedListener{Listener: handoffTLSLn}) }()
	t.Cleanup(func() { _ = handoffHTTP.Close() })

	// Real gRPC TLS server for dialTLS.
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})))
	grantv1.RegisterFibersServer(gs, grpcSvc)
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(grpcLn) }()
	t.Cleanup(gs.Stop)

	var fakeNow atomic.Pointer[time.Time]
	t0 := time.Now()
	fakeNow.Store(&t0)
	advanceClock := func(d time.Duration) {
		next := fakeNow.Load().Add(d)
		fakeNow.Store(&next)
	}
	grants := &CallerGrants{
		CAFile: caFile, CertFile: certFile, KeyFile: keyFile,
		Now: func() time.Time { return *fakeNow.Load() },
	}
	t.Cleanup(func() { _ = grants.Close() })
	grants.mu.Lock()
	connV1, err := grants.connect(context.Background(), homeAddress{
		address:    grpcLn.Addr().String(),
		serverName: "fiberd-demo.default.svc",
	})
	grants.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	// Fresh-mode Revision using the real gRPC homeConnection.
	router, _, revision := routerFixture(t, project.ExecutionFresh)
	router.ClientCert = grants.ClientCertificate
	router.homes = testHomeResolver{client: connV1}

	lease1, fail1 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/fresh")
	if fail1 != nil {
		t.Fatalf("fresh BeginAcquisition failed: %+v", fail1)
	}
	defer lease1.Finish(http.StatusOK, LeaseOK)
	if lease1.ServerPubCertPEM != string(handoffID.CertPEM) || lease1.CallerCert == nil {
		t.Fatalf("fresh Lease = (ServerPubCertPEM len=%d, CallerCert=%v), want DER->PEM and captured CallerCert", len(lease1.ServerPubCertPEM), lease1.CallerCert != nil)
	}

	// Rotate client certificate on disk BEFORE dialling lease1!
	// lease1 was cloned under cert v1 (`x5tV1`), so dialing with cert v2 (`x5tV2`)
	// would fail the handoff listener's pin unless Lease.CallerCert is used.
	x5tV2 := writeClientLeaf(11)
	if x5tV1 == x5tV2 {
		t.Fatal("rotated leaf had identical x5t#S256")
	}

	// Dial H2C (cleartext HTTP/2 inside the TLS 1.3 handoff tunnel) using lease1's captured CallerCert!
	h2Req, err := http.NewRequestWithContext(
		WithFiberHandoffCertContext(context.Background(), lease1.RoutingKey, lease1.ServerPubCertPEM, lease1.CallerCert),
		http.MethodGet,
		"http://"+lease1.EndpointHostPort+"/h2c",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	h2Resp, err := router.H2CTransport().RoundTrip(h2Req)
	if err != nil {
		t.Fatalf("H2CTransport RoundTrip after cert renewal failed: %v", err)
	}
	body, _ := io.ReadAll(h2Resp.Body)
	_ = h2Resp.Body.Close()
	if string(body) != "proto=HTTP/2.0" {
		t.Fatalf("H2CTransport body = %q, want proto=HTTP/2.0", string(body))
	}

	// Next connect() after leaf rotation rolls over to a fresh gRPC connection presenting v2!
	advanceClock(2 * time.Second)
	grants.mu.Lock()
	connV2, err := grants.connect(context.Background(), homeAddress{
		address:    grpcLn.Addr().String(),
		serverName: "fiberd-demo.default.svc",
	})
	grants.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if connV2 == connV1 {
		t.Fatal("connect() kept stale gRPC connection after client leaf rotation")
	}
}

func TestOverlappingGRPCTransportsBindCallerCertPerRPC(t *testing.T) {
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caFile := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"fiberd-demo.default.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyPKCS8, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8}), 0o600)

	writeClientLeaf := func(serial int64) string {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &clientKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		sum := sha256.Sum256(der)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	x5tV1 := writeClientLeaf(20)

	handoffID, err := handoff.Derive(bytes.Repeat([]byte{5}, 32), "grant-1")
	if err != nil {
		t.Fatal(err)
	}
	grpcSvc := &realGRPCFibersServer{
		handoffAddr:   "127.0.0.1:8485",
		id:            handoffID,
		blockFirst:    true,
		clone1Started: make(chan struct{}),
		releaseClone1: make(chan struct{}),
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{srvCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    caPool,
		})),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge:      80 * time.Millisecond,
			MaxConnectionAgeGrace: 5 * time.Second,
		}),
	)
	grantv1.RegisterFibersServer(gs, grpcSvc)
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(grpcLn) }()
	t.Cleanup(gs.Stop)

	grants := &CallerGrants{CAFile: caFile, CertFile: certFile, KeyFile: keyFile}
	t.Cleanup(func() { _ = grants.Close() })
	grants.mu.Lock()
	sharedConn, err := grants.connect(context.Background(), homeAddress{
		address:    grpcLn.Addr().String(),
		serverName: "fiberd-demo.default.svc",
	})
	grants.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	router, _, revision := routerFixture(t, project.ExecutionFresh)
	router.ClientCert = grants.ClientCertificate
	router.homes = testHomeResolver{client: sharedConn}

	type leaseRes struct {
		lease *Lease
		fail  *AcquireFailure
	}
	l1Ch := make(chan leaseRes, 1)
	go func() {
		l, f := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/first")
		l1Ch <- leaseRes{lease: l, fail: f}
	}()

	<-grpcSvc.clone1Started
	// Wait past MaxConnectionAge (80ms) so Transport 1 receives GOAWAY while Clone 1 is still in flight.
	time.Sleep(150 * time.Millisecond)

	// Rotate client certificate on disk to v2, then execute Clone 2 on the SAME grpc.ClientConn:
	// ClientConn opens a replacement subchannel/transport presenting v2 while Clone 1 is still pending on Transport 1.
	x5tV2 := writeClientLeaf(21)
	l2, f2 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/second")
	if f2 != nil {
		close(grpcSvc.releaseClone1)
		t.Fatalf("Clone 2 failed: %+v", f2)
	}
	defer l2.Finish(http.StatusOK, LeaseOK)

	close(grpcSvc.releaseClone1)
	r1 := <-l1Ch
	if r1.fail != nil {
		t.Fatalf("Clone 1 failed: %+v", r1.fail)
	}
	defer r1.lease.Finish(http.StatusOK, LeaseOK)

	hashOf := func(c *tls.Certificate) string {
		if c == nil || len(c.Certificate) == 0 {
			return ""
		}
		sum := sha256.Sum256(c.Certificate[0])
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if got1 := hashOf(r1.lease.CallerCert); got1 != x5tV1 {
		t.Fatalf("Clone 1 on old transport captured CallerCert %q, want %q (v2=%q)", got1, x5tV1, x5tV2)
	}
	if got2 := hashOf(l2.CallerCert); got2 != x5tV2 {
		t.Fatalf("Clone 2 on new transport captured CallerCert %q, want %q", got2, x5tV2)
	}
}

func TestHandoffReuseAttachPreservesOriginalCallerCertAcrossCertRenewal(t *testing.T) {
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caFile := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"fiberd-demo.default.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyPKCS8, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8}), 0o600)

	writeClientLeaf := func(serial int64) string {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &clientKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		sum := sha256.Sum256(der)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	x5tV1 := writeClientLeaf(30)

	handoffID, err := handoff.Derive(bytes.Repeat([]byte{6}, 32), "grant-1")
	if err != nil {
		t.Fatal(err)
	}
	handoffPair, err := tls.X509KeyPair(handoffID.CertPEM, handoffID.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	rawHandoffLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSvc := &realGRPCFibersServer{handoffAddr: rawHandoffLn.Addr().String(), id: handoffID}
	handoffTLSLn := tls.NewListener(rawHandoffLn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			rk := strings.TrimSuffix(hello.ServerName, handoff.Suffix)
			wantPinAny, ok := grpcSvc.pinnedByKey.Load(rk)
			if !ok {
				return nil, fmt.Errorf("unknown routing key %q", rk)
			}
			wantPin := wantPinAny.(string)
			return &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{handoffPair},
				ClientAuth:   tls.RequireAnyClientCert,
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) == 0 {
						return fmt.Errorf("missing caller cert")
					}
					sum := sha256.Sum256(raw[0])
					if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != wantPin {
						return fmt.Errorf("caller pin %q != Clone pin %q", got, wantPin)
					}
					return nil
				},
			}, nil
		},
	})
	handoffHTTP := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}),
	}
	go func() { _ = handoffHTTP.Serve(splicedListener{Listener: handoffTLSLn}) }()
	t.Cleanup(func() { _ = handoffHTTP.Close() })

	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	gs := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{srvCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    caPool,
		})),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge:      60 * time.Millisecond,
			MaxConnectionAgeGrace: 5 * time.Second,
		}),
	)
	grantv1.RegisterFibersServer(gs, grpcSvc)
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(grpcLn) }()
	t.Cleanup(gs.Stop)

	grants := &CallerGrants{CAFile: caFile, CertFile: certFile, KeyFile: keyFile}
	t.Cleanup(func() { _ = grants.Close() })
	grants.mu.Lock()
	sharedConn, err := grants.connect(context.Background(), homeAddress{
		address:    grpcLn.Addr().String(),
		serverName: "fiberd-demo.default.svc",
	})
	grants.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	// Reuse Revision with CacheReuseEndpoints=false so each request calls Clone(session).
	router, _, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = false
	router.ClientCert = grants.ClientCertificate
	router.homes = testHomeResolver{client: sharedConn}

	hashOf := func(c *tls.Certificate) string {
		if c == nil || len(c.Certificate) == 0 {
			return ""
		}
		sum := sha256.Sum256(c.Certificate[0])
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}

	// 1. Initial Clone(session) creates fiber incarnation 1 pinned to x5tV1.
	l1, f1 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/init")
	if f1 != nil {
		t.Fatalf("initial BeginAcquisition failed: %+v", f1)
	}
	rk1 := l1.RoutingKey
	if got := hashOf(l1.CallerCert); got != x5tV1 {
		l1.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("initial CallerCert = %q, want %q", got, x5tV1)
	}
	l1.Finish(http.StatusOK, LeaseOK)

	// 2. Rotate client cert on disk to x5tV2 and wait past MaxConnectionAge so
	// sharedConn reconnects over TLS with x5tV2. Clone(session) returns ATTACH
	// for the existing incarnation (rk1), which is still pinned to x5tV1!
	x5tV2 := writeClientLeaf(31)
	time.Sleep(120 * time.Millisecond)

	l2, f2 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/attach")
	if f2 != nil {
		t.Fatalf("ATTACH BeginAcquisition failed: %+v", f2)
	}
	if l2.RoutingKey != rk1 {
		l2.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("ATTACH RoutingKey = %q, want %q", l2.RoutingKey, rk1)
	}
	if got := hashOf(l2.CallerCert); got != x5tV1 {
		l2.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("ATTACH overwrote original CallerCert with %q, want preserved %q", got, x5tV1)
	}
	req2, _ := http.NewRequestWithContext(
		WithFiberHandoffCertContext(context.Background(), l2.RoutingKey, l2.ServerPubCertPEM, l2.CallerCert),
		http.MethodGet,
		"http://"+l2.EndpointHostPort+"/check",
		nil,
	)
	resp2, err := router.HTTP1Transport().RoundTrip(req2)
	if err != nil {
		l2.Finish(http.StatusBadGateway, LeaseDestroySlot)
		t.Fatalf("data-plane RoundTrip after ATTACH with renewed gRPC cert failed: %v", err)
	}
	_ = resp2.Body.Close()
	l2.Finish(http.StatusOK, LeaseOK)

	// 3. Once the session is evicted and Clone creates a NEW incarnation (rk2),
	// the slot must capture the new certificate (x5tV2).
	grpcSvc.mu.Lock()
	clear(grpcSvc.bySession)
	grpcSvc.mu.Unlock()

	l3, f3 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/recreate")
	if f3 != nil {
		t.Fatalf("recreate BeginAcquisition failed: %+v", f3)
	}
	defer l3.Finish(http.StatusOK, LeaseOK)
	if l3.RoutingKey == rk1 {
		t.Fatalf("expected new RoutingKey after session eviction, still got %q", l3.RoutingKey)
	}
	if got := hashOf(l3.CallerCert); got != x5tV2 {
		t.Fatalf("new incarnation CallerCert = %q, want %q", got, x5tV2)
	}
}

type connectHomeResolver struct {
	grants    *CallerGrants
	home      homeAddress
	uid       string
	maxFibers int
	token     atomic.Value
}

func (r *connectHomeResolver) Resolve(ctx context.Context, _, _ string) (HomeGrant, error) {
	r.grants.mu.Lock()
	client, err := r.grants.connect(ctx, r.home)
	r.grants.mu.Unlock()
	if err != nil {
		return HomeGrant{}, err
	}
	tok, _ := r.token.Load().(string)
	return HomeGrant{
		UID:       r.uid,
		Token:     tok,
		MaxFibers: r.maxFibers,
		Client:    client,
	}, nil
}

func (*connectHomeResolver) Forget(string, string, string) {}
func (*connectHomeResolver) Retain(map[string]bool)        {}
func (*connectHomeResolver) Close() error                  { return nil }

func TestHandoffCertRenewalWithMaxFibersOneSharesBusyReuseSlot(t *testing.T) {
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caFile := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"fiberd-demo.default.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyPKCS8, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8}), 0o600)

	writeClientLeaf := func(serial int64) string {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &clientKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		sum := sha256.Sum256(der)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	x5tV1 := writeClientLeaf(40)

	handoffID, err := handoff.Derive(bytes.Repeat([]byte{7}, 32), "grant-1")
	if err != nil {
		t.Fatal(err)
	}
	handoffPair, err := tls.X509KeyPair(handoffID.CertPEM, handoffID.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	rawHandoffLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSvc := &realGRPCFibersServer{handoffAddr: rawHandoffLn.Addr().String(), id: handoffID}
	handoffTLSLn := tls.NewListener(rawHandoffLn, &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			rk := strings.TrimSuffix(hello.ServerName, handoff.Suffix)
			wantPinAny, ok := grpcSvc.pinnedByKey.Load(rk)
			if !ok {
				return nil, fmt.Errorf("unknown routing key %q", rk)
			}
			wantPin := wantPinAny.(string)
			return &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{handoffPair},
				ClientAuth:   tls.RequireAnyClientCert,
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) == 0 {
						return fmt.Errorf("missing caller cert")
					}
					sum := sha256.Sum256(raw[0])
					if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != wantPin {
						return fmt.Errorf("caller pin %q != Clone pin %q", got, wantPin)
					}
					return nil
				},
			}, nil
		},
	})
	handoffHTTP := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}),
	}
	go func() { _ = handoffHTTP.Serve(splicedListener{Listener: handoffTLSLn}) }()
	t.Cleanup(func() { _ = handoffHTTP.Close() })

	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})))
	grantv1.RegisterFibersServer(gs, grpcSvc)
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(grpcLn) }()
	t.Cleanup(gs.Stop)

	var fakeNow atomic.Pointer[time.Time]
	t0 := time.Now()
	fakeNow.Store(&t0)
	advanceClock := func(d time.Duration) {
		next := fakeNow.Load().Add(d)
		fakeNow.Store(&next)
	}
	grants := &CallerGrants{
		CAFile: caFile, CertFile: certFile, KeyFile: keyFile,
		Now: func() time.Time { return *fakeNow.Load() },
	}
	t.Cleanup(func() { _ = grants.Close() })
	resolver := &connectHomeResolver{
		grants:    grants,
		home:      homeAddress{address: grpcLn.Addr().String(), serverName: "fiberd-demo.default.svc"},
		uid:       "grant-1",
		maxFibers: 1,
	}
	resolver.token.Store("token-v1")

	router, _, revision := routerFixture(t, project.ExecutionReuse)
	router.AcquireTimeout = 200 * time.Millisecond
	router.CacheReuseEndpoints = true
	router.ClientCert = grants.ClientCertificate
	router.homes = resolver

	cc := int64(4)
	key := revision.Namespace + "/" + revision.Revision
	router.mu.Lock()
	cfgRoute := router.revisions[key]
	cfgRoute.ContainerConcurrency = &cc
	router.revisions[key] = cfgRoute
	router.mu.Unlock()

	hashOf := func(c *tls.Certificate) string {
		if c == nil || len(c.Certificate) == 0 {
			return ""
		}
		sum := sha256.Sum256(c.Certificate[0])
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}

	// 1. Long-lived request holds seat 1 on the single MaxFibers=1 reuse slot.
	l1, f1 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/long")
	if f1 != nil {
		t.Fatalf("l1 acquire failed: %+v", f1)
	}
	rk1 := l1.RoutingKey

	// 2. Rotate client certificate on disk to x5tV2 and refresh grant token so
	// CallerGrants.connect rolls over to a fresh homeConnection for the SAME home.
	x5tV2 := writeClientLeaf(41)
	advanceClock(2 * time.Second)
	resolver.token.Store("token-v2")

	// 3. Concurrent request while l1 is still active MUST share the busy slot
	// rather than shedding with 503, and preserve l1's pinned CallerCert (x5tV1).
	l2, f2 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/concurrent")
	if f2 != nil {
		l1.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("concurrent request after cert renewal shed despite spare concurrency: %+v", f2)
	}
	if l2.RoutingKey != rk1 || hashOf(l2.CallerCert) != x5tV1 {
		l2.Finish(http.StatusOK, LeaseOK)
		l1.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("l2 = (rk=%q, cert=%q), want (rk=%q, cert=%q)", l2.RoutingKey, hashOf(l2.CallerCert), rk1, x5tV1)
	}
	req2, _ := http.NewRequestWithContext(
		WithFiberHandoffCertContext(context.Background(), l2.RoutingKey, l2.ServerPubCertPEM, l2.CallerCert),
		http.MethodGet,
		"http://"+l2.EndpointHostPort+"/ok",
		nil,
	)
	resp2, err := router.HTTP1Transport().RoundTrip(req2)
	if err != nil {
		l2.Finish(http.StatusBadGateway, LeaseDestroySlot)
		l1.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("l2 RoundTrip failed: %v", err)
	}
	_ = resp2.Body.Close()
	l2.Finish(http.StatusOK, LeaseOK)
	l1.Finish(http.StatusOK, LeaseOK)

	// 4. Once idle, the next request keeps the existing session (no reset on
	// same home!) while releasing the draining v1 connection, and once the
	// session is evicted, the new incarnation captures x5tV2.
	l3, f3 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/idle-keep-session")
	if f3 != nil {
		t.Fatalf("l3 acquire failed: %+v", f3)
	}
	if l3.RoutingKey != rk1 || hashOf(l3.CallerCert) != x5tV1 {
		l3.Finish(http.StatusOK, LeaseOK)
		t.Fatalf("idle request reset session across same-home cert renewal: rk=%q (want %q), cert=%q", l3.RoutingKey, rk1, hashOf(l3.CallerCert))
	}
	l3.Finish(http.StatusOK, LeaseOK)

	grants.mu.Lock()
	drainingCount := len(grants.draining)
	grants.mu.Unlock()
	if drainingCount != 0 {
		t.Fatalf("grants.draining retained %d old connections after slot went idle, want 0", drainingCount)
	}

	grpcSvc.mu.Lock()
	clear(grpcSvc.bySession)
	grpcSvc.mu.Unlock()
	resolver.token.Store("token-v3")
	l4, f4 := router.BeginAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/new-incarnation")
	if f4 != nil {
		t.Fatalf("l4 acquire failed: %+v", f4)
	}
	defer l4.Finish(http.StatusOK, LeaseOK)
	if l4.RoutingKey == rk1 || hashOf(l4.CallerCert) != x5tV2 {
		t.Fatalf("l4 after eviction = (rk=%q, cert=%q), want new rk and %q", l4.RoutingKey, hashOf(l4.CallerCert), x5tV2)
	}
}

func TestCallerGrantsResolveRevalidatesCachedHomeAfterLeafRotation(t *testing.T) {
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caFile := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"fiberd-demo.default.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyPKCS8, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8}), 0o600)

	writeClientLeaf := func(serial int64) string {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		der, cErr := x509.CreateCertificate(rand.Reader, tmpl, caCert, &clientKey.PublicKey, caKey)
		if cErr != nil {
			t.Fatal(cErr)
		}
		_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		sum := sha256.Sum256(der)
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}
	x5tV1 := writeClientLeaf(60)

	handoffID, err := handoff.Derive(bytes.Repeat([]byte{8}, 32), "grant-1")
	if err != nil {
		t.Fatal(err)
	}
	grpcSvc := &realGRPCFibersServer{handoffAddr: "127.0.0.1:8485", id: handoffID}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})))
	grantv1.RegisterFibersServer(gs, grpcSvc)
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(grpcLn) }()
	t.Cleanup(gs.Stop)

	fixture := &controllerFixture{
		answer: func() (int, []callerGrant) {
			return http.StatusOK, []callerGrant{{
				UID:       "grant-1",
				Address:   grpcLn.Addr().String(),
				Token:     "tok-long-lived",
				ExpiresAt: time.Now().Add(time.Hour),
			}}
		},
	}
	var fakeNow atomic.Pointer[time.Time]
	t0 := time.Now()
	fakeNow.Store(&t0)
	advanceClock := func(d time.Duration) {
		next := fakeNow.Load().Add(d)
		fakeNow.Store(&next)
	}
	grants := fixture.start(t)
	grants.Dial = nil
	grants.CAFile = caFile
	grants.CertFile = certFile
	grants.KeyFile = keyFile
	grants.Now = func() time.Time { return *fakeNow.Load() }
	t.Cleanup(func() { _ = grants.Close() })

	hashOf := func(c *tls.Certificate) string {
		if c == nil || len(c.Certificate) == 0 {
			return ""
		}
		sum := sha256.Sum256(c.Certificate[0])
		return base64.RawURLEncoding.EncodeToString(sum[:])
	}

	g1, err := grants.Resolve(context.Background(), "default", "demo")
	if err != nil {
		t.Fatal(err)
	}
	f1, err := cloneWithCert(context.Background(), g1.Client, g1.Token, "", time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := hashOf(f1.callerCert); got != x5tV1 {
		t.Fatalf("initial Clone callerCert = %q, want %q", got, x5tV1)
	}

	// 50 warm Resolve calls within the bounded cache window must NOT re-read or
	// reparse CertFile/KeyFile from disk on every request!
	parsesBeforeWarm := grants.certParseCount.Load()
	for range 50 {
		if _, rErr := grants.Resolve(context.Background(), "default", "demo"); rErr != nil {
			t.Fatal(rErr)
		}
	}
	if delta := grants.certParseCount.Load() - parsesBeforeWarm; delta > 1 {
		t.Fatalf("50 warm Resolve calls reparsed client keypair %d times, want <= 1", delta)
	}

	// A transient unreadable/corrupt write after cache expiry must keep the
	// existing live home connection rather than poisoning the cache or failing Resolve,
	// and must not hammer disk on subsequent warm calls within activeCertCacheTTL.
	if wErr := os.WriteFile(certFile, []byte("not-a-valid-pem"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	advanceClock(2 * time.Second)
	parsesBeforeCorrupt := grants.certParseCount.Load()
	var gCorrupt HomeGrant
	for range 50 {
		var rErr error
		gCorrupt, rErr = grants.Resolve(context.Background(), "default", "demo")
		if rErr != nil {
			t.Fatalf("Resolve during transient corrupt cert write failed: %v", rErr)
		}
	}
	if delta := grants.certParseCount.Load() - parsesBeforeCorrupt; delta != 1 {
		t.Fatalf("50 Resolve calls during corrupt cert write reparsed %d times, want 1", delta)
	}
	if gCorrupt.Client != g1.Client {
		t.Fatal("Resolve evicted healthy home connection during transient corrupt cert write")
	}

	// Rotate client leaf to v2 while cache.refreshAt is still ~45m in the future!
	// Advancing past activeCertCacheTTL, CallerGrants.Resolve MUST revalidate the
	// cached home connection and dial a fresh connection presenting v2!
	x5tV2 := writeClientLeaf(61)
	advanceClock(2 * time.Second)
	g2, err := grants.Resolve(context.Background(), "default", "demo")
	if err != nil {
		t.Fatal(err)
	}
	f2, err := cloneWithCert(context.Background(), g2.Client, g2.Token, "", time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := hashOf(f2.callerCert); got != x5tV2 {
		t.Fatalf("post-rotation Resolve still used stale connection leaf %q, want %q", got, x5tV2)
	}
}

type badCertGRPCFibersServer struct {
	grantv1.UnimplementedFibersServer
	mu       sync.Mutex
	nextResp *grantv1.CloneResponse
	releases []string
}

func (s *badCertGRPCFibersServer) Clone(context.Context, *grantv1.CloneRequest) (*grantv1.CloneResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextResp, nil
}

func (s *badCertGRPCFibersServer) Release(_ context.Context, req *grantv1.ReleaseRequest) (*emptypb.Empty, error) {
	s.mu.Lock()
	s.releases = append(s.releases, req.GetFiberId())
	s.mu.Unlock()
	return &emptypb.Empty{}, nil
}

func TestCloneInterceptorRejectsInvalidServerCertAndReleasesOnce(t *testing.T) {
	dir := t.TempDir()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caFile := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     []string{"fiberd-demo.default.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	srvCert := tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}

	clientKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, _ := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
	keyPKCS8, _ := x509.MarshalPKCS8PrivateKey(clientKey)
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8}), 0o600)

	validID, _ := handoff.Derive(bytes.Repeat([]byte{9}, 32), "grant-ok")
	otherID, _ := handoff.Derive(bytes.Repeat([]byte{10}, 32), "grant-other")

	badSvc := &badCertGRPCFibersServer{}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})))
	grantv1.RegisterFibersServer(gs, badSvc)
	grpcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(grpcLn) }()
	t.Cleanup(gs.Stop)

	grants := &CallerGrants{CAFile: caFile, CertFile: certFile, KeyFile: keyFile}
	t.Cleanup(func() { _ = grants.Close() })
	grants.mu.Lock()
	conn, err := grants.connect(context.Background(), homeAddress{
		address:    grpcLn.Addr().String(),
		serverName: "fiberd-demo.default.svc",
	})
	grants.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		resp *grantv1.CloneResponse
	}{
		{
			name: "malformed_der",
			resp: &grantv1.CloneResponse{
				FiberId:         "grant-1/1/101",
				Endpoint:        "tcp://127.0.0.1:8485",
				RoutingKey:      "rkbad00000000000000000001",
				ServerKeySha256: validID.KeySHA256,
				ServerCert:      []byte("not-valid-x509-der"),
				Kind:            grantv1.CloneKind_CREATE,
				Fence:           &grantv1.Fence{GrantUid: "grant-1", Epoch: 1, Seq: 1},
			},
		},
		{
			name: "mismatched_spki_pin",
			resp: &grantv1.CloneResponse{
				FiberId:         "grant-1/1/102",
				Endpoint:        "tcp://127.0.0.1:8485",
				RoutingKey:      "rkbad00000000000000000002",
				ServerKeySha256: otherID.KeySHA256,
				ServerCert:      validID.Cert,
				Kind:            grantv1.CloneKind_CREATE,
				Fence:           &grantv1.Fence{GrantUid: "grant-1", Epoch: 1, Seq: 2},
			},
		},
		{
			name: "missing_server_cert",
			resp: &grantv1.CloneResponse{
				FiberId:         "grant-1/1/103",
				Endpoint:        "tcp://127.0.0.1:8485",
				RoutingKey:      "rkbad00000000000000000003",
				ServerKeySha256: validID.KeySHA256,
				Kind:            grantv1.CloneKind_CREATE,
				Fence:           &grantv1.Fence{GrantUid: "grant-1", Epoch: 1, Seq: 3},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			badSvc.mu.Lock()
			badSvc.nextResp = tc.resp
			badSvc.releases = nil
			badSvc.mu.Unlock()

			_, err := cloneWithCert(context.Background(), conn, "tok", "", time.Second, nil)
			if err == nil {
				t.Fatalf("expected Clone error for %s, got nil", tc.name)
			}
			badSvc.mu.Lock()
			gotReleases := append([]string(nil), badSvc.releases...)
			badSvc.mu.Unlock()
			if len(gotReleases) != 1 || gotReleases[0] != tc.resp.GetFiberId() {
				t.Fatalf("Release calls for %s = %v, want [%q]", tc.name, gotReleases, tc.resp.GetFiberId())
			}
		})
	}

	t.Run("attach_skips_eager_release_until_active_seats_drain", func(t *testing.T) {
		router, _, revision := routerFixture(t, project.ExecutionReuse)
		router.AcquireTimeout = 150 * time.Millisecond
		cc := int64(2)
		target := 2.0
		key := revision.Namespace + "/" + revision.Revision
		router.mu.Lock()
		cfgRoute := router.revisions[key]
		cfgRoute.ContainerConcurrency = &cc
		cfgRoute.TargetConcurrency = &target
		router.revisions[key] = cfgRoute
		router.mu.Unlock()
		router.homes = testHomeResolver{client: conn}

		badSvc.mu.Lock()
		badSvc.releases = nil
		badSvc.nextResp = &grantv1.CloneResponse{
			FiberId:         "grant-1/1/200",
			Endpoint:        "tcp://127.0.0.1:8485",
			RoutingKey:      "rkshd00000000000000000200",
			ServerKeySha256: validID.KeySHA256,
			ServerCert:      validID.Cert,
			Kind:            grantv1.CloneKind_CREATE,
			Fence:           &grantv1.Fence{GrantUid: "grant-1", Epoch: 1, Seq: 10},
		}
		badSvc.mu.Unlock()

		lease1, fail1 := router.BeginUpgradeAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/active")
		if fail1 != nil {
			t.Fatalf("lease1 BeginUpgradeAcquisition failed: %+v", fail1)
		}
		defer lease1.Finish(http.StatusOK, LeaseOK)

		// Second concurrent request triggers Clone(ATTACH) on the shared reuse slot;
		// when server_cert validation fails on ATTACH, the interceptor must NOT
		// eagerly Release the Fiber while lease1 is still proxying!
		badSvc.mu.Lock()
		badSvc.nextResp = &grantv1.CloneResponse{
			FiberId:         "grant-1/1/200",
			Endpoint:        "tcp://127.0.0.1:8485",
			RoutingKey:      "rkshd00000000000000000200",
			ServerKeySha256: validID.KeySHA256,
			ServerCert:      []byte("corrupt-attach-der"),
			Kind:            grantv1.CloneKind_ATTACH,
			Fence:           &grantv1.Fence{GrantUid: "grant-1", Epoch: 1, Seq: 10},
		}
		badSvc.mu.Unlock()

		_, fail2 := router.BeginUpgradeAcquisition(context.Background(), revision.Namespace, revision.Revision, http.MethodGet, "/second")
		if fail2 == nil {
			t.Fatal("expected lease2 BeginUpgradeAcquisition to fail on invalid ATTACH server_cert")
		}

		badSvc.mu.Lock()
		releasesWhileBusy := append([]string(nil), badSvc.releases...)
		badSvc.mu.Unlock()
		if len(releasesWhileBusy) != 0 {
			t.Fatalf("interceptor eagerly released shared Fiber while lease1 still active: %v", releasesWhileBusy)
		}

		// Once lease1 finishes and active seats hit zero, the dead slot releases the Fiber.
		lease1.Finish(http.StatusOK, LeaseOK)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			badSvc.mu.Lock()
			got := append([]string(nil), badSvc.releases...)
			badSvc.mu.Unlock()
			if len(got) == 1 && got[0] == "grant-1/1/200" {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		badSvc.mu.Lock()
		gotFinal := append([]string(nil), badSvc.releases...)
		badSvc.mu.Unlock()
		t.Fatalf("Release calls after lease1 drained = %v, want [\"grant-1/1/200\"]", gotFinal)
	})
}
