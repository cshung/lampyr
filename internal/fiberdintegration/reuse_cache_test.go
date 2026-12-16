// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package fiberdintegration

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	consumer "github.com/Azure/fiberd/sdk/go/client"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"github.com/prometheus/client_golang/prometheus/testutil"
	otelcodes "go.opentelemetry.io/otel/codes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type countingCloneHome struct {
	FiberClient
	clones atomic.Int32
}

func (home *countingCloneHome) Clone(ctx context.Context, token, session string, deadline time.Duration, payload []byte) (consumer.Fiber, error) {
	home.clones.Add(1)
	return home.FiberClient.Clone(ctx, token, session, deadline, payload)
}

type watchedCountingHome struct {
	*countingCloneHome
	mu            sync.RWMutex
	status        consumer.Status
	live          bool
	withholdWatch bool
}

type blockingEnsureWatchHome struct {
	*countingCloneHome
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (home *blockingEnsureWatchHome) EnsureWatch() {
	home.once.Do(func() { close(home.entered) })
	<-home.release
}

func (w *watchedCountingHome) WatchSnapshot(string) (consumer.Status, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.status, w.live
}

func (w *watchedCountingHome) Clone(ctx context.Context, token, session string, deadline time.Duration, payload []byte) (consumer.Fiber, error) {
	fiber, err := w.countingCloneHome.Clone(ctx, token, session, deadline, payload)
	if err != nil {
		return fiber, err
	}
	w.mu.Lock()
	if !w.withholdWatch {
		if w.status.Latest.Epoch == 0 {
			w.status.Latest.Epoch = 1
		}
		w.status.Latest.Seq++
		w.status.Running++
		w.live = true
	}
	epoch := max(w.status.Latest.Epoch, 1)
	seq := max(w.status.Latest.Seq, 1)
	w.mu.Unlock()
	fiber.Fence = consumer.Fence{GrantUID: "grant-1", Epoch: epoch, Seq: seq}
	return fiber, nil
}

type strictStreamBody struct {
	reader io.Reader
	closed atomic.Bool
}

func (b *strictStreamBody) Read(p []byte) (int, error) {
	if b.closed.Load() {
		return 0, errors.New("read from closed request body")
	}
	return b.reader.Read(p)
}

func (b *strictStreamBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestCachedReuseSlotSkipsPerRequestCloneAndRecoversOnFailure(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	watched := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}

	forgets := new(atomic.Int32)
	router.homes = forgetfulHomes{
		testHomeResolver: testHomeResolver{client: watched},
		forgets:          forgets,
	}

	for i := 1; i <= 5; i++ {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/warm", revision))
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d returned %d: %s", i, rec.Code, rec.Body.String())
		}
		wantKind := consumer.Create.String()
		if i > 1 {
			wantKind = consumer.Attach.String()
		}
		if got := rec.Header().Get("X-Fiberd-Clone"); got != wantKind {
			t.Fatalf("request %d X-Fiberd-Clone = %q, want %q", i, got, wantKind)
		}
	}
	if got := watched.clones.Load(); got != 1 {
		t.Fatalf("warm cached reuse made %d Clone RPCs across 5 requests, want 1", got)
	}

	// Simulate an upstream connection loss while session still points at the
	// dead endpoint: ServeHTTP refuses blind redial, runs Clone synchronously,
	// and surfaces 502 when the session endpoint itself is unreachable.
	client.mu.Lock()
	var closedSrv *httptest.Server
	for _, srv := range client.servers {
		closedSrv = srv
		break
	}
	client.mu.Unlock()
	if closedSrv == nil {
		t.Fatal("expected running test server for reuse slot")
	}
	closedSrv.Close()

	failRec := httptest.NewRecorder()
	router.ServeHTTP(failRec, revisionRequest(http.MethodGet, "/broken", revision))
	if failRec.Code != http.StatusBadGateway {
		t.Fatalf("broken endpoint returned %d, want 502", failRec.Code)
	}
	if got := watched.clones.Load(); got != 2 {
		t.Fatalf("broken cached endpoint Clone RPCs = %d, want 2 (reverify)", got)
	}

	// Point session at a live replacement server and confirm recovery.
	replacementSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "recovered")
	}))
	t.Cleanup(replacementSrv.Close)
	client.mu.Lock()
	for k, f := range client.sessions {
		f.Endpoint = "tcp://" + replacementSrv.Listener.Addr().String()
		client.sessions[k] = f
	}
	client.mu.Unlock()

	okRec := httptest.NewRecorder()
	router.ServeHTTP(okRec, revisionRequest(http.MethodGet, "/recovered", revision))
	if okRec.Code != http.StatusOK {
		t.Fatalf("recovered request returned %d: %s", okRec.Code, okRec.Body.String())
	}
	if got := watched.clones.Load(); got != 3 {
		t.Fatalf("Clone RPCs after recovery = %d, want 3", got)
	}
}

func TestRevisionUIDReplacementRejectsAcquisitionPausedBeforePoolLookup(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	key := revision.Namespace + "/" + revision.Revision
	revision.UID = "old-revision-uid"
	router.applyRevisions(map[string]RevisionRoute{key: revision})

	entered := make(chan struct{})
	release := make(chan struct{})
	home := &blockingEnsureWatchHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		entered:           entered,
		release:           release,
	}
	router.homes = &switchableResolver{
		current: HomeGrant{
			UID:       "old-grant-uid",
			Token:     "old-token",
			MaxFibers: 1,
			Client:    home,
		},
	}

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/", revision))
		done <- rec
	}()
	<-entered

	replacement := revision
	replacement.UID = "new-revision-uid"
	router.applyRevisions(map[string]RevisionRoute{key: replacement})
	close(release)

	rec := <-done
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("stale acquisition status = %d, want 503", rec.Code)
	}
	router.mu.RLock()
	pool := router.pools[key]
	router.mu.RUnlock()
	if pool != nil {
		t.Fatalf("stale acquisition created replacement pool: %+v", pool)
	}
	if got := home.clones.Load(); got != 0 {
		t.Fatalf("stale acquisition cloned %d Fibers, want 0", got)
	}
}

func TestCachedReuseWithheldWatchNeverReachesRecycledPortOfDifferentSession(t *testing.T) {
	for _, protoMajor := range []int{1, 2} {
		name := "http1"
		if protoMajor == 2 {
			name = "h2c"
		}
		t.Run(name, func(t *testing.T) {
			router, client, revision := routerFixture(t, project.ExecutionReuse)
			router.CacheReuseEndpoints = true
			watched := &watchedCountingHome{
				countingCloneHome: &countingCloneHome{FiberClient: client},
				status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
				live:              true,
			}
			router.homes = testHomeResolver{client: watched}

			newServer := func(ln net.Listener, handler http.Handler) *httptest.Server {
				protos := new(http.Protocols)
				protos.SetHTTP1(true)
				protos.SetUnencryptedHTTP2(true)
				srv := &httptest.Server{
					Listener: ln,
					Config: &http.Server{
						Handler:   handler,
						Protocols: protos,
					},
				}
				srv.Start()
				return srv
			}

			origLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			origSrv := newServer(origLn, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, "orig")
			}))
			recycledAddr := origSrv.Listener.Addr().String()

			// Pre-populate session-1 on origSrv.
			initReq := revisionRequest(http.MethodGet, "/init", revision)
			initReq.ProtoMajor = protoMajor
			client.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, "unused")
			})
			rec1 := httptest.NewRecorder()
			router.ServeHTTP(rec1, initReq)
			if rec1.Code != http.StatusOK {
				t.Fatalf("initial request returned %d: %s", rec1.Code, rec1.Body.String())
			}
			// Point session at origSrv and warm its keep-alive connection.
			client.mu.Lock()
			for k, f := range client.sessions {
				f.Endpoint = "tcp://" + recycledAddr
				client.sessions[k] = f
			}
			client.mu.Unlock()
			watched.mu.Lock()
			watched.status.Latest.Seq = 2 // invalidate once so origSrv gets cloned & pooled
			watched.status.Running = 1
			watched.mu.Unlock()
			warmOrigReq := revisionRequest(http.MethodGet, "/warm-orig", revision)
			warmOrigReq.ProtoMajor = protoMajor
			warmOrigRec := httptest.NewRecorder()
			router.ServeHTTP(warmOrigRec, warmOrigReq)
			if warmOrigRec.Code != http.StatusOK {
				t.Fatalf("warm orig returned %d: %s", warmOrigRec.Code, warmOrigRec.Body.String())
			}

			// Session 1 exits, closing its listener and existing sockets.
			origSrv.Close()

			// Another Fiber ("wrong-fiber-999") binds the exact same IP:port
			// AND already has an active pooled connection inside the router's
			// transport before Watch delivers any departure update.
			var wrongHits atomic.Int32
			wrongLn, err := net.Listen("tcp", recycledAddr)
			if err != nil {
				t.Fatalf("bind recycled address %s: %v", recycledAddr, err)
			}
			wrongSrv := newServer(wrongLn, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				wrongHits.Add(1)
				fmt.Fprint(w, "WRONG-FIBER")
			}))
			t.Cleanup(wrongSrv.Close)

			activeTransport := router.transport
			if protoMajor == 2 {
				activeTransport = router.h2cTransport
			}
			seedCtx := context.WithValue(context.Background(), fiberPoolIDKey{}, "wrong-fiber-999")
			seedReq, err := http.NewRequestWithContext(seedCtx, http.MethodGet, "http://"+recycledAddr+"/seed", nil)
			if err != nil {
				t.Fatal(err)
			}
			seedResp, err := activeTransport.RoundTrip(seedReq)
			if err != nil {
				t.Fatalf("seed pooled connection to wrong fiber: %v", err)
			}
			_, _ = io.Copy(io.Discard, seedResp.Body)
			_ = seedResp.Body.Close()
			if wrongHits.Load() != 1 {
				t.Fatalf("expected 1 seed hit on wrong fiber, got %d", wrongHits.Load())
			}
			wrongHits.Store(0)

			// Session 1's resumed/recreated Fiber lives on a new port while
			// Watch remains frozen.
			rightLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			rightSrv := newServer(rightLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, readErr := io.ReadAll(r.Body)
				if readErr != nil {
					http.Error(w, readErr.Error(), http.StatusInternalServerError)
					return
				}
				fmt.Fprintf(w, "RIGHT:%s", string(body))
			}))
			t.Cleanup(rightSrv.Close)

			watched.mu.Lock()
			watched.withholdWatch = true
			watched.mu.Unlock()

			client.mu.Lock()
			for k, f := range client.sessions {
				f.ID = "reborn-fiber-1"
				f.Endpoint = "tcp://" + rightSrv.Listener.Addr().String()
				client.sessions[k] = f
			}
			client.mu.Unlock()

			time.Sleep(20 * time.Millisecond)

			postReq := revisionRequest(http.MethodPost, "/check", revision)
			postReq.ProtoMajor = protoMajor
			postReq.ContentLength = -1
			postReq.Body = &strictStreamBody{
				reader: iotest.OneByteReader(strings.NewReader("secret-payload")),
			}
			rec2 := httptest.NewRecorder()
			router.ServeHTTP(rec2, postReq)
			if rec2.Code != http.StatusOK {
				t.Fatalf("POST after port recycle returned %d: %s", rec2.Code, rec2.Body.String())
			}
			if rec2.Body.String() != "RIGHT:secret-payload" {
				t.Fatalf("response body = %q, want %q", rec2.Body.String(), "RIGHT:secret-payload")
			}
			if hits := wrongHits.Load(); hits != 0 {
				t.Fatalf("recycled port belonging to different session received %d requests, want 0", hits)
			}
		})
	}
}

func TestCachedReuseRemainsActiveAfterEpochRestartResetsSequence(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	watched := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1, Seq: 49}, Running: 49},
		live:              true,
	}
	router.homes = testHomeResolver{client: watched}

	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, revisionRequest(http.MethodGet, "/epoch1", revision))
	if rec1.Code != http.StatusOK {
		t.Fatal(rec1.Code)
	}
	// Epoch 1 reached Seq=50. Now simulate fiberd restarting into Epoch 2 with
	// low sequence numbers starting from 0.
	watched.mu.Lock()
	watched.status = consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 2, Seq: 0}, Running: 0}
	watched.mu.Unlock()

	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, revisionRequest(http.MethodGet, "/epoch2-first", revision))
	if rec2.Code != http.StatusOK {
		t.Fatal(rec2.Code)
	}
	clonesAfterRestart := watched.clones.Load()

	// Subsequent request in Epoch 2 must hit the cache immediately without
	// waiting for Seq to climb back to 50.
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, revisionRequest(http.MethodGet, "/epoch2-cached", revision))
	if rec3.Code != http.StatusOK {
		t.Fatal(rec3.Code)
	}
	if got := watched.clones.Load(); got != clonesAfterRestart {
		t.Fatalf("Epoch 2 cached request issued Clone (clones=%d, want %d)", got, clonesAfterRestart)
	}
}

type transientErrorOnceHome struct {
	*watchedCountingHome
	mu            sync.Mutex
	nextErr       error
	onErr         func()
	delay         time.Duration
	forceCreateID string
}

func (h *transientErrorOnceHome) Clone(ctx context.Context, token, session string, deadline time.Duration, payload []byte) (consumer.Fiber, error) {
	h.mu.Lock()
	err := h.nextErr
	onErr := h.onErr
	h.nextErr = nil
	h.onErr = nil
	delay := h.delay
	forceID := h.forceCreateID
	h.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if err != nil {
		h.clones.Add(1)
		if onErr != nil {
			onErr()
		}
		return consumer.Fiber{}, err
	}
	fiber, cloneErr := h.watchedCountingHome.Clone(ctx, token, session, deadline, payload)
	if cloneErr == nil && forceID != "" {
		fiber.ID = forceID
		fiber.Kind = consumer.Create
	}
	return fiber, cloneErr
}

func histogramSampleCount(t *testing.T, ns, rev, kind string) (uint64, float64) {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, fam := range families {
		if fam.GetName() != "lampyr_router_fiber_acquire_seconds" {
			continue
		}
		for _, m := range fam.GetMetric() {
			var gotNS, gotRev, gotKind string
			for _, lp := range m.GetLabel() {
				switch lp.GetName() {
				case "namespace":
					gotNS = lp.GetValue()
				case "revision":
					gotRev = lp.GetValue()
				case "kind":
					gotKind = lp.GetValue()
				}
			}
			if gotNS == ns && gotRev == rev && gotKind == kind {
				return m.GetHistogram().GetSampleCount(), m.GetHistogram().GetSampleSum()
			}
		}
	}
	return 0, 0
}

func TestCachedReuseReverificationRetriesTransientBackpressure(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 3 * time.Second
	flaky := &transientErrorOnceHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: client},
			status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
	}
	router.homes = testHomeResolver{client: flaky}

	// 1. Prime warm slot and its HTTP/1.1 keep-alive connection.
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, revisionRequest(http.MethodGet, "/init", revision))
	if rec1.Code != http.StatusOK {
		t.Fatal(rec1.Code)
	}

	// Close keep-alive server and point session at a live replacement while
	// injecting one transient restores-busy refusal into reverification.
	client.mu.Lock()
	for _, srv := range client.servers {
		srv.Close()
	}
	replacement := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "retried-ok")
	}))
	t.Cleanup(replacement.Close)
	for k, f := range client.sessions {
		f.Endpoint = "tcp://" + replacement.Listener.Addr().String()
		client.sessions[k] = f
	}
	client.mu.Unlock()
	time.Sleep(20 * time.Millisecond)

	beforeRetries := testutil.ToFloat64(cloneRetriesTotal.WithLabelValues(revision.Namespace, revision.Revision, retryRestoresBusy))
	flaky.mu.Lock()
	flaky.nextErr = &consumer.Deferred{Reason: "restores-busy: 1 restores running"}
	flaky.mu.Unlock()

	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, revisionRequest(http.MethodGet, "/reverify-http", revision))
	if rec2.Code != http.StatusOK {
		t.Fatalf("HTTP reverification failed on transient restores-busy: %d %s", rec2.Code, rec2.Body.String())
	}
	afterRetries := testutil.ToFloat64(cloneRetriesTotal.WithLabelValues(revision.Namespace, revision.Revision, retryRestoresBusy))
	if afterRetries <= beforeRetries {
		t.Fatalf("cloneRetriesTotal did not increment during reverification: %v -> %v", beforeRetries, afterRetries)
	}

	// 2. Also verify Upgrade requests retry transient backpressure during reverification.
	flaky.mu.Lock()
	flaky.nextErr = &consumer.Deferred{Reason: "restores-busy: 1 restores running"}
	flaky.mu.Unlock()

	upgReq := revisionRequest(http.MethodGet, "/reverify-upgrade", revision)
	upgReq.Header.Set("Connection", "Upgrade")
	upgReq.Header.Set("Upgrade", "websocket")
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, upgReq)
	if rec3.Code != http.StatusOK {
		t.Fatalf("Upgrade reverification failed on transient restores-busy: %d %s", rec3.Code, rec3.Body.String())
	}
}

type refCountedHome struct {
	*transientErrorOnceHome
	holds    atomic.Int32
	drops    atomic.Int32
	releases atomic.Int32
}

func (h *refCountedHome) Hold() error {
	h.holds.Add(1)
	return nil
}

func (h *refCountedHome) Drop() {
	h.drops.Add(1)
}

func (h *refCountedHome) Release(ctx context.Context, id string, discard bool) error {
	h.releases.Add(1)
	return h.transientErrorOnceHome.Release(ctx, id, discard)
}

type switchableResolver struct {
	mu        sync.Mutex
	current   HomeGrant
	forgotten []string
}

func (s *switchableResolver) Resolve(context.Context, string, string) (HomeGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current, nil
}

func (s *switchableResolver) Forget(_, _, uid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgotten = append(s.forgotten, uid)
}
func (s *switchableResolver) Retain(map[string]bool) {}
func (s *switchableResolver) Close() error           { return nil }

func TestCachedReuseReverificationSwitchesUnreachableHomeWithBalancedRefs(t *testing.T) {
	router, clientA, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 3 * time.Second

	clientB := &testFiberClient{
		sessions: map[string]consumer.Fiber{},
		servers:  map[string]*httptest.Server{},
	}
	t.Cleanup(func() {
		clientB.mu.Lock()
		defer clientB.mu.Unlock()
		for _, srv := range clientB.servers {
			srv.Close()
		}
	})
	clientB.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "from-home-b")
	})

	homeA := &refCountedHome{
		transientErrorOnceHome: &transientErrorOnceHome{
			watchedCountingHome: &watchedCountingHome{
				countingCloneHome: &countingCloneHome{FiberClient: clientA},
				status:            consumer.Status{GrantUID: "grant-a", Latest: consumer.Fence{Epoch: 1}},
				live:              true,
			},
		},
	}
	homeB := &refCountedHome{
		transientErrorOnceHome: &transientErrorOnceHome{
			watchedCountingHome: &watchedCountingHome{
				countingCloneHome: &countingCloneHome{FiberClient: clientB},
				status:            consumer.Status{GrantUID: "grant-b", Latest: consumer.Fence{Epoch: 1}},
				live:              true,
			},
		},
	}
	resolver := &switchableResolver{
		current: HomeGrant{UID: "grant-a", Token: "tok-a", MaxFibers: 2, Client: homeA},
	}
	router.homes = resolver

	// Prime slot on Home A.
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, revisionRequest(http.MethodGet, "/on-a", revision))
	if rec1.Code != http.StatusOK {
		t.Fatal(rec1.Code)
	}

	// Simulate Home A vanishing: close its Fiber server, fail its next Clone
	// as unsent, and update resolver to return Home B on retry.
	clientA.mu.Lock()
	for _, srv := range clientA.servers {
		srv.Close()
	}
	clientA.mu.Unlock()
	time.Sleep(20 * time.Millisecond)

	beforeUnreachable := testutil.ToFloat64(cloneRetriesTotal.WithLabelValues(revision.Namespace, revision.Revision, retryUnreachable))
	homeA.mu.Lock()
	homeA.nextErr = &notSent{err: errors.New("dial home-a: connection refused")}
	homeA.onErr = func() {
		resolver.mu.Lock()
		resolver.current = HomeGrant{UID: "grant-b", Token: "tok-b", MaxFibers: 2, Client: homeB}
		resolver.mu.Unlock()
	}
	homeA.mu.Unlock()

	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, revisionRequest(http.MethodGet, "/switched", revision))
	if rec2.Code != http.StatusOK || rec2.Body.String() != "from-home-b" {
		t.Fatalf("switched reverification = %d %q, want 200 from-home-b", rec2.Code, rec2.Body.String())
	}
	afterUnreachable := testutil.ToFloat64(cloneRetriesTotal.WithLabelValues(revision.Namespace, revision.Revision, retryUnreachable))
	if afterUnreachable <= beforeUnreachable {
		t.Fatalf("expected unreachable retry during reverification, got %v -> %v", beforeUnreachable, afterUnreachable)
	}

	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
	if homeA.releases.Load() != 1 {
		t.Fatalf("Home A releases = %d, want 1", homeA.releases.Load())
	}
	if homeA.holds.Load() != homeA.drops.Load() {
		t.Fatalf("Home A Hold/Drop mismatch: holds=%d drops=%d", homeA.holds.Load(), homeA.drops.Load())
	}
	if homeB.holds.Load() != homeB.drops.Load() {
		t.Fatalf("Home B Hold/Drop mismatch: holds=%d drops=%d", homeB.holds.Load(), homeB.drops.Load())
	}
}

func TestCachedReuseReverificationRecordsActualAcquireMetricsAndTracing(t *testing.T) {
	spans := recordSpans(t)
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	flaky := &transientErrorOnceHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: client},
			status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
	}
	router.homes = testHomeResolver{client: flaky}

	// Prime slot (CREATE) + 1 warm cached hit (ATTACH).
	for range 2 {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/prime", revision))
		if rec.Code != http.StatusOK {
			t.Fatal(rec.Code)
		}
	}
	attachBefore, _ := histogramSampleCount(t, revision.Namespace, revision.Revision, consumer.Attach.String())
	createBefore, createSumBefore := histogramSampleCount(t, revision.Namespace, revision.Revision, consumer.Create.String())

	// Close keep-alive server so the next request triggers reverification,
	// returning CREATE with a new Fiber ID.
	client.mu.Lock()
	for _, srv := range client.servers {
		srv.Close()
	}
	replacement := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "reborn")
	}))
	t.Cleanup(replacement.Close)
	for k, f := range client.sessions {
		f.Endpoint = "tcp://" + replacement.Listener.Addr().String()
		client.sessions[k] = f
	}
	client.mu.Unlock()
	time.Sleep(20 * time.Millisecond)

	flaky.mu.Lock()
	flaky.delay = 25 * time.Millisecond
	flaky.forceCreateID = "recreated-fiber-99"
	flaky.mu.Unlock()

	spans.Reset()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/reborn", revision))
	if rec.Code != http.StatusOK {
		t.Fatalf("reborn request returned %d: %s", rec.Code, rec.Body.String())
	}
	if got, _ := histogramSampleCount(t, revision.Namespace, revision.Revision, consumer.Attach.String()); got != attachBefore {
		t.Fatalf("ATTACH acquire count incremented from %d to %d when reverification returned CREATE", attachBefore, got)
	}
	gotCreate, createSumAfter := histogramSampleCount(t, revision.Namespace, revision.Revision, consumer.Create.String())
	if gotCreate != createBefore+1 {
		t.Fatalf("CREATE acquire count = %d, want %d", gotCreate, createBefore+1)
	}
	if createSumAfter-createSumBefore < 0.020 {
		t.Fatalf("CREATE acquire duration delta = %fs, want >= 0.020s", createSumAfter-createSumBefore)
	}
	acqSpan := waitForSpan(t, spans, "lampyr.fiber.acquire")
	var spanID, spanKind string
	for _, attr := range acqSpan.Attributes() {
		switch string(attr.Key) {
		case "lampyr.fiber.id":
			spanID = attr.Value.AsString()
		case "lampyr.fiber.kind":
			spanKind = attr.Value.AsString()
		}
	}
	if spanID != "recreated-fiber-99" || spanKind != consumer.Create.String() {
		t.Fatalf("acquire span attributes id=%q kind=%q, want recreated-fiber-99 / %s", spanID, spanKind, consumer.Create.String())
	}

	// Now force a fatal reverification failure and verify error metric + span.
	replacement.Close()
	time.Sleep(20 * time.Millisecond)
	errorBefore, _ := histogramSampleCount(t, revision.Namespace, revision.Revision, "error")
	flaky.mu.Lock()
	flaky.delay = 0
	flaky.forceCreateID = ""
	flaky.nextErr = errors.New("grant revoked")
	flaky.mu.Unlock()

	spans.Reset()
	errRec := httptest.NewRecorder()
	router.ServeHTTP(errRec, revisionRequest(http.MethodGet, "/fail", revision))
	if errRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed reverification returned %d, want 503", errRec.Code)
	}
	if got, _ := histogramSampleCount(t, revision.Namespace, revision.Revision, consumer.Attach.String()); got != attachBefore {
		t.Fatalf("ATTACH acquire count incremented on failed reverification: %d -> %d", attachBefore, got)
	}
	if got, _ := histogramSampleCount(t, revision.Namespace, revision.Revision, "error"); got != errorBefore+1 {
		t.Fatalf("error acquire count = %d, want %d", got, errorBefore+1)
	}
	errSpan := waitForSpan(t, spans, "lampyr.fiber.acquire")
	if errSpan.Status().Code != otelcodes.Error {
		t.Fatalf("failed reverification span status = %v, want Error", errSpan.Status().Code)
	}
}

func TestCachedReuseDetectsExitPlusBirthPortReuseViaDepartureInvariant(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	policy, err := (project.Manifest{Execution: &revision.Execution}).EffectiveExecution()
	if err != nil {
		t.Fatal(err)
	}
	watched := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	router.homes = testHomeResolver{client: watched}

	_, f1, err := router.acquire(context.Background(), context.Background(), revision.Namespace, revision.Revision, policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	f1(LeaseOK)

	_, f2, err := router.acquire(context.Background(), context.Background(), revision.Namespace, revision.Revision, policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	f2(LeaseOK)
	if got := watched.clones.Load(); got != 1 {
		t.Fatalf("clones = %d, want 1", got)
	}

	// Simulate Fiber 1 exiting while another Fiber spawns so Running stays 1
	// while Latest.Seq advances to 2 (departures: 0 -> 1).
	watched.mu.Lock()
	watched.status.Latest.Seq = 2
	watched.status.Running = 1
	watched.mu.Unlock()

	_, f3, err := router.acquire(context.Background(), context.Background(), revision.Namespace, revision.Revision, policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	f3(LeaseOK)
	if got := watched.clones.Load(); got != 2 {
		t.Fatalf("cached reuse failed to detect exit+birth departure increment: clones = %d, want 2", got)
	}
}

func TestDestroyedSlotWakesQueuedWaiterImmediately(t *testing.T) {
	router, _, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 3 * time.Second
	policy, err := (project.Manifest{Execution: &revision.Execution}).EffectiveExecution()
	if err != nil {
		t.Fatal(err)
	}

	_, f1, err1 := router.acquire(context.Background(), context.Background(), revision.Namespace, revision.Revision, policy, nil)
	_, f2, err2 := router.acquire(context.Background(), context.Background(), revision.Namespace, revision.Revision, policy, nil)
	if err1 != nil || err2 != nil {
		t.Fatalf("initial acquisitions failed: %v, %v", err1, err2)
	}
	defer f2(LeaseOK)

	woke := make(chan func(LeaseOutcome), 1)
	errs := make(chan error, 1)
	go func() {
		_, f3, err3 := router.acquire(context.Background(), context.Background(), revision.Namespace, revision.Revision, policy, nil)
		if err3 != nil {
			errs <- err3
			return
		}
		woke <- f3
	}()
	time.Sleep(25 * time.Millisecond)

	f1(LeaseDestroySlot)

	select {
	case err3 := <-errs:
		t.Fatalf("queued waiter failed when slot was destroyed: %v", err3)
	case f3 := <-woke:
		f3(LeaseOK)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("queued waiter was not woken when busy slot was destroyed")
	}
}

func TestReusePoolQueuesBoundedWaitersInsteadOfImmediateShed(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 3 * time.Second
	client.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(15 * time.Millisecond)
		fmt.Fprint(w, "ok")
	})

	const concurrency = 12
	var wg sync.WaitGroup
	failures := make(chan string, concurrency)
	for range concurrency {
		wg.Go(func() {
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, revisionRequest(http.MethodGet, "/burst", revision))
			if recorder.Code != http.StatusOK {
				failures <- fmt.Sprintf("%d %s", recorder.Code, recorder.Body.String())
			}
		})
	}
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Fatalf("queued reuse request failed: %s", f)
	}
	if sheds := testutil.ToFloat64(shedTotal.WithLabelValues(revision.Namespace, revision.Revision)); sheds != 0 {
		t.Fatalf("sheds = %v, want 0", sheds)
	}
	client.mu.Lock()
	created := client.next
	client.mu.Unlock()
	if created > 2 {
		t.Fatalf("created %d Fibers, want at most MaxFibers=2", created)
	}
}

func TestReusePoolRejectsOverflowWithoutChangingQueueOrLeakingHolds(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 10 * time.Second
	home := &refCountedHome{
		transientErrorOnceHome: &transientErrorOnceHome{
			watchedCountingHome: &watchedCountingHome{
				countingCloneHome: &countingCloneHome{FiberClient: client},
				status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
				live:              true,
			},
		},
	}
	router.homes = testHomeResolver{client: home}
	policy, err := (project.Manifest{Execution: &revision.Execution}).EffectiveExecution()
	if err != nil {
		t.Fatal(err)
	}
	var finishes []func(LeaseOutcome)
	for range 2 {
		_, finish, err := router.acquire(t.Context(), t.Context(), revision.Namespace, revision.Revision, policy, nil)
		if err != nil {
			t.Fatal(err)
		}
		finishes = append(finishes, finish)
	}
	pool := router.pools[revision.Namespace+"/"+revision.Revision]
	// Seed a full queue without making 1,024 scheduler-dependent callers.
	waiters := make([]*slotWaiter, 1024)
	for i := range waiters {
		waiters[i] = &slotWaiter{ch: make(chan *routerSlot, 1)}
	}
	pool.mu.Lock()
	pool.waiters = waiters
	pool.mu.Unlock()
	defer func() {
		pool.mu.Lock()
		pool.waiters = nil
		pool.mu.Unlock()
		for _, finish := range finishes {
			finish(LeaseDestroySlot)
		}
	}()
	beforeHolds, beforeDrops := home.holds.Load(), home.drops.Load()
	beforeClones := home.clones.Load()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	recorder := httptest.NewRecorder()
	go func() {
		defer close(done)
		router.ServeHTTP(recorder, revisionRequest(http.MethodGet, "/overflow", revision).WithContext(ctx))
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("overflow request joined the full queue instead of being shed")
	}
	if recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") != "1" {
		t.Fatalf("overflow = %d, Retry-After=%q", recorder.Code, recorder.Header().Get("Retry-After"))
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if len(pool.waiters) != len(waiters) {
		t.Fatalf("overflow changed queue length: %d", len(pool.waiters))
	}
	for i, waiter := range waiters {
		if pool.waiters[i] != waiter {
			t.Fatalf("overflow changed waiter %d", i)
		}
	}
	if home.holds.Load()-beforeHolds != 1 || home.drops.Load()-beforeDrops != 1 {
		t.Fatalf("overflow Hold/Drop deltas = %d/%d, want 1/1",
			home.holds.Load()-beforeHolds, home.drops.Load()-beforeDrops)
	}
	if home.clones.Load() != beforeClones {
		t.Fatal("overflow request reached the home")
	}
}

func TestReusePoolAcquiresQueuedCallersFIFO(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 10 * time.Second
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 1, Client: client},
	}
	policy, err := (project.Manifest{Execution: &revision.Execution}).EffectiveExecution()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, finish, err := router.acquire(ctx, ctx, revision.Namespace, revision.Revision, policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	var initial sync.Once
	defer initial.Do(func() { finish(LeaseOK) })
	pool := router.pools[revision.Namespace+"/"+revision.Revision]
	type result struct {
		index int
		err   error
	}
	acquired := make(chan result, 3)
	var callers sync.WaitGroup
	defer func() {
		cancel()
		callers.Wait()
	}()
	var release [3]chan struct{}
	for i := range release {
		release[i] = make(chan struct{})
		callers.Go(func() {
			_, finish, err := router.acquire(ctx, ctx, revision.Namespace, revision.Revision, policy, nil)
			acquired <- result{index: i, err: err}
			if err != nil {
				return
			}
			defer finish(LeaseOK)
			select {
			case <-release[i]:
			case <-ctx.Done():
			}
		})
		for deadline := time.Now().Add(time.Second); ; {
			pool.mu.Lock()
			queued := len(pool.waiters)
			pool.mu.Unlock()
			if queued == i+1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("caller %d did not register in the queue", i)
			}
			time.Sleep(time.Millisecond)
		}
	}
	initial.Do(func() { finish(LeaseOK) })
	for want := range release {
		select {
		case got := <-acquired:
			if got.err != nil || got.index != want {
				t.Fatalf("queued acquisition = %d, %v; want caller %d", got.index, got.err, want)
			}
			close(release[got.index])
		case <-time.After(time.Second):
			t.Fatalf("queued caller %d did not acquire the released slot", want)
		}
	}
}

func TestReturnHandedSlotCoversWaiterIdleAndClosedPool(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	pool := &routerPool{
		namespace: revision.Namespace,
		revision:  revision.Revision,
		idle:      time.Minute,
		limit:     2,
	}
	router.mu.Lock()
	router.pools[revision.Namespace+"/"+revision.Revision] = pool
	router.mu.Unlock()

	fiber, err := client.Clone(context.Background(), "token", "sess-1", time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	slot := &routerSlot{
		session: "sess-1",
		fiber:   clonedFiber{Fiber: fiber},
		client:  client,
		active:  1,
	}
	pool.slots = []*routerSlot{slot}
	pool.busy = 1

	// 1. With a waiter queued, the handed slot transfers directly to that waiter.
	waiter := &slotWaiter{ch: make(chan *routerSlot, 1), client: client}
	pool.waiters = []*slotWaiter{waiter}
	router.returnHandedSlot(pool, slot)
	select {
	case got := <-waiter.ch:
		if got != slot {
			t.Fatalf("waiter received %v, want slot", got)
		}
	default:
		t.Fatal("expected waiter to receive handed slot")
	}
	if slot.active != 1 || pool.busy != 1 {
		t.Fatalf("after waiter handoff slot.active=%d pool.busy=%d, want 1/1", slot.active, pool.busy)
	}

	// 2. With no waiters and an open pool, the slot returns to idle in pool.slots.
	router.returnHandedSlot(pool, slot)
	if slot.active != 0 || pool.busy != 0 || len(pool.slots) != 1 {
		t.Fatalf("after idle return slot.active=%d pool.busy=%d slots=%d, want 0/0/1", slot.active, pool.busy, len(pool.slots))
	}

	// 3. When the pool is closed, the slot is removed and its Fiber is released.
	slot.active = 1
	pool.busy = 1
	pool.closed = true
	router.returnHandedSlot(pool, slot)
	router.releases.Wait()
	if slot.active != 0 || pool.busy != 0 || len(pool.slots) != 0 {
		t.Fatalf("after closed return slot.active=%d pool.busy=%d slots=%d, want 0/0/0", slot.active, pool.busy, len(pool.slots))
	}
	client.mu.Lock()
	_, stillPresent := client.sessions["sess-1"]
	client.mu.Unlock()
	if stillPresent {
		t.Fatal("expected closed-pool handed slot to release its Fiber session")
	}
}

func TestCachedReuseEarlyUpstreamRejectionReleasesSlotWithoutWaitingForUnreadClientBody(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 100 * time.Millisecond
	client.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/upload" {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		fmt.Fprint(w, "ok")
	})
	watched := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 1, Client: watched},
	}

	routerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Knative-Serving-Namespace", revision.Namespace)
		r.Header.Set("Knative-Serving-Revision", revision.Revision)
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(routerSrv.Close)

	// 1. Prime the sole reuse slot (MaxFibers=1) and its upstream keep-alive conn.
	resp1, err := http.Get(routerSrv.URL + "/prime")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatal(resp1.StatusCode)
	}

	// 2. Open a raw TCP client that sends Expect: 100-continue with a 64 KiB
	// Content-Length and withholds the body after receiving 413.
	rawConn, err := net.DialTimeout("tcp", routerSrv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawConn.Close() })
	reqText := "POST /upload HTTP/1.1\r\n" +
		"Host: example.test\r\n" +
		"Expect: 100-continue\r\n" +
		"Content-Length: 65536\r\n\r\n"
	if _, err := rawConn.Write([]byte(reqText)); err != nil {
		t.Fatal(err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	earlyResp, err := http.ReadResponse(bufio.NewReader(rawConn), nil)
	if err != nil {
		t.Fatalf("read 413 response: %v", err)
	}
	_, _ = io.Copy(io.Discard, earlyResp.Body)
	_ = earlyResp.Body.Close()
	if earlyResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("early rejection status = %d, want 413", earlyResp.StatusCode)
	}

	// 3. While rawConn remains open without sending its 64 KiB body, the sole
	// reuse slot must already be free so a second request succeeds promptly.
	resp2, err := http.Get(routerSrv.URL + "/check")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second request while unread upload socket stayed open returned %d, want 200", resp2.StatusCode)
	}
}

func TestWatchWatermarksPrunedWhenSlotsSwitchHomesOrExpire(t *testing.T) {
	router, clientA, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true

	clientB := &testFiberClient{
		sessions: map[string]consumer.Fiber{},
		servers:  map[string]*httptest.Server{},
	}
	t.Cleanup(func() {
		clientB.mu.Lock()
		defer clientB.mu.Unlock()
		for _, srv := range clientB.servers {
			srv.Close()
		}
	})

	homeA := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: clientA},
		status:            consumer.Status{GrantUID: "grant-a", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	homeB := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: clientB},
		status:            consumer.Status{GrantUID: "grant-b", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	resolver := &switchableResolver{
		current: HomeGrant{UID: "grant-a", Token: "tok-a", MaxFibers: 1, Client: homeA},
	}
	router.homes = resolver

	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, revisionRequest(http.MethodGet, "/a", revision))
	if rec1.Code != http.StatusOK {
		t.Fatal(rec1.Code)
	}

	// Switch to Home B; retired Home A watermark must be pruned.
	resolver.mu.Lock()
	resolver.current = HomeGrant{UID: "grant-b", Token: "tok-b", MaxFibers: 1, Client: homeB}
	resolver.mu.Unlock()
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, revisionRequest(http.MethodGet, "/b-epoch1", revision))
	if rec2.Code != http.StatusOK {
		t.Fatal(rec2.Code)
	}

	// Bump Home B into Epoch 2; Epoch 1 watermark must be pruned.
	homeB.mu.Lock()
	homeB.status = consumer.Status{GrantUID: "grant-b", Latest: consumer.Fence{Epoch: 2, Seq: 0}, Running: 0}
	homeB.mu.Unlock()
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, revisionRequest(http.MethodGet, "/b-epoch2", revision))
	if rec3.Code != http.StatusOK {
		t.Fatal(rec3.Code)
	}

	router.mu.RLock()
	pool := router.pools[revision.Namespace+"/"+revision.Revision]
	router.mu.RUnlock()
	pool.mu.Lock()
	afterEpochBump := len(pool.minWatchSeq)
	_, hasHomeA := pool.minWatchSeq[watchSeqKey{client: homeA, grantUID: "grant-a", epoch: 1}]
	_, hasOldEpoch := pool.minWatchSeq[watchSeqKey{client: homeB, grantUID: "grant-b", epoch: 1}]
	pool.mu.Unlock()
	if hasHomeA || hasOldEpoch || afterEpochBump != 1 {
		t.Fatalf("minWatchSeq retained retired entries: len=%d hasHomeA=%v hasOldEpoch=%v", afterEpochBump, hasHomeA, hasOldEpoch)
	}

	// Expire idle slots; minWatchSeq must become completely empty.
	router.endPool(pool, false, time.Now().Add(time.Hour))
	pool.mu.Lock()
	afterExpiry := len(pool.minWatchSeq)
	pool.mu.Unlock()
	if afterExpiry != 0 {
		t.Fatalf("minWatchSeq len after idle expiry = %d, want 0", afterExpiry)
	}
}

type slowColdCloneHome struct {
	*watchedCountingHome
	slot1Entered chan struct{}
	coldGate     chan struct{}
	slot0Clones  atomic.Int32
}

func (h *slowColdCloneHome) Clone(ctx context.Context, token, session string, deadline time.Duration, payload []byte) (consumer.Fiber, error) {
	if strings.HasSuffix(session, "-2") {
		close(h.slot1Entered)
		select {
		case <-h.coldGate:
		case <-ctx.Done():
			return consumer.Fiber{}, ctx.Err()
		}
	} else {
		h.slot0Clones.Add(1)
	}
	return h.watchedCountingHome.Clone(ctx, token, session, deadline, payload)
}

func TestCachedReuseEntersFastPathWhileSiblingSlotsAreColdCloning(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	slowHome := &slowColdCloneHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: client},
			status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
		slot1Entered: make(chan struct{}),
		coldGate:     make(chan struct{}),
	}
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 2, Client: slowHome},
	}

	slot0Serving := make(chan struct{})
	releaseSlot0 := make(chan struct{})
	client.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold-slot0" {
			close(slot0Serving)
			<-releaseSlot0
		}
		fmt.Fprint(w, "ok")
	})

	var wg sync.WaitGroup
	wg.Go(func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/hold-slot0", revision))
	})
	<-slot0Serving

	// Start Request B while Slot 0 is deterministically held; wait until Slot 1
	// has entered Clone before releasing Slot 0.
	slot1Done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/cold-slot1", revision))
		slot1Done <- rec.Code
	}()
	<-slowHome.slot1Entered
	close(releaseSlot0)
	wg.Wait()

	// While Slot 1's cold Clone is still in flight, send 5 sequential requests
	// that reuse warm Slot 0; Slot 0 must stay on the cached fast path (1 Clone total).
	for i := range 5 {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, fmt.Sprintf("/warm-%d", i), revision))
		if rec.Code != http.StatusOK {
			t.Fatalf("warm request %d failed: %d", i, rec.Code)
		}
	}
	close(slowHome.coldGate)
	if code := <-slot1Done; code != http.StatusOK {
		t.Fatalf("slot 1 cold request returned %d", code)
	}
	if got := slowHome.slot0Clones.Load(); got != 1 {
		t.Fatalf("Slot 0 issued %d Clone RPCs while sibling Slot 1 was cold-cloning, want 1", got)
	}
}

type blockingAttachHome struct {
	*watchedCountingHome
	blockAttach       atomic.Bool
	reverifyCalls     atomic.Int32
	reverifyEntered   chan struct{}
	observedRemaining atomic.Int64
}

func (h *blockingAttachHome) Clone(ctx context.Context, token, session string, deadline time.Duration, payload []byte) (consumer.Fiber, error) {
	if h.blockAttach.Load() {
		if h.reverifyCalls.Add(1) == 1 {
			if dl, ok := ctx.Deadline(); ok {
				h.observedRemaining.Store(int64(time.Until(dl)))
			}
			close(h.reverifyEntered)
		}
		<-ctx.Done()
		return consumer.Fiber{}, ctx.Err()
	}
	return h.watchedCountingHome.Clone(ctx, token, session, deadline, payload)
}

func TestCachedReuseReverifySharesOriginalAcquireDeadline(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 350 * time.Millisecond
	home := &blockingAttachHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: client},
			status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
		reverifyEntered: make(chan struct{}),
	}
	resolver := &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 1, Client: home},
	}
	router.homes = resolver

	var idleOnlyAttempts atomic.Int32
	var delayIdleOnlyProbe atomic.Int64
	baseTransport := router.transport
	router.transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if idleOnly, _ := req.Context().Value(idleOnlyDialKey{}).(bool); idleOnly {
			idleOnlyAttempts.Add(1)
			if d := time.Duration(delayIdleOnlyProbe.Load()); d > 0 {
				time.Sleep(d)
				return nil, errCachedEndpointNeedsVerify
			}
		}
		return baseTransport.RoundTrip(req)
	})

	firstServing := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	unblockFirst := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	t.Cleanup(unblockFirst)

	client.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			// Force HTTP keep-alive close on reply so the handed-off slot hits reverify.
			w.Header().Set("Connection", "close")
			close(firstServing)
			<-releaseFirst
		}
		fmt.Fprint(w, "ok")
	})

	var wg sync.WaitGroup
	wg.Go(func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/hold", revision))
	})
	<-firstServing

	// Caller 2 enters the FIFO queue, spends ~140ms of its 350ms AcquireTimeout
	// waiting, then receives the cached slot whose keep-alive connection was
	// closed and falls through to reverify (which blocks until ctx deadline).
	home.blockAttach.Store(true)
	start := time.Now()
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/queued-reverify", revision))
		done <- rec.Code
	}()

	poolKey := revision.Namespace + "/" + revision.Revision
	waitQueuedDeadline := time.Now().Add(time.Second)
	for {
		router.mu.RLock()
		pool := router.pools[poolKey]
		router.mu.RUnlock()
		if pool != nil {
			pool.mu.Lock()
			n := len(pool.waiters)
			pool.mu.Unlock()
			if n == 1 {
				break
			}
		}
		if time.Now().After(waitQueuedDeadline) {
			unblockFirst()
			t.Fatal("timed out waiting for Caller 2 to enter FIFO waiter queue")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(140 * time.Millisecond)
	unblockFirst()
	wg.Wait()

	code := <-done
	select {
	case <-home.reverifyEntered:
	default:
		t.Fatalf("Caller 2 exited with %d before entering cached reverify Clone", code)
	}
	elapsed := time.Since(start)
	if code == http.StatusOK {
		t.Fatalf("expected queued reverify timeout failure, got 200")
	}
	if got := idleOnlyAttempts.Load(); got != 1 {
		t.Fatalf("expected Caller 2 to attempt cached idle-only transport once before Clone, got %d", got)
	}
	if got := home.reverifyCalls.Load(); got != 1 {
		t.Fatalf("expected Caller 2 to invoke reverify Clone once, got %d", got)
	}
	remaining := time.Duration(home.observedRemaining.Load())
	if remaining <= 0 || remaining > 240*time.Millisecond {
		t.Fatalf("reverify Clone observed remaining deadline %v, want (0, 240ms] after 140ms FIFO wait", remaining)
	}
	if elapsed > 580*time.Millisecond {
		t.Fatalf("reverify reset AcquireTimeout: total wait %v exceeded single AcquireTimeout (%v)", elapsed, router.AcquireTimeout)
	}

	// Re-verify the slot so it becomes cached again, then simulate an unqueued
	// cached GET whose idle keep-alive probe consumes the entire AcquireTimeout
	// before triggering reverification: neither Clone, Forget, nor Release must run.
	home.blockAttach.Store(false)
	recWarm := httptest.NewRecorder()
	router.ServeHTTP(recWarm, revisionRequest(http.MethodGet, "/rewarm", revision))
	if recWarm.Code != http.StatusOK {
		t.Fatalf("rewarm request returned %d", recWarm.Code)
	}

	home.blockAttach.Store(true)
	delayIdleOnlyProbe.Store(int64(router.AcquireTimeout + 20*time.Millisecond))
	recProbeExpired := httptest.NewRecorder()
	router.ServeHTTP(recProbeExpired, revisionRequest(http.MethodGet, "/probe-expired", revision))
	if recProbeExpired.Code == http.StatusOK {
		t.Fatal("expected failure when cached probe exhausted AcquireTimeout")
	}
	if got := home.reverifyCalls.Load(); got != 1 {
		t.Fatalf("expired cached probe should skip Clone RPC, reverifyCalls=%d want 1", got)
	}

	resolver.mu.Lock()
	forgotten := append([]string(nil), resolver.forgotten...)
	resolver.mu.Unlock()
	if len(forgotten) != 0 {
		t.Fatalf("home should not be forgotten when cached probe or queued reverify exhausts deadline: %v", forgotten)
	}

	delayIdleOnlyProbe.Store(0)
	home.blockAttach.Store(false)
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, revisionRequest(http.MethodGet, "/after-timeout", revision))
	if rec3.Code != http.StatusOK {
		t.Fatalf("subsequent request after reverify timeout returned %d", rec3.Code)
	}
	client.mu.Lock()
	released := append([]string(nil), client.released...)
	client.mu.Unlock()
	if len(released) != 0 {
		t.Fatalf("healthy reuse Fiber was destroyed after reverify timeout: released=%v", released)
	}
}

type discardTrackingHome struct {
	*watchedCountingHome
	mu             sync.Mutex
	parkedSessions map[string]bool
	discarded      []string
	discardTokens  []string
}

func (h *discardTrackingHome) Clone(ctx context.Context, token, session string, deadline time.Duration, payload []byte) (consumer.Fiber, error) {
	client := h.FiberClient.(*testFiberClient)
	client.mu.Lock()
	_, alreadyRunning := client.sessions[session]
	client.mu.Unlock()
	if alreadyRunning {
		h.clones.Add(1)
		fiber, err := client.Clone(ctx, token, session, deadline, payload)
		if err != nil {
			return fiber, err
		}
		h.watchedCountingHome.mu.RLock()
		st := h.watchedCountingHome.status
		h.watchedCountingHome.mu.RUnlock()
		fiber.Fence = consumer.Fence{GrantUID: "grant-1", Epoch: max(st.Latest.Epoch, 1), Seq: max(st.Latest.Seq, 1)}
		return fiber, nil
	}
	return h.watchedCountingHome.Clone(ctx, token, session, deadline, payload)
}

func (h *discardTrackingHome) Release(ctx context.Context, id string, discard bool) error {
	h.mu.Lock()
	client := h.FiberClient.(*testFiberClient)
	client.mu.Lock()
	for sess := range h.parkedSessions {
		if f, ok := client.sessions[sess]; ok && f.ID == id {
			client.mu.Unlock()
			h.mu.Unlock()
			return status.Error(codes.NotFound, "fiber parked")
		}
	}
	client.mu.Unlock()
	h.mu.Unlock()
	return h.watchedCountingHome.Release(ctx, id, discard)
}

func (h *discardTrackingHome) Discard(_ context.Context, token, session string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.discarded = append(h.discarded, session)
	h.discardTokens = append(h.discardTokens, token)
	if !h.parkedSessions[session] {
		return status.Error(codes.NotFound, "session not parked")
	}
	delete(h.parkedSessions, session)
	h.watchedCountingHome.mu.Lock()
	if h.watchedCountingHome.status.Parked > 0 {
		h.watchedCountingHome.status.Parked--
	}
	h.watchedCountingHome.mu.Unlock()
	return nil
}

func TestParkedSessionDisablesCacheUntilOrphanSweptViaDiscard(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true

	home := &discardTrackingHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: client},
			status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
		parkedSessions: map[string]bool{},
	}
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "fresh-token", MaxFibers: 2, Client: home},
	}

	// Spin up two concurrent reuse slots so Slot 0 and Slot 1 are both warm.
	slot0Ready := make(chan struct{})
	releaseSlot0 := make(chan struct{})
	client.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold0" {
			close(slot0Ready)
			<-releaseSlot0
		}
		fmt.Fprint(w, "ok")
	})
	var wg sync.WaitGroup
	wg.Go(func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/hold0", revision))
	})
	<-slot0Ready
	recB := httptest.NewRecorder()
	router.ServeHTTP(recB, revisionRequest(http.MethodGet, "/slot1", revision))
	if recB.Code != http.StatusOK {
		t.Fatalf("slot1 cold request = %d", recB.Code)
	}
	close(releaseSlot0)
	wg.Wait()

	// Warm request hits cached Slot 0 without calling Clone.
	beforeClones := home.clones.Load()
	recHit := httptest.NewRecorder()
	router.ServeHTTP(recHit, revisionRequest(http.MethodGet, "/cached-hit", revision))
	if recHit.Code != http.StatusOK {
		t.Fatalf("cached-hit = %d", recHit.Code)
	}
	if got := home.clones.Load(); got != beforeClones {
		t.Fatalf("warm cached hit issued Clone: got %d, want %d", got, beforeClones)
	}

	// Simulate fiberd parking Slot 1's session under memory pressure while Slot 0 stays running.
	pool := router.pools[revision.Namespace+"/"+revision.Revision]
	pool.mu.Lock()
	parkedSlot := pool.slots[1]
	parkedSession := parkedSlot.session
	// Backdate only Slot 1 so idle sweep reaps Slot 1 while keeping Slot 0 warm,
	// and mark Slot 1's saved token expired so router refreshes via resolveHeld.
	parkedSlot.lastUse = time.Now().Add(-time.Hour)
	parkedSlot.token = "expired-token"
	parkedSlot.expiresAt = time.Now().Add(-time.Minute)
	pool.slots[0].lastUse = time.Now()
	pool.mu.Unlock()

	home.mu.Lock()
	home.parkedSessions[parkedSession] = true
	home.mu.Unlock()
	home.watchedCountingHome.mu.Lock()
	home.watchedCountingHome.status = consumer.Status{
		GrantUID: "grant-1",
		Running:  1,
		Parked:   1,
		Latest:   consumer.Fence{GrantUID: "grant-1", Epoch: 1, Seq: 2},
	}
	home.watchedCountingHome.live = true
	home.watchedCountingHome.mu.Unlock()

	// With Parked > 0, even Slot 0 must bypass the cache and verify via Clone.
	beforeParkedReq := home.clones.Load()
	recParked := httptest.NewRecorder()
	router.ServeHTTP(recParked, revisionRequest(http.MethodGet, "/while-parked", revision))
	if recParked.Code != http.StatusOK {
		t.Fatalf("while-parked = %d", recParked.Code)
	}
	if got := home.clones.Load(); got != beforeParkedReq+1 {
		t.Fatalf("Parked > 0 failed to disable cache: clones=%d, want %d", got, beforeParkedReq+1)
	}

	// Sweep idle slots: Release on Slot 1 returns NotFound, so router must call
	// Discard with a refreshed token, clearing Parked back to 0.
	router.endPool(pool, false, time.Now())
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		home.mu.Lock()
		n := len(home.discarded)
		home.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	home.mu.Lock()
	discarded := append([]string(nil), home.discarded...)
	tokens := append([]string(nil), home.discardTokens...)
	home.mu.Unlock()
	if len(discarded) != 1 || discarded[0] != parkedSession {
		t.Fatalf("expected orphaned parked session %q to be discarded on NotFound Release, got %v", parkedSession, discarded)
	}
	if tokens[0] != "fresh-token" {
		t.Fatalf("Discard used token %q, want refreshed token %q", tokens[0], "fresh-token")
	}

	// With Parked back at 0, one Clone(ATTACH) re-baselines Slot 0's departure
	// count (from 0 to 1), and all subsequent requests hit the cache again.
	recRebaseline := httptest.NewRecorder()
	router.ServeHTTP(recRebaseline, revisionRequest(http.MethodGet, "/rebaseline", revision))
	if recRebaseline.Code != http.StatusOK {
		t.Fatalf("rebaseline = %d", recRebaseline.Code)
	}
	afterRebaseline := home.clones.Load()
	recRecovered := httptest.NewRecorder()
	router.ServeHTTP(recRecovered, revisionRequest(http.MethodGet, "/recovered-hit", revision))
	if recRecovered.Code != http.StatusOK {
		t.Fatalf("recovered-hit = %d", recRecovered.Code)
	}
	if got := home.clones.Load(); got != afterRebaseline {
		t.Fatalf("cache remained stuck disabled after Discard cleared Parked: clones=%d, want %d", got, afterRebaseline)
	}

	body := scrape()
	wantHit := fmt.Sprintf(`lampyr_router_reuse_cache_total{namespace=%q,result="hit",revision=%q} 2`, revision.Namespace, revision.Revision)
	wantMiss := fmt.Sprintf(`lampyr_router_reuse_cache_total{namespace=%q,result="miss",revision=%q} 4`, revision.Namespace, revision.Revision)
	if !strings.Contains(body, wantHit) || !strings.Contains(body, wantMiss) {
		t.Fatalf("expected reuse cache hit/miss metrics (%s and %s), got:\n%s", wantHit, wantMiss, lines(body, revision.Revision))
	}
}

func TestGrantVanishingFromWatchDisablesCache(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true

	watchCh := make(chan consumer.Status, 4)
	watchStarted := make(chan struct{}, 4)
	baseHome := &countingCloneHome{FiberClient: client}
	streamHome := &channelWatchHome{countingCloneHome: baseHome, ch: watchCh, started: watchStarted}
	grants := &CallerGrants{}
	conn := &homeConnection{FiberClient: streamHome, grants: grants}
	t.Cleanup(func() {
		grants.mu.Lock()
		_ = conn.close()
		grants.mu.Unlock()
	})
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 2, Client: conn},
	}

	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, revisionRequest(http.MethodGet, "/cold", revision))
	if rec1.Code != http.StatusOK {
		t.Fatalf("cold = %d", rec1.Code)
	}
	select {
	case <-watchStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for initial Watch stream to start")
	}
	watchCh <- consumer.Status{
		GrantUID: "grant-1",
		Running:  1,
		Latest:   consumer.Fence{GrantUID: "grant-1", Epoch: 1, Seq: 1},
	}
	// Wait until EnsureWatch receives the grant-1 status line.
	waitDeadline := time.Now().Add(time.Second)
	for {
		if _, ok := conn.WatchSnapshot("grant-1"); ok {
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatal("timed out waiting for grant-1 WatchSnapshot")
		}
		time.Sleep(time.Millisecond)
	}

	beforeHit := baseHome.clones.Load()
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, revisionRequest(http.MethodGet, "/warm", revision))
	if rec2.Code != http.StatusOK || baseHome.clones.Load() != beforeHit {
		t.Fatalf("expected cached hit while grant-1 present in Watch: code=%d clones=%d->%d", rec2.Code, beforeHit, baseHome.clones.Load())
	}

	// Simulate Watch reconnecting and emitting only another grant so grant-1 vanishes.
	conn.interruptWatchCycle()
	select {
	case <-watchStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reconnected Watch stream to start")
	}
	watchCh <- consumer.Status{
		GrantUID: "other-grant",
		Running:  1,
		Latest:   consumer.Fence{GrantUID: "other-grant", Epoch: 1, Seq: 1},
	}
	waitOther := time.Now().Add(time.Second)
	for {
		if _, ok := conn.WatchSnapshot("other-grant"); ok {
			break
		}
		if time.Now().After(waitOther) {
			t.Fatal("timed out waiting for other-grant WatchSnapshot")
		}
		time.Sleep(time.Millisecond)
	}
	if _, ok := conn.WatchSnapshot("grant-1"); ok {
		t.Fatal("grant-1 should have vanished from WatchSnapshot after cycle reset")
	}

	beforeVanished := baseHome.clones.Load()
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, revisionRequest(http.MethodGet, "/after-vanish", revision))
	if rec3.Code != http.StatusOK {
		t.Fatalf("after-vanish = %d", rec3.Code)
	}
	if got := baseHome.clones.Load(); got != beforeVanished+1 {
		t.Fatalf("grant vanishing from Watch failed to disable cache: clones=%d, want %d", got, beforeVanished+1)
	}
}

type channelWatchHome struct {
	*countingCloneHome
	ch      <-chan consumer.Status
	started chan<- struct{}
	seq     atomic.Uint64
}

func (h *channelWatchHome) Clone(ctx context.Context, token, session string, deadline time.Duration, payload []byte) (consumer.Fiber, error) {
	fiber, err := h.countingCloneHome.Clone(ctx, token, session, deadline, payload)
	if err != nil {
		return fiber, err
	}
	fiber.Fence = consumer.Fence{GrantUID: "grant-1", Epoch: 1, Seq: max(h.seq.Add(1), 1)}
	return fiber, nil
}

func (h *channelWatchHome) Watch(ctx context.Context, fn func(consumer.Status)) error {
	if h.started != nil {
		select {
		case h.started <- struct{}{}:
		default:
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case st := <-h.ch:
			fn(st)
		}
	}
}

func TestRequestCancelledWhileQueuedInFIFO(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	home := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 1, Client: home},
	}

	firstServing := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	t.Cleanup(unblock)

	client.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			close(firstServing)
			<-releaseFirst
		}
		fmt.Fprint(w, "ok")
	})

	var wg sync.WaitGroup
	wg.Go(func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/hold", revision))
	})
	<-firstServing

	cancelCtx, cancelReq := context.WithCancel(context.Background())
	req2 := revisionRequest(http.MethodGet, "/queued-cancel", revision).WithContext(cancelCtx)
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req2)
	}()

	poolKey := revision.Namespace + "/" + revision.Revision
	waitQueued := time.Now().Add(time.Second)
	for {
		router.mu.RLock()
		pool := router.pools[poolKey]
		router.mu.RUnlock()
		if pool != nil {
			pool.mu.Lock()
			n := len(pool.waiters)
			pool.mu.Unlock()
			if n == 1 {
				break
			}
		}
		if time.Now().After(waitQueued) {
			unblock()
			t.Fatal("timed out waiting for Request 2 to queue")
		}
		time.Sleep(time.Millisecond)
	}

	cancelReq()
	select {
	case <-done2:
	case <-time.After(time.Second):
		unblock()
		t.Fatal("cancelled queued request did not return promptly")
	}

	pool := router.pools[poolKey]
	pool.mu.Lock()
	remainingWaiters := len(pool.waiters)
	pool.mu.Unlock()
	if remainingWaiters != 0 {
		t.Fatalf("cancelled request left %d waiter(s) in FIFO queue", remainingWaiters)
	}

	unblock()
	wg.Wait()

	body := scrape()
	shedLine := fmt.Sprintf(`lampyr_router_shed_total{namespace=%q,revision=%q}`, revision.Namespace, revision.Revision)
	if strings.Contains(body, shedLine) {
		t.Fatalf("client-cancelled queued request should not increment shed_total:\n%s", lines(body, revision.Revision))
	}
	canceledLine := fmt.Sprintf(`lampyr_router_request_duration_seconds_count{code="499",namespace=%q,revision=%q} 1`, revision.Namespace, revision.Revision)
	if !strings.Contains(body, canceledLine) {
		t.Fatalf("expected 499 status metric for cancelled queued request:\n%s", lines(body, revision.Revision))
	}

	// Subsequent request reuses the warm slot cleanly via the cache.
	beforeReq3 := home.clones.Load()
	rec3 := httptest.NewRecorder()
	router.ServeHTTP(rec3, revisionRequest(http.MethodGet, "/after-cancel", revision))
	if rec3.Code != http.StatusOK || home.clones.Load() != beforeReq3 {
		t.Fatalf("post-cancel warm request failed or missed cache: code=%d clones=%d->%d", rec3.Code, beforeReq3, home.clones.Load())
	}
}

func TestMultiConcurrentReuseCoalescesColdAndWarmWavesOntoSharedSlots(t *testing.T) {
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
	releaseColdClones := make(chan struct{})
	var coldClonesEntered atomic.Int32
	bothColdEntered := make(chan struct{})
	home := &gatedCloneHome{
		watchedCountingHome: baseHome,
		onClone: func(ctx context.Context) {
			if coldClonesEntered.Add(1) == 2 {
				close(bothColdEntered)
			}
			select {
			case <-releaseColdClones:
			case <-ctx.Done():
			}
		},
	}
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 2, Client: home},
	}

	const concurrency = 17
	var inWave1, inWave2 atomic.Int32
	allInWave1 := make(chan struct{})
	releaseWave1 := make(chan struct{})
	allInWave2 := make(chan struct{})
	releaseWave2 := make(chan struct{})
	client.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wave1":
			if inWave1.Add(1) == concurrency {
				close(allInWave1)
			}
			<-releaseWave1
		case "/wave2":
			if inWave2.Add(1) == concurrency {
				close(allInWave2)
			}
			<-releaseWave2
		}
		fmt.Fprint(w, "ok")
	})

	// Wave 1: target 8 starts a second Fiber, but it is soft: the 17th
	// concurrent request still runs once MaxFibers=2 is reached.
	var wg1 sync.WaitGroup
	errs1 := make(chan int, concurrency)
	for range concurrency {
		wg1.Go(func() {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/wave1", revision))
			if rec.Code != http.StatusOK {
				errs1 <- rec.Code
			}
		})
	}
	<-bothColdEntered
	waitDeadline := time.Now().Add(2 * time.Second)
	for {
		router.mu.RLock()
		pool := router.pools[poolKey]
		router.mu.RUnlock()
		var totalActive int
		if pool != nil {
			pool.mu.Lock()
			for _, s := range pool.slots {
				totalActive += s.active
			}
			pool.mu.Unlock()
		}
		if totalActive == concurrency {
			break
		}
		if time.Now().After(waitDeadline) {
			close(releaseColdClones)
			close(releaseWave1)
			t.Fatalf("timed out waiting for %d concurrent seats to join 2 cold slots (got %d)", concurrency, totalActive)
		}
		time.Sleep(time.Millisecond)
	}
	close(releaseColdClones)

	select {
	case <-allInWave1:
	case <-time.After(2 * time.Second):
		close(releaseWave1)
		t.Fatalf("only %d/%d concurrent requests reached Fibers simultaneously", inWave1.Load(), concurrency)
	}
	if busy := testutil.ToFloat64(fibersBusy.WithLabelValues(revision.Namespace, revision.Revision)); busy != 2 {
		close(releaseWave1)
		t.Fatalf("fibers_busy during 17 concurrent requests on 2 Fibers = %v, want 2", busy)
	}
	close(releaseWave1)
	wg1.Wait()
	close(errs1)
	for code := range errs1 {
		t.Fatalf("wave 1 request failed with %d", code)
	}
	if got := baseHome.clones.Load(); got != 2 {
		t.Fatalf("cold wave Clone RPCs = %d, want 2", got)
	}
	if busy := testutil.ToFloat64(fibersBusy.WithLabelValues(revision.Namespace, revision.Revision)); busy != 0 {
		t.Fatalf("fibers_busy after wave 1 drained = %v, want 0", busy)
	}

	// Wave 2: 17 concurrent warm requests reuse both Fibers with 0 Clones.
	var wg2 sync.WaitGroup
	errs2 := make(chan int, concurrency)
	for range concurrency {
		wg2.Go(func() {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/wave2", revision))
			if rec.Code != http.StatusOK {
				errs2 <- rec.Code
			}
		})
	}
	select {
	case <-allInWave2:
	case <-time.After(2 * time.Second):
		close(releaseWave2)
		t.Fatalf("only %d/%d warm requests reached Fibers simultaneously", inWave2.Load(), concurrency)
	}
	close(releaseWave2)
	wg2.Wait()
	close(errs2)
	for code := range errs2 {
		t.Fatalf("wave 2 request failed with %d", code)
	}
	if got := baseHome.clones.Load(); got != 2 {
		t.Fatalf("warm wave issued extra Clone RPCs: total = %d, want 2", got)
	}
}

func TestFractionalSoftTargetUsesPoolAverage(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	poolKey := revision.Namespace + "/" + revision.Revision
	zero := int64(0)
	target := 2.8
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
	releaseClones := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseClones) }) }
	defer release()
	var entered atomic.Int32
	home := &gatedCloneHome{
		watchedCountingHome: baseHome,
		onClone: func(ctx context.Context) {
			entered.Add(1)
			select {
			case <-releaseClones:
			case <-ctx.Done():
			}
		},
	}
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 3, Client: home},
	}

	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/", revision))
			if rec.Code != http.StatusOK {
				t.Errorf("request status = %d, want 200", rec.Code)
			}
		})
	}
	deadline := time.Now().Add(time.Second)
	for {
		router.mu.RLock()
		pool := router.pools[poolKey]
		router.mu.RUnlock()
		active := 0
		if pool != nil {
			pool.mu.Lock()
			for _, slot := range pool.slots {
				active += slot.active
			}
			pool.mu.Unlock()
		}
		if active == 5 && entered.Load() >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf(
				"fractional target did not settle: active=%d clone entries=%d",
				active,
				entered.Load(),
			)
		}
		time.Sleep(time.Millisecond)
	}
	if got := entered.Load(); got != 2 {
		t.Fatalf("five requests at target 2.8 started %d Fibers, want 2", got)
	}
	release()
	wg.Wait()
	if got := entered.Load(); got != 2 {
		t.Fatalf("five completed requests at target 2.8 started %d Fibers, want 2", got)
	}
}

func TestMultiConcurrentReverifyAndLeaderCancelSingleFlight(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	poolKey := revision.Namespace + "/" + revision.Revision
	cc := int64(8)
	router.mu.Lock()
	rev := router.revisions[poolKey]
	rev.ContainerConcurrency = &cc
	router.revisions[poolKey] = rev
	router.mu.Unlock()

	const followers = 3
	var followersInHandler atomic.Int32
	allFollowersInHandler := make(chan struct{})
	releaseFollowers := make(chan struct{})
	var burstInHandler atomic.Int32
	allBurst := make(chan struct{})
	releaseBurst := make(chan struct{})
	client.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/follower-"):
			if followersInHandler.Add(1) == followers {
				close(allFollowersInHandler)
			}
			<-releaseFollowers
		case r.URL.Path == "/burst8":
			if burstInHandler.Add(1) == 8 {
				close(allBurst)
			}
			<-releaseBurst
		}
		fmt.Fprint(w, "ok")
	})

	cloneEntered := make(chan struct{})
	releaseClone := make(chan struct{})
	var cloneSeq atomic.Int32
	baseHome := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	gatedHome := &gatedCloneHome{
		watchedCountingHome: baseHome,
		onClone: func(ctx context.Context) {
			switch cloneSeq.Add(1) {
			case 1:
				close(cloneEntered)
				select {
				case <-releaseClone:
				case <-ctx.Done():
				}
			case 2:
				// Wait until all 8 burst callers hold seats on the slot (3 in
				// /burst8 via pooled connections and all 5 unpooled seats
				// coalesced in flight.waiting) before completing reverify.
				for ctx.Err() == nil {
					router.mu.RLock()
					pool := router.pools[poolKey]
					router.mu.RUnlock()
					var active, waiting int
					if pool != nil {
						pool.mu.Lock()
						if len(pool.slots) == 1 {
							active = pool.slots[0].active
							if pool.slots[0].flight != nil {
								waiting = pool.slots[0].flight.waiting
							}
						}
						pool.mu.Unlock()
					}
					if active == 8 && waiting == 5 && burstInHandler.Load() == 3 {
						return
					}
					time.Sleep(time.Millisecond)
				}
			}
		},
	}
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 1, Client: gatedHome},
	}

	// Leader starts cold Clone then cancels its client context while 3 followers
	// wait on selected.ready; followers must still succeed via the shared Clone.
	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		req := revisionRequest(http.MethodGet, "/leader", revision).WithContext(leaderCtx)
		router.ServeHTTP(rec, req)
		leaderDone <- rec.Code
	}()
	<-cloneEntered

	var fwg sync.WaitGroup
	followerCodes := make(chan int, followers)
	for i := range followers {
		fwg.Go(func() {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, revisionRequest(http.MethodGet, fmt.Sprintf("/follower-%d", i), revision))
			followerCodes <- rec.Code
		})
	}
	waitFollowers := time.Now().Add(2 * time.Second)
	for {
		router.mu.RLock()
		pool := router.pools[poolKey]
		router.mu.RUnlock()
		var active int
		if pool != nil {
			pool.mu.Lock()
			if len(pool.slots) == 1 {
				active = pool.slots[0].active
			}
			pool.mu.Unlock()
		}
		if active == 1+followers {
			break
		}
		if time.Now().After(waitFollowers) {
			cancelLeader()
			close(releaseClone)
			close(releaseFollowers)
			t.Fatalf("timed out waiting for followers to join cold slot (active=%d)", active)
		}
		time.Sleep(time.Millisecond)
	}
	// While Clone is still blocked, fibers_busy must remain 0 (acquiring, not proxying).
	if busy := testutil.ToFloat64(fibersBusy.WithLabelValues(revision.Namespace, revision.Revision)); busy != 0 {
		cancelLeader()
		close(releaseClone)
		close(releaseFollowers)
		t.Fatalf("fibers_busy while cold-cloning = %v, want 0", busy)
	}
	cancelLeader()
	close(releaseClone)
	<-allFollowersInHandler
	close(releaseFollowers)

	<-leaderDone
	fwg.Wait()
	close(followerCodes)
	for code := range followerCodes {
		if code != http.StatusOK {
			t.Fatalf("follower failed with %d after leader canceled", code)
		}
	}
	if got := baseHome.clones.Load(); got != 1 {
		t.Fatalf("cold Clone RPCs = %d, want 1", got)
	}

	// Now expand from 3 warm connections to 8 concurrent requests on the single
	// cached Fiber: the 5 unpooled seats must coalesce onto 1 reverify Clone.
	var bwg sync.WaitGroup
	burstErrs := make(chan int, 8)
	for range 8 {
		bwg.Go(func() {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/burst8", revision))
			if rec.Code != http.StatusOK {
				burstErrs <- rec.Code
			}
		})
	}
	select {
	case <-allBurst:
	case <-time.After(2 * time.Second):
		close(releaseBurst)
		t.Fatalf("only %d/8 burst requests reached Fiber simultaneously", burstInHandler.Load())
	}
	close(releaseBurst)
	bwg.Wait()
	close(burstErrs)
	for code := range burstErrs {
		t.Fatalf("burst request failed with %d", code)
	}
	if got := baseHome.clones.Load(); got != 2 {
		t.Fatalf("total Clone RPCs after 8-way cached expansion = %d, want 2 (1 create + 1 single-flight reverify)", got)
	}
}

type gatedCloneHome struct {
	*watchedCountingHome
	onClone func(context.Context)
}

func (g *gatedCloneHome) Clone(ctx context.Context, token, session string, deadline time.Duration, payload []byte) (consumer.Fiber, error) {
	if g.onClone != nil {
		g.onClone(ctx)
	}
	return g.watchedCountingHome.Clone(ctx, token, session, deadline, payload)
}

type refTrackedHome struct {
	*watchedCountingHome
	refs atomic.Int32
}

func (r *refTrackedHome) Hold() error {
	r.refs.Add(1)
	return nil
}

func (r *refTrackedHome) Drop() {
	if r.refs.Add(-1) < 0 {
		panic("negative home connection refcount")
	}
}

type gatedResolveSwitch struct {
	mu        sync.Mutex
	current   HomeGrant
	onResolve func()
}

func (g *gatedResolveSwitch) Resolve(_ context.Context, _, _ string) (HomeGrant, error) {
	g.mu.Lock()
	grant := g.current
	g.mu.Unlock()
	if g.onResolve != nil {
		g.onResolve()
	}
	return grant, nil
}

func (*gatedResolveSwitch) Forget(string, string, string) {}
func (*gatedResolveSwitch) Retain(map[string]bool)        {}
func (*gatedResolveSwitch) Close() error                  { return nil }

func TestCrossHomeWaiterHandoffRacedByOldHomeJoinNeverClonesAcrossHomes(t *testing.T) {
	router, clientB, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	poolKey := revision.Namespace + "/" + revision.Revision
	cc := int64(8)
	router.mu.Lock()
	rev := router.revisions[poolKey]
	rev.ContainerConcurrency = &cc
	router.revisions[poolKey] = rev
	router.mu.Unlock()

	clientA := &testFiberClient{
		sessions: map[string]consumer.Fiber{},
		servers:  map[string]*httptest.Server{},
	}
	t.Cleanup(func() {
		clientA.mu.Lock()
		defer clientA.mu.Unlock()
		for _, srv := range clientA.servers {
			srv.Close()
		}
	})

	r1InHandler := make(chan struct{})
	releaseR1 := make(chan struct{})
	r2InHandler := make(chan struct{})
	releaseR2 := make(chan struct{})
	clientB.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/r1":
			close(r1InHandler)
			<-releaseR1
		case "/r2":
			close(r2InHandler)
			<-releaseR2
		}
		fmt.Fprint(w, "from-B")
	})
	clientA.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "from-A")
	})

	homeB := &refTrackedHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: clientB},
			status:            consumer.Status{GrantUID: "grant-b", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
	}
	homeA := &refTrackedHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: clientA},
			status:            consumer.Status{GrantUID: "grant-a", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
	}

	var resolveCalls atomic.Int32
	r2ResolvedB := make(chan struct{})
	allowR2EnterClone := make(chan struct{})
	wRefreshEntered := make(chan struct{})
	allowWRefreshReturn := make(chan struct{})

	resolver := &gatedResolveSwitch{
		current: HomeGrant{UID: "grant-b", Token: "tok-b", MaxFibers: 1, Client: homeB},
	}
	resolver.onResolve = func() {
		switch resolveCalls.Add(1) {
		case 2:
			// R2 resolves Home B before the switch, then pauses before entering clone().
			close(r2ResolvedB)
			<-allowR2EnterClone
		case 4:
			// W's post-wait refresh Resolve: pause while R2 joins Slot S on Home B.
			close(wRefreshEntered)
			<-allowWRefreshReturn
		}
	}
	router.homes = resolver

	// 1. R1 warms Slot S on Home B (active=1).
	var wg sync.WaitGroup
	wg.Go(func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/r1", revision))
	})
	<-r1InHandler

	// 2. R2 resolves Home B (call #2) and pauses before clone().
	r2Done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/r2", revision))
		r2Done <- rec.Code
	}()
	<-r2ResolvedB

	// 3. Switch resolver to Home A; W arrives (call #3), sees Slot S active on B
	// with MaxFibers=1, and queues in pool.waiters with client=homeA.
	resolver.mu.Lock()
	resolver.current = HomeGrant{UID: "grant-a", Token: "tok-a", MaxFibers: 1, Client: homeA}
	resolver.mu.Unlock()

	wDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/w", revision))
		wDone <- rec
	}()
	waitQueued := time.Now().Add(time.Second)
	for {
		router.mu.RLock()
		pool := router.pools[poolKey]
		router.mu.RUnlock()
		var n int
		if pool != nil {
			pool.mu.Lock()
			n = len(pool.waiters)
			pool.mu.Unlock()
		}
		if n == 1 {
			break
		}
		if time.Now().After(waitQueued) {
			t.Fatal("timed out waiting for W to queue")
		}
		time.Sleep(time.Millisecond)
	}

	// 4. R1 finishes, handing Slot S (active=1, client=homeB) to W. W enters
	// post-wait resolveHeld (call #4). While W is paused there, let R2 join S!
	close(releaseR1)
	<-wRefreshEntered
	close(allowR2EnterClone)
	<-r2InHandler

	// 5. Resume W's refresh (returning Home A while S now has active=2 on Home B).
	// W must release its seat on S, re-queue for Home A, and switch cleanly once R2 exits.
	close(allowWRefreshReturn)
	time.Sleep(10 * time.Millisecond)
	close(releaseR2)

	if code := <-r2Done; code != http.StatusOK {
		t.Fatalf("R2 status = %d, want 200", code)
	}
	wRec := <-wDone
	wg.Wait()
	if wRec.Code != http.StatusOK || wRec.Body.String() != "from-A" {
		t.Fatalf("W response = %d %q, want 200 from-A", wRec.Code, wRec.Body.String())
	}

	// Verify Home A never received a session name belonging to grant-b.
	clientA.mu.Lock()
	for sess := range clientA.sessions {
		if strings.HasPrefix(sess, "grant-b-") {
			clientA.mu.Unlock()
			t.Fatalf("Home A cloned grant-b session %q across homes", sess)
		}
	}
	clientA.mu.Unlock()

	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
	if gotB, gotA := homeB.refs.Load(), homeA.refs.Load(); gotB != 0 || gotA != 0 {
		t.Fatalf("home connection ref leak after Close: homeB=%d homeA=%d, want 0/0", gotB, gotA)
	}
}

func TestReturnHandedDeadSlotWakesRemainingWaiterWithReplacement(t *testing.T) {
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	pool := &routerPool{
		namespace: revision.Namespace,
		revision:  revision.Revision,
		idle:      time.Minute,
		limit:     1,
		slotCap:   2,
	}
	router.mu.Lock()
	router.pools[revision.Namespace+"/"+revision.Revision] = pool
	router.mu.Unlock()

	fiber, err := client.Clone(context.Background(), "token", "grant-1-1", time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	slot := &routerSlot{
		session:  "grant-1-1",
		grantUID: "grant-1",
		fiber:    clonedFiber{Fiber: fiber},
		client:   client,
		active:   1,
		dead:     true,
	}
	pool.slots = []*routerSlot{slot}
	w2 := &slotWaiter{ch: make(chan *routerSlot, 1), client: client}
	pool.waiters = []*slotWaiter{w2}

	router.returnHandedSlot(pool, slot)
	select {
	case replacement := <-w2.ch:
		if replacement == nil || replacement == slot || replacement.dead || replacement.active != 1 {
			t.Fatalf("unexpected replacement handed to W2: %+v", replacement)
		}
	case <-time.After(time.Second):
		t.Fatal("W2 was not woken with a replacement slot when dead handed slot drained")
	}
}

type failingWatchedHome struct {
	*watchedCountingHome
	onClone func(context.Context) error
}

func (h *failingWatchedHome) Clone(ctx context.Context, token, session string, timeout time.Duration, payload []byte) (consumer.Fiber, error) {
	if h.onClone != nil {
		if err := h.onClone(ctx); err != nil {
			return consumer.Fiber{}, err
		}
	}
	return h.watchedCountingHome.Clone(ctx, token, session, timeout, payload)
}

func TestSharedFlightInitiatorHonorsRequestDeadlineAndReverifySwitchesUnproxiedHome(t *testing.T) {
	// 1. Initiating seat on a shared slot (cc=8) with a 80ms Revision timeout
	// must return ~80ms when cold Clone blocks, while a follower with a longer
	// deadline still receives the completed shared Fiber.
	router, client, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 2 * time.Second
	poolKey := revision.Namespace + "/" + revision.Revision
	cc := int64(8)
	router.mu.Lock()
	rev := router.revisions[poolKey]
	rev.ContainerConcurrency = &cc
	rev.Timeout = "80ms"
	router.revisions[poolKey] = rev
	router.mu.Unlock()

	cloneEntered := make(chan struct{})
	releaseClone := make(chan struct{})
	var enterOnce sync.Once
	baseHome := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: client},
		status:            consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	home := &gatedCloneHome{
		watchedCountingHome: baseHome,
		onClone: func(ctx context.Context) {
			enterOnce.Do(func() {
				close(cloneEntered)
				select {
				case <-releaseClone:
				case <-ctx.Done():
				}
			})
		},
	}
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 1, Client: home},
	}

	start := time.Now()
	initRec := httptest.NewRecorder()
	initDone := make(chan time.Duration, 1)
	go func() {
		router.ServeHTTP(initRec, revisionRequest(http.MethodGet, "/init-short", revision))
		initDone <- time.Since(start)
	}()
	<-cloneEntered

	// Raise Revision timeout for follower while initiator's 80ms timeout expires.
	router.mu.Lock()
	revLong := router.revisions[poolKey]
	revLong.Timeout = "2s"
	router.revisions[poolKey] = revLong
	router.mu.Unlock()

	followerDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/follower-long", revision))
		followerDone <- rec.Code
	}()
	router.mu.RLock()
	coldPool := router.pools[poolKey]
	router.mu.RUnlock()
	waitJoined := time.Now().Add(time.Second)
	for {
		coldPool.mu.Lock()
		joined := len(coldPool.slots) == 1 && coldPool.slots[0].flight != nil && coldPool.slots[0].flight.waiting == 2
		coldPool.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(waitJoined) {
			close(releaseClone)
			t.Fatal("timed out waiting for follower to join cold Clone flight")
		}
		time.Sleep(time.Millisecond)
	}

	var initElapsed time.Duration
	select {
	case initElapsed = <-initDone:
	case <-time.After(500 * time.Millisecond):
		close(releaseClone)
		t.Fatal("initiating seat blocked past its 80ms Revision timeout waiting on 2s AcquireTimeout")
	}
	if initElapsed > 450*time.Millisecond || initRec.Code != http.StatusGatewayTimeout {
		close(releaseClone)
		t.Fatalf("initiator returned %d after %v, want 504 within ~80ms", initRec.Code, initElapsed)
	}
	close(releaseClone)
	if fCode := <-followerDone; fCode != http.StatusOK {
		t.Fatalf("follower status = %d, want 200 from shared background flight", fCode)
	}
	if got := baseHome.clones.Load(); got != 1 {
		t.Fatalf("cold shared flight clones = %d, want 1", got)
	}

	// 2. Delayed caller entering reverify after an earlier reverify completed
	// must NOT skip Clone via a stale generation counter.
	_, finishDelayed, reverifyDelayed, err := router.acquireSlot(
		context.Background(), context.Background(), revision.Namespace, revision.Revision, revision.Execution, nil, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, finishEarlier, reverifyEarlier, err := router.acquireSlot(
		context.Background(), context.Background(), revision.Namespace, revision.Revision, revision.Execution, nil, nil,
	)
	if err != nil {
		finishDelayed(LeaseOK)
		t.Fatal(err)
	}
	clonesBeforeEarlier := baseHome.clones.Load()
	if _, _, err := reverifyEarlier(context.Background(), nil); err != nil {
		finishEarlier(LeaseOK)
		finishDelayed(LeaseOK)
		t.Fatal(err)
	}
	finishEarlier(LeaseOK)
	clonesAfterEarlier := baseHome.clones.Load()
	if clonesAfterEarlier != clonesBeforeEarlier+1 {
		finishDelayed(LeaseOK)
		t.Fatalf("earlier reverify clones = %d, want %d", clonesAfterEarlier, clonesBeforeEarlier+1)
	}
	if _, _, err := reverifyDelayed(context.Background(), nil); err != nil {
		finishDelayed(LeaseOK)
		t.Fatal(err)
	}
	finishDelayed(LeaseOK)
	if got := baseHome.clones.Load(); got != clonesAfterEarlier+1 {
		t.Fatalf("delayed reverify clones = %d, want %d (must run Clone instead of skipping)", got, clonesAfterEarlier+1)
	}

	// 3. Shared reverify initiator with a short context cancels only its own
	// seat while a follower with a longer context receives the verified Fiber.
	revBlockEntered := make(chan struct{})
	releaseRevBlock := make(chan struct{})
	var revBlockOnce sync.Once
	blockingHome := &gatedCloneHome{
		watchedCountingHome: baseHome,
		onClone: func(ctx context.Context) {
			revBlockOnce.Do(func() {
				close(revBlockEntered)
				select {
				case <-releaseRevBlock:
				case <-ctx.Done():
				}
			})
		},
	}
	router.mu.RLock()
	pool := router.pools[poolKey]
	router.mu.RUnlock()
	pool.mu.Lock()
	pool.slots[0].client = blockingHome
	pool.mu.Unlock()
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-1", Token: "token", MaxFibers: 1, Client: blockingHome},
	}
	_, finShort, revShort, err := router.acquireSlot(
		context.Background(), context.Background(), revision.Namespace, revision.Revision, revision.Execution, nil, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, finFollow, revFollow, err := router.acquireSlot(
		context.Background(), context.Background(), revision.Namespace, revision.Revision, revision.Execution, nil, nil,
	)
	if err != nil {
		finShort(LeaseOK)
		t.Fatal(err)
	}
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancelShort()
	revShortStart := time.Now()
	revShortDone := make(chan error, 1)
	go func() {
		_, _, rerr := revShort(shortCtx, nil)
		revShortDone <- rerr
	}()
	<-revBlockEntered
	clonesBeforeSharedRev := baseHome.clones.Load()
	revFollowDone := make(chan error, 1)
	go func() {
		_, _, rerr := revFollow(context.Background(), nil)
		revFollowDone <- rerr
	}()
	waitRevJoined := time.Now().Add(time.Second)
	for {
		pool.mu.Lock()
		joined := pool.slots[0].flight != nil && pool.slots[0].flight.waiting == 2
		pool.mu.Unlock()
		if joined {
			break
		}
		if time.Now().After(waitRevJoined) {
			close(releaseRevBlock)
			t.Fatal("timed out waiting for follower to join reverify flight")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case rerr := <-revShortDone:
		if !errors.Is(rerr, context.DeadlineExceeded) || time.Since(revShortStart) > 450*time.Millisecond {
			close(releaseRevBlock)
			t.Fatalf("short reverify initiator returned %v after %v", rerr, time.Since(revShortStart))
		}
	case <-time.After(500 * time.Millisecond):
		close(releaseRevBlock)
		t.Fatal("reverify initiator blocked past its 80ms context deadline")
	}
	finShort(LeaseClientCanceled)
	close(releaseRevBlock)
	if rerr := <-revFollowDone; rerr != nil {
		finFollow(LeaseDestroySlot)
		t.Fatalf("reverify follower error = %v, want nil", rerr)
	}
	finFollow(LeaseOK)
	if got := baseHome.clones.Load(); got != clonesBeforeSharedRev+1 {
		t.Fatalf("shared reverify clones = %d, want %d", got, clonesBeforeSharedRev+1)
	}
	pool.mu.Lock()
	if pool.slots[0].active != 0 || pool.slots[0].proxying != 0 {
		act, prx := pool.slots[0].active, pool.slots[0].proxying
		pool.mu.Unlock()
		t.Fatalf("slot counters after shared reverify = active:%d proxying:%d, want 0/0", act, prx)
	}
	pool.mu.Unlock()

	// 4. Shared reverify with 2 waiting seats and 0 proxying seats switches
	// homes cleanly when the old home fails with notSent.
	clientB := &testFiberClient{
		sessions: map[string]consumer.Fiber{},
		servers:  map[string]*httptest.Server{},
		handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("from-home-B"))
		}),
	}
	t.Cleanup(func() {
		clientB.mu.Lock()
		defer clientB.mu.Unlock()
		for _, srv := range clientB.servers {
			srv.Close()
		}
	})
	homeB := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: clientB},
		status:            consumer.Status{GrantUID: "grant-2", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	// Acquire 2 cached seats on Home A, then make Home A fail Clone with notSent
	// while the resolver already points to Home B.
	_, fin1, rev1, err := router.acquireSlot(
		context.Background(), context.Background(), revision.Namespace, revision.Revision, revision.Execution, nil, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, fin2, rev2, err := router.acquireSlot(
		context.Background(), context.Background(), revision.Namespace, revision.Revision, revision.Execution, nil, nil,
	)
	if err != nil {
		fin1(LeaseOK)
		t.Fatal(err)
	}
	failEntered := make(chan struct{})
	allowFail := make(chan struct{})
	var failOnce sync.Once
	failingHomeA := &failingWatchedHome{
		watchedCountingHome: baseHome,
		onClone: func(context.Context) error {
			failOnce.Do(func() {
				close(failEntered)
				<-allowFail
			})
			return &notSent{err: errors.New("home A unreachable")}
		},
	}
	// Point the slot's existing client to failingHomeA and resolver to Home B.
	pool.mu.Lock()
	pool.slots[0].client = failingHomeA
	pool.mu.Unlock()
	router.homes = &switchableResolver{
		current: HomeGrant{UID: "grant-2", Token: "token-2", MaxFibers: 1, Client: homeB},
	}

	rev1Err := make(chan error, 1)
	rev2Err := make(chan error, 1)
	go func() {
		_, _, rerr := rev1(context.Background(), nil)
		rev1Err <- rerr
	}()
	<-failEntered
	go func() {
		_, _, rerr := rev2(context.Background(), nil)
		rev2Err <- rerr
	}()
	// Wait until seat 2 has joined the active reverify flight (proxying == 0).
	deadline := time.Now().Add(time.Second)
	for {
		pool.mu.Lock()
		proxying := pool.slots[0].proxying
		pool.mu.Unlock()
		if proxying == 0 {
			break
		}
		if time.Now().After(deadline) {
			close(allowFail)
			t.Fatal("timed out waiting for second seat to enter reverify")
		}
		time.Sleep(time.Millisecond)
	}
	close(allowFail)
	if err1 := <-rev1Err; err1 != nil {
		fin1(LeaseDestroySlot)
		fin2(LeaseDestroySlot)
		t.Fatalf("rev1 error = %v, want nil after switching to Home B", err1)
	}
	if err2 := <-rev2Err; err2 != nil {
		fin1(LeaseOK)
		fin2(LeaseDestroySlot)
		t.Fatalf("rev2 error = %v, want nil after switching to Home B", err2)
	}
	fin1(LeaseOK)
	fin2(LeaseOK)
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSharedFlightBackpressureAfterInitiatorCancelsWakesCrossHomeWaiter(t *testing.T) {
	router, clientA, revision := routerFixture(t, project.ExecutionReuse)
	router.CacheReuseEndpoints = true
	router.AcquireTimeout = 2 * time.Second
	poolKey := revision.Namespace + "/" + revision.Revision
	cc := int64(8)
	router.mu.Lock()
	rev := router.revisions[poolKey]
	rev.ContainerConcurrency = &cc
	rev.Timeout = "80ms"
	router.revisions[poolKey] = rev
	router.mu.Unlock()

	cloneEntered := make(chan struct{})
	releaseShed := make(chan struct{})
	var once sync.Once
	homeA := &failingWatchedHome{
		watchedCountingHome: &watchedCountingHome{
			countingCloneHome: &countingCloneHome{FiberClient: clientA},
			status:            consumer.Status{GrantUID: "grant-a", Latest: consumer.Fence{Epoch: 1}},
			live:              true,
		},
		onClone: func(context.Context) error {
			once.Do(func() {
				close(cloneEntered)
				<-releaseShed
			})
			return &consumer.Deferred{Reason: busyReason}
		},
	}
	clientB := &testFiberClient{
		sessions: map[string]consumer.Fiber{},
		servers:  map[string]*httptest.Server{},
		handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("from-home-B"))
		}),
	}
	t.Cleanup(func() {
		clientB.mu.Lock()
		defer clientB.mu.Unlock()
		for _, srv := range clientB.servers {
			srv.Close()
		}
	})
	homeB := &watchedCountingHome{
		countingCloneHome: &countingCloneHome{FiberClient: clientB},
		status:            consumer.Status{GrantUID: "grant-b", Latest: consumer.Fence{Epoch: 1}},
		live:              true,
	}
	resolver := &switchableResolver{
		current: HomeGrant{UID: "grant-a", Token: "tok-a", MaxFibers: 1, Client: homeA},
	}
	router.homes = resolver

	// 1. Request A starts cold flight on Home A and times out at 80ms.
	initDone := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/init", revision))
		initDone <- rec.Code
	}()
	<-cloneEntered
	if code := <-initDone; code != http.StatusGatewayTimeout {
		close(releaseShed)
		t.Fatalf("initiator status = %d, want 504", code)
	}

	// 2. Switch resolver to Home B and queue Request B (longer Revision timeout)
	// while Home A's flight is still running at MaxFibers=1.
	router.mu.Lock()
	revLong := router.revisions[poolKey]
	revLong.Timeout = "2s"
	router.revisions[poolKey] = revLong
	router.mu.Unlock()
	resolver.mu.Lock()
	resolver.current = HomeGrant{UID: "grant-b", Token: "tok-b", MaxFibers: 1, Client: homeB}
	resolver.mu.Unlock()

	waiterDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, revisionRequest(http.MethodGet, "/waiter-b", revision))
		waiterDone <- rec
	}()
	router.mu.RLock()
	pool := router.pools[poolKey]
	router.mu.RUnlock()
	deadline := time.Now().Add(time.Second)
	for {
		pool.mu.Lock()
		queued := len(pool.waiters)
		pool.mu.Unlock()
		if queued == 1 {
			break
		}
		if time.Now().After(deadline) {
			close(releaseShed)
			t.Fatal("timed out waiting for Home B waiter to queue")
		}
		time.Sleep(time.Millisecond)
	}

	// 3. Let Home A's flight fail with keep=true (restores-busy). completeFlight must
	// hand the idle slot to queued Request B immediately instead of stranding it.
	shedAt := time.Now()
	close(releaseShed)
	select {
	case rec := <-waiterDone:
		if rec.Code != http.StatusOK || rec.Body.String() != "from-home-B" {
			t.Fatalf("waiter B = %d %q, want 200 from-home-B", rec.Code, rec.Body.String())
		}
		if elapsed := time.Since(shedAt); elapsed > 500*time.Millisecond {
			t.Fatalf("waiter B took %v after backpressure, want immediate wake", elapsed)
		}
	case <-time.After(700 * time.Millisecond):
		t.Fatal("Home B waiter was stranded after initiator-canceled flight returned backpressure")
	}
	if err := router.Close(); err != nil {
		t.Fatal(err)
	}
}
