// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package fiberdintegration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Azure/fiberd/pkg/core"
	"github.com/Azure/fiberd/pkg/handoff"
	consumer "github.com/Azure/fiberd/sdk/go/client"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	netheader "knative.dev/networking/pkg/http/header"
	"knative.dev/networking/pkg/http/probe"
)

// Namespaces and names arrive in requests, so only those a Kubernetes
// object could have are looked up.
var grantName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)

const tracerName = "github.com/hyperlight-dev/lampyr/internal/fiberdintegration"

func finishServerSpan(span trace.Span, status int, err error) {
	span.SetAttributes(semconv.HTTPResponseStatusCode(status))
	if err != nil {
		span.RecordError(err)
		span.SetStatus(otelcodes.Error, err.Error())
	}
	span.End()
}

func finishAbortServerSpan(
	span trace.Span,
	recorder *statusRecorder,
	client context.Context,
	revision context.Context,
) {
	if recorder.switched {
		return
	}
	finishServerSpan(span, requestStatus(recorder, client, revision), http.ErrAbortHandler)
}

func tokenDigest(token []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(token))
}

const (
	defaultReuseConcurrencyTarget = 70.0
	defaultTargetUtilization      = 0.7
	maxIdleConnectionsPerFiber    = 2048
	minimumConcurrencyTarget      = 0.01
)

type RevisionRoute struct {
	Kind                 string                  `json:"kind"`
	Namespace            string                  `json:"namespace"`
	Revision             string                  `json:"revision"`
	UID                  string                  `json:"uid,omitempty"`
	Execution            project.ExecutionPolicy `json:"execution"`
	ContainerConcurrency *int64                  `json:"containerConcurrency,omitempty"`
	TargetConcurrency    *float64                `json:"targetConcurrency,omitempty"`
	H2C                  bool                    `json:"h2c,omitempty"`
	Handoff              bool                    `json:"handoff,omitempty"`
	Unready              bool                    `json:"-"`
	ActiveState          *bool                   `json:"-"`
	Timeout              string                  `json:"timeout"`
	Routed               bool                    `json:"routed"`
}

func (revision RevisionRoute) Version() string {
	routed := revision.Routed
	if revision.ActiveState != nil {
		routed = *revision.ActiveState
	}
	data, _ := json.Marshal(struct {
		Kind                 string                  `json:"kind"`
		Namespace            string                  `json:"namespace"`
		Revision             string                  `json:"revision"`
		Execution            project.ExecutionPolicy `json:"execution"`
		ContainerConcurrency *int64                  `json:"containerConcurrency,omitempty"`
		Handoff              bool                    `json:"handoff,omitempty"`
		Timeout              string                  `json:"timeout"`
		Routed               bool                    `json:"routed"`
	}{
		Kind:                 revision.Kind,
		Namespace:            revision.Namespace,
		Revision:             revision.Revision,
		Execution:            revision.Execution,
		ContainerConcurrency: revision.ContainerConcurrency,
		Handoff:              revision.Handoff,
		Timeout:              revision.Timeout,
		Routed:               routed,
	})
	return tokenDigest(data)
}

func (revision RevisionRoute) Validate() error {
	if revision.Kind != "revision" ||
		!grantName.MatchString(revision.Namespace) ||
		!grantName.MatchString(revision.Revision) {
		return fmt.Errorf("Revision route kind, namespace and revision are required")
	}
	effective, err := (project.Manifest{Execution: &revision.Execution}).EffectiveExecution()
	if err != nil {
		return err
	}
	if revision.ContainerConcurrency != nil {
		cc := *revision.ContainerConcurrency
		if cc < 0 {
			return fmt.Errorf("Revision route containerConcurrency must be non-negative")
		}
		if effective.Mode == project.ExecutionFresh && cc != 1 {
			return fmt.Errorf("Revision route containerConcurrency must be 1 for fresh execution")
		}
	}
	if revision.TargetConcurrency != nil {
		target := *revision.TargetConcurrency
		if math.IsNaN(target) || math.IsInf(target, 0) || target < minimumConcurrencyTarget {
			return fmt.Errorf("Revision route targetConcurrency must be at least %g", minimumConcurrencyTarget)
		}
	}
	timeout, err := time.ParseDuration(revision.Timeout)
	if err != nil || timeout <= 0 {
		return fmt.Errorf("Revision route timeout must be a positive duration")
	}
	return nil
}

// SlotConcurrency returns the hard per-Fiber request limit. Zero means
// unlimited, matching Knative containerConcurrency.
func (revision RevisionRoute) SlotConcurrency(execution project.ExecutionPolicy) int64 {
	if execution.Mode != project.ExecutionReuse || revision.ContainerConcurrency == nil {
		return 1
	}
	return max(*revision.ContainerConcurrency, 0)
}

// SlotTarget returns the soft concurrency target at which another Fiber should
// be started. New routes carry Knative's resolved target; older routes derive
// its default 70% utilization from containerConcurrency.
func (revision RevisionRoute) SlotTarget(execution project.ExecutionPolicy) float64 {
	if execution.Mode != project.ExecutionReuse || revision.ContainerConcurrency == nil {
		return 1
	}
	hardLimit := *revision.ContainerConcurrency
	if revision.TargetConcurrency != nil {
		target := max(*revision.TargetConcurrency, minimumConcurrencyTarget)
		if hardLimit != 0 {
			target = min(target, float64(hardLimit))
		}
		return target
	}
	if hardLimit == 0 {
		return defaultReuseConcurrencyTarget
	}
	return max(float64(hardLimit)*defaultTargetUtilization, minimumConcurrencyTarget)
}

type FiberClient interface {
	Clone(context.Context, string, string, time.Duration, []byte) (consumer.Fiber, error)
	Release(context.Context, string, bool) error
}

// LeaseOutcome classifies how a request on a Fiber slot ended so reuse slots
// distinguish normal completion, client cancellation, cached upstream failure,
// and slot teardown.
type LeaseOutcome int

const (
	LeaseOK LeaseOutcome = iota
	LeaseClientCanceled
	LeaseUpstreamFailed
	LeaseEvictIfIdle
	LeaseDestroySlot
	// LeaseInvalidateEndpoint forces the next acquisition to check with
	// the Home without destroying the session or a shared recheck.
	LeaseInvalidateEndpoint
)

type clonedFiber struct {
	consumer.Fiber
	serverPubCertPEM string
	callerCert       *tls.Certificate
}

func cloneWithCert(ctx context.Context, client FiberClient, token, session string, deadline time.Duration, payload []byte) (clonedFiber, error) {
	var cap cloneHandoffCapture
	f, err := client.Clone(withCloneHandoffCapture(ctx, &cap), token, session, deadline, payload)
	if err != nil {
		return clonedFiber{Fiber: consumer.Fiber{ID: cap.attachFiberID}}, err
	}
	return clonedFiber{
		Fiber:            f,
		serverPubCertPEM: cap.serverPubCertPEM,
		callerCert:       cap.callerCert,
	}, nil
}

func sameEndpointTarget(a, b consumer.Fiber) bool {
	if a.Endpoint != b.Endpoint {
		return false
	}
	return a.RoutingKey == b.RoutingKey
}

type cloneFlight struct {
	done     chan struct{}
	waiting  int
	promoted bool
	fiber    clonedFiber
	err      error
	keep     bool
}

type routerSlot struct {
	session          string
	grantUID         string
	fiber            clonedFiber
	client           FiberClient
	token            string
	expiresAt        time.Time
	watchEpoch       uint64
	watchSeq         uint64
	departures       uint64
	departuresKnown  bool
	endpointVerified bool
	active           int
	proxying         int
	flight           *cloneFlight
	retireWhenIdle   bool
	dead             bool
	lastUse          time.Time
}

type slotRelease struct {
	namespace, revision string
	client              FiberClient
	token               string
	expiresAt           time.Time
	session             string
	id                  string
	poolClosed          bool
}

func (pool *routerPool) releaseForLocked(slot *routerSlot) slotRelease {
	if slot == nil {
		return slotRelease{}
	}
	return slotRelease{
		namespace:  pool.namespace,
		revision:   pool.revision,
		client:     slot.client,
		token:      slot.token,
		expiresAt:  slot.expiresAt,
		session:    slot.session,
		id:         slot.fiber.ID,
		poolClosed: pool.closed,
	}
}

type slotWaiter struct {
	ch     chan *routerSlot
	client FiberClient
}

type homeIdentity struct {
	grants *CallerGrants
	home   homeAddress
}

func homeIdentityKey(client FiberClient) any {
	if conn, ok := client.(*homeConnection); ok && conn != nil && conn.grants != nil && conn.home != (homeAddress{}) {
		return homeIdentity{grants: conn.grants, home: conn.home}
	}
	return client
}

func sameHome(a, b FiberClient) bool {
	if a == nil || b == nil {
		return a == b
	}
	return homeIdentityKey(a) == homeIdentityKey(b)
}

type watchSeqKey struct {
	client   any
	grantUID string
	epoch    uint64
}

type routerPool struct {
	mu                  sync.Mutex
	namespace, revision string
	revisionUID         string
	slots               []*routerSlot
	waiters             []*slotWaiter
	minWatchSeq         map[watchSeqKey]uint64
	busy                int
	slotCap             int64
	slotTarget          float64
	idle                time.Duration
	limit               int
	closed              bool
}

func slotHasCapacity(active int, limit int64) bool {
	return limit == 0 || int64(active) < limit
}

func slotCanHandoff(active int, limit int64) bool {
	return limit == 0 || int64(active) <= limit
}

func (pool *routerPool) wouldExceedTargetLocked(target float64) bool {
	active := 1
	slots := 0
	for _, slot := range pool.slots {
		if slot.dead {
			continue
		}
		active += slot.active
		slots++
	}
	return slots > 0 && float64(active) > target*float64(slots)
}

func (pool *routerPool) syncBusyLocked() int {
	busy := 0
	for _, s := range pool.slots {
		if s.active > 0 || s.flight != nil {
			busy++
		}
	}
	pool.busy = busy
	return busy
}

func (pool *routerPool) popWaiterLocked(slot *routerSlot, addingSeat bool) *slotWaiter {
	requireSameHome := addingSeat || slot.active > 1 || slot.flight != nil
	for i, w := range pool.waiters {
		if !requireSameHome || (slot.client != nil && sameHome(w.client, slot.client)) {
			pool.waiters = append(pool.waiters[:i], pool.waiters[i+1:]...)
			return w
		}
	}
	return nil
}

type Router struct {
	homes     HomeResolver
	routesDir string
	mu        sync.RWMutex
	revisions map[string]RevisionRoute
	// generations counts each time a Revision's route appears, so metrics
	// recorded for a route that has since gone (and maybe come back) can
	// be told apart; see revisionMetrics.
	generations    map[string]uint64
	nextGeneration uint64
	pools          map[string]*routerPool
	drainingPools  map[string]map[*routerPool]struct{}
	// releases are the requests holding or acquiring a fiber and the slot
	// releases running in the background, which Close waits for before
	// closing the homes' connections, so every fiber is released. They join
	// only under releaseMu while closing is unset, so none joins once Close
	// waits.
	releases  sync.WaitGroup
	releaseMu sync.Mutex
	closing   bool
	sequence  atomic.Uint64
	transport http.RoundTripper
	// h2cTransport forwards requests that arrived as HTTP/2 without TLS: a
	// gRPC fiber serves h2c and rejects HTTP/1.1.
	h2cTransport http.RoundTripper
	// AcquireTimeout bounds how long a request waits for its grant's home,
	// and then, separately, for that home's Clone, so a slow answer about
	// homes doesn't eat the Clone's time and get a healthy home passed
	// over. Restores compete for CPU, so a large burst of cold requests on
	// a small node may need more than the default.
	AcquireTimeout time.Duration
	// CacheReuseEndpoints skips per-request Clone/ATTACH RPCs on warm reuse
	// slots while the slot's home connection, caller grant, and Watch
	// departure invariant remain valid.
	CacheReuseEndpoints bool
	// ClientCert loads the router's mTLS client certificate for handoff
	// data-plane connections (defaults to homes.ClientCertificate when
	// available).
	ClientCert func() (tls.Certificate, error)
	// OnHandoffPubCert is notified whenever a handoff Fiber is cloned with a
	// verified public X.509 server certificate (alongside the Revision's UID
	// and the Fiber's pinned callerCert) so external proxies such as
	// agentgateway can materialize UID-bound per-Revision backendTLS trust
	// files once any pre-rotation slots drain.
	OnHandoffPubCert func(namespace, revision, revisionUID, serverPubCertPEM string, callerCert *tls.Certificate)
	// OnRevisionUIDChanged is notified whenever a RevisionRoute's Kubernetes
	// UID is added or replaced under the same namespace/name so external trust
	// stores invalidate any prior UID's state immediately.
	OnRevisionUIDChanged func(namespace, revision, newUID string)
	// OnReuseSlotDrained is notified whenever a reuse slot is removed from its
	// pool so rotation/overflow watchers can re-promote direct TLS once all
	// pre-rotation or overflowed slots have drained.
	OnReuseSlotDrained func(namespace, revision string)
	readyGate          atomic.Bool
	observer           func(RequestMetric)
	requests           *requestTracker
}

// SetReady controls whether ProbeHandler answers 200 on /readyz.
func (router *Router) SetReady(ready bool) {
	router.readyGate.Store(ready)
}

// DefaultAcquireTimeout is AcquireTimeout unless the router is told
// otherwise.
const DefaultAcquireTimeout = 3 * time.Second

// shedRetryAfter reports whether a failed acquisition was the home refusing
// a new Fiber for now, and when to retry. A home sheds under pressure, and
// reports a grant at fibers.max, or its helper restoring too many Fibers to
// start one more in time, as a deferred fallback, since fiberd would rather
// another home take the Clone; the router serves one home per grant at a
// time and passes it over only when it fails, so all mean "try again
// shortly".
func shedRetryAfter(err error) (time.Duration, bool) {
	var shed *consumer.Shed
	if errors.As(err, &shed) {
		return max(shed.RetryAfter, time.Second), true
	}
	var deferred *consumer.Deferred
	if errors.As(err, &deferred) && strings.Contains(deferred.Reason, core.ErrGrantFull.Error()) {
		return time.Second, true
	}
	if restoresBusy(err) {
		return time.Second, true
	}
	return 0, false
}

// helperRestoresBusy starts every refusal of lampyr-hluk-helper's for
// restoring too many Fibers to start one more by its deadline.
const helperRestoresBusy = "restores-busy:"

// restoresBusy reports a grant Pod's helper refusing a Clone because the
// restores ahead of it would outlast its deadline. fiberd takes any helper
// refusal as a failed birth and sends it as a deferred fallback, as it
// does a broken helper's, with the helper's text in the reason, so only
// the helper's marker tells a busy home from a broken one.
func restoresBusy(err error) bool {
	var deferred *consumer.Deferred
	return errors.As(err, &deferred) && strings.Contains(deferred.Reason, helperRestoresBusy)
}

// backpressure reports a home refusing a Clone only until its restores or
// its clone rate limit catch up: nothing started, and nothing is wrong with
// the home.
func backpressure(err error) bool {
	_, limited := rateLimited(err)
	return limited || restoresBusy(err)
}

type requestTracker struct {
	mu      sync.Mutex
	active  int
	closed  bool
	drained chan struct{}
	once    sync.Once
}

func newRequestTracker() *requestTracker {
	return &requestTracker{drained: make(chan struct{})}
}

func (tracker *requestTracker) Begin() bool {
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.closed {
		return false
	}
	tracker.active++
	return true
}

func (tracker *requestTracker) Done() {
	tracker.mu.Lock()
	tracker.active--
	tracker.signalDrained()
	tracker.mu.Unlock()
}

func (tracker *requestTracker) Stop() {
	tracker.mu.Lock()
	tracker.closed = true
	tracker.signalDrained()
	tracker.mu.Unlock()
}

func (tracker *requestTracker) signalDrained() {
	if tracker.closed && tracker.active == 0 {
		tracker.once.Do(func() { close(tracker.drained) })
	}
}

func (tracker *requestTracker) Wait(ctx context.Context) bool {
	select {
	case <-tracker.drained:
		return true
	case <-ctx.Done():
		return false
	}
}

type RequestMetric struct {
	Service, Method, Path, FiberID, FiberKind string
	Status                                    int
	Duration, CloneDuration                   time.Duration
}

func (router *Router) Observe(observer func(RequestMetric)) { router.observer = observer }

func (router *Router) StopRequests()                         { router.requests.Stop() }
func (router *Router) WaitRequests(ctx context.Context) bool { return router.requests.Wait(ctx) }

var errCachedEndpointNeedsVerify = errors.New("cached reuse endpoint has no idle keep-alive connection")

type idleOnlyDialKey struct{}
type fiberPoolIDKey struct{}
type fiberHandoffKey struct{}

type handoffDialTarget struct {
	routingKey       string
	serverPubCertPEM string
	callerCert       *tls.Certificate
}

// WithFiberHandoffContext tags ctx with a handoff Fiber's SNI routing key and
// public X.509 server certificate PEM so Router transports and DialFiber
// connect over mutual TLS.
func WithFiberHandoffContext(ctx context.Context, routingKey, serverPubCertPEM string) context.Context {
	return WithFiberHandoffCertContext(ctx, routingKey, serverPubCertPEM, nil)
}

// WithFiberHandoffCertContext tags ctx with a handoff Fiber's SNI routing key,
// public X.509 server certificate PEM, and optional captured caller client
// certificate (pinned at Clone time so cert-manager renewals do not break
// in-flight handoff fibers).
func WithFiberHandoffCertContext(
	ctx context.Context,
	routingKey, serverPubCertPEM string,
	callerCert *tls.Certificate,
) context.Context {
	if routingKey == "" {
		return ctx
	}
	return context.WithValue(ctx, fiberHandoffKey{}, handoffDialTarget{
		routingKey:       routingKey,
		serverPubCertPEM: serverPubCertPEM,
		callerCert:       callerCert,
	})
}

// DialFiber opens a connection to endpointHostPort, using plaintext TCP for
// direct grants (routingKey == "") and SNI-routed TLS 1.3 mTLS verified
// against serverPubCertPEM for handoff grants.
func (router *Router) DialFiber(
	ctx context.Context,
	endpointHostPort, routingKey, serverPubCertPEM string,
) (net.Conn, error) {
	return router.DialFiberWithCert(ctx, endpointHostPort, routingKey, serverPubCertPEM, nil)
}

// DialFiberWithCert is DialFiber using callerCert when non-nil and falling
// back to router.ClientCert otherwise.
func (router *Router) DialFiberWithCert(
	ctx context.Context,
	endpointHostPort, routingKey, serverPubCertPEM string,
	callerCert *tls.Certificate,
) (net.Conn, error) {
	base := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if routingKey == "" {
		return base.DialContext(ctx, "tcp", endpointHostPort)
	}
	var cert tls.Certificate
	switch {
	case callerCert != nil && len(callerCert.Certificate) > 0:
		cert = *callerCert
	case router != nil && router.ClientCert != nil:
		var err error
		cert, err = router.ClientCert()
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("router handoff client certificate is not configured")
	}
	block, _ := pem.Decode([]byte(serverPubCertPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return nil, errors.New("handoff fiber is missing valid server public certificate")
	}
	pubCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse handoff server public certificate: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(pubCert)
	expectedDER := pubCert.Raw
	d := tls.Dialer{
		NetDialer: base,
		Config: &tls.Config{
			ServerName:   routingKey + handoff.Suffix,
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			RootCAs:      roots,
			Certificates: []tls.Certificate{cert},
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 || !bytes.Equal(raw[0], expectedDER) {
					return handoff.ErrKeyMismatch
				}
				return nil
			},
		},
	}
	return d.DialContext(ctx, "tcp", endpointHostPort)
}

const fiberPoolSuffix = ".fiber.invalid:80"

func encodeFiberPoolHost(fiberID, actualHostPort string) string {
	idSum := sha256.Sum256([]byte(fiberID))
	addrHex := hex.EncodeToString([]byte(actualHostPort))
	var b strings.Builder
	fmt.Fprintf(&b, "f-%x", idSum[:8])
	for len(addrHex) > 60 {
		b.WriteByte('.')
		b.WriteString(addrHex[:60])
		addrHex = addrHex[60:]
	}
	if len(addrHex) > 0 {
		b.WriteByte('.')
		b.WriteString(addrHex)
	}
	b.WriteString(fiberPoolSuffix)
	return b.String()
}

func decodeFiberPoolAddr(addr string) string {
	trimmed, ok := strings.CutSuffix(addr, fiberPoolSuffix)
	if !ok {
		return addr
	}
	_, rest, ok := strings.Cut(trimmed, ".")
	if !ok || rest == "" {
		return addr
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(rest, ".", ""))
	if err != nil || len(raw) == 0 {
		return addr
	}
	return string(raw)
}

func newCachedSafeDialer(router *Router) func(context.Context, string, string) (net.Conn, error) {
	base := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if idleOnly, _ := ctx.Value(idleOnlyDialKey{}).(bool); idleOnly {
			return nil, errCachedEndpointNeedsVerify
		}
		actualAddr := decodeFiberPoolAddr(addr)
		if target, ok := ctx.Value(fiberHandoffKey{}).(handoffDialTarget); ok && target.routingKey != "" {
			return router.DialFiberWithCert(ctx, actualAddr, target.routingKey, target.serverPubCertPEM, target.callerCert)
		}
		return base.DialContext(ctx, network, actualAddr)
	}
}

type preserveOnVerifyBody struct {
	io.ReadCloser
	wasRead atomic.Bool
}

func (b *preserveOnVerifyBody) Read(p []byte) (int, error) {
	b.wasRead.Store(true)
	return b.ReadCloser.Read(p)
}

func (b *preserveOnVerifyBody) Close() error {
	return nil
}

func newHTTP1Transport(router *Router) http.RoundTripper {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = newCachedSafeDialer(router)
	transport.MaxIdleConns = 2048
	transport.MaxIdleConnsPerHost = maxIdleConnectionsPerFiber
	transport.IdleConnTimeout = 90 * time.Second
	return transport
}

type clientCertProvider interface {
	ClientCertificate() (tls.Certificate, error)
}

func NewRouter(homes HomeResolver, routesDir string) (*Router, error) {
	router := &Router{
		homes: homes, routesDir: routesDir,
		revisions:      make(map[string]RevisionRoute),
		generations:    make(map[string]uint64),
		pools:          make(map[string]*routerPool),
		drainingPools:  make(map[string]map[*routerPool]struct{}),
		AcquireTimeout: DefaultAcquireTimeout,
		requests:       newRequestTracker(),
	}
	if certSource, ok := homes.(clientCertProvider); ok {
		router.ClientCert = certSource.ClientCertificate
	}
	router.transport = tracedTransport(newHTTP1Transport(router))
	router.h2cTransport = tracedTransport(
		newH2CTransport(router),
		otelhttp.WithSpanNameFormatter(func(_ string, request *http.Request) string {
			return request.Method + " Fiber"
		}),
	)
	router.readyGate.Store(routesDir != "")
	if routesDir != "" {
		if err := router.Reload(); err != nil {
			homes.Close()
			return nil, err
		}
	}
	return router, nil
}

type upgradeCloseWriter interface {
	CloseWrite() error
}

type upgradeCloseWriteCapture struct {
	closeWriter upgradeCloseWriter
}

type upgradeCloseWriteCaptureKey struct{}

type upgradeCloseWriteTransport struct {
	transport http.RoundTripper
}

func (transport upgradeCloseWriteTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	fiberID, _ := request.Context().Value(fiberPoolIDKey{}).(string)
	handoffTarget, hasHandoff := request.Context().Value(fiberHandoffKey{}).(handoffDialTarget)
	if (fiberID != "" || (hasHandoff && handoffTarget.routingKey != "")) && request.URL != nil && request.URL.Host != "" {
		poolKey := fiberID
		if hasHandoff && handoffTarget.routingKey != "" {
			pubSum := sha256.Sum256([]byte(handoffTarget.serverPubCertPEM))
			poolKey = fmt.Sprintf("%s\x00%s\x00%x", fiberID, handoffTarget.routingKey, pubSum[:8])
			if handoffTarget.callerCert != nil && len(handoffTarget.callerCert.Certificate) > 0 {
				certSum := sha256.Sum256(handoffTarget.callerCert.Certificate[0])
				poolKey += fmt.Sprintf("\x00%x", certSum[:8])
			}
		}
		actualHost := request.URL.Host
		cloned := request.Clone(request.Context())
		if cloned.Host == "" {
			cloned.Host = actualHost
		}
		cloned.URL.Host = encodeFiberPoolHost(poolKey, actualHost)
		request = cloned
	}
	response, err := transport.transport.RoundTrip(request)
	if err != nil || response == nil || response.StatusCode != http.StatusSwitchingProtocols {
		return response, err
	}
	capture, _ := request.Context().Value(upgradeCloseWriteCaptureKey{}).(*upgradeCloseWriteCapture)
	if capture != nil {
		capture.closeWriter, _ = response.Body.(upgradeCloseWriter)
	}
	return response, nil
}

type tracedRoundTripper struct {
	transport http.RoundTripper
}

type tracedUpgradeBody struct {
	io.ReadCloser
	writer      io.Writer
	closeWriter upgradeCloseWriter
}

func (body *tracedUpgradeBody) Write(data []byte) (int, error) {
	return body.writer.Write(data)
}

func (body *tracedUpgradeBody) CloseWrite() error {
	return body.closeWriter.CloseWrite()
}

func (transport *tracedRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Header.Get("Upgrade") == "" {
		return transport.transport.RoundTrip(request)
	}
	capture := new(upgradeCloseWriteCapture)
	request = request.WithContext(
		context.WithValue(request.Context(), upgradeCloseWriteCaptureKey{}, capture),
	)
	response, err := transport.transport.RoundTrip(request)
	if err != nil || response == nil || response.StatusCode != http.StatusSwitchingProtocols ||
		capture.closeWriter == nil {
		return response, err
	}
	writer, ok := response.Body.(io.Writer)
	if !ok {
		writer, ok = capture.closeWriter.(io.Writer)
	}
	if !ok {
		_ = response.Body.Close()
		return nil, fmt.Errorf("traced upgrade response body %T is not writable", response.Body)
	}
	response.Body = &tracedUpgradeBody{
		ReadCloser:  response.Body,
		writer:      writer,
		closeWriter: capture.closeWriter,
	}
	return response, nil
}

func tracedTransport(transport http.RoundTripper, options ...otelhttp.Option) http.RoundTripper {
	return &tracedRoundTripper{
		transport: otelhttp.NewTransport(
			upgradeCloseWriteTransport{transport: transport},
			options...,
		),
	}
}

func newH2CTransport(router *Router) http.RoundTripper {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = newCachedSafeDialer(router)
	transport.MaxIdleConns = 2048
	transport.MaxIdleConnsPerHost = maxIdleConnectionsPerFiber
	transport.IdleConnTimeout = 90 * time.Second
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetUnencryptedHTTP2(true)
	return transport
}

// SetRevisions replaces the active Revision routes directly from Kubernetes
// Revision resources without reading a projected ConfigMap directory.
func (router *Router) SetRevisions(revisions map[string]RevisionRoute) {
	valid := make(map[string]RevisionRoute, len(revisions))
	for key, rev := range revisions {
		if err := rev.Validate(); err != nil {
			log.Printf("Revision route %s: %v", key, err)
			continue
		}
		valid[rev.Namespace+"/"+rev.Revision] = rev
	}
	router.applyRevisions(valid)
}

func (router *Router) Reload() error {
	if router.routesDir == "" {
		return nil
	}
	return router.reload(os.ReadFile)
}

func (router *Router) reload(readFile func(string) ([]byte, error)) error {
	for range 3 {
		directory, generation, err := projectedRoutesDirectory(router.routesDir)
		if err != nil {
			return err
		}
		revisions, scanErr := readRevisionRoutes(directory, readFile)
		_, current, err := projectedRoutesDirectory(router.routesDir)
		if err != nil {
			return err
		}
		if current != generation {
			continue
		}
		if scanErr != nil {
			return scanErr
		}
		router.applyRevisions(revisions)
		return nil
	}
	return fmt.Errorf("route metadata projection changed during reload")
}

func projectedRoutesDirectory(routesDir string) (string, string, error) {
	generation, err := os.Readlink(filepath.Join(routesDir, "..data"))
	if errors.Is(err, os.ErrNotExist) {
		return routesDir, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("read route metadata projection: %w", err)
	}
	if generation == "" || filepath.IsAbs(generation) || filepath.Base(generation) != generation {
		return "", "", fmt.Errorf("route metadata projection has invalid generation %q", generation)
	}
	return filepath.Join(routesDir, generation), generation, nil
}

func readRevisionRoutes(directory string, readFile func(string) ([]byte, error)) (map[string]RevisionRoute, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	revisions := map[string]RevisionRoute{}
	sources := map[string]string{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := readFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			log.Printf("read route metadata %s: %v", entry.Name(), err)
			continue
		}
		var metadata struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(data, &metadata); err != nil {
			log.Printf("decode route metadata %s: %v", entry.Name(), err)
			continue
		}
		if metadata.Kind != "revision" {
			log.Printf("route metadata %s is not a Revision", entry.Name())
			continue
		}
		var revision RevisionRoute
		if err := json.Unmarshal(data, &revision); err != nil {
			log.Printf("decode Revision route %s: %v", entry.Name(), err)
			continue
		}
		if err := revision.Validate(); err != nil {
			log.Printf("Revision route %s: %v", entry.Name(), err)
			continue
		}
		key := revision.Namespace + "/" + revision.Revision
		if source, exists := sources[key]; exists {
			log.Printf("duplicate Revision route %q in %s and %s; skipping all files for this Revision", key, source, entry.Name())
			delete(revisions, key)
			continue
		}
		// Keep the first source even after a duplicate removes the route,
		// so a third copy cannot make an ambiguous Revision valid again.
		sources[key] = entry.Name()
		revisions[key] = revision
	}
	return revisions, nil
}

func (router *Router) applyRevisions(revisions map[string]RevisionRoute) {
	retain := map[string]bool{}
	routed := map[string]bool{}
	idle := map[string]time.Duration{}
	slotCaps := map[string]int64{}
	slotTargets := map[string]float64{}
	for key, revision := range revisions {
		if revision.Routed {
			retain[key] = true
			routed[key] = true
			execution, _ := (project.Manifest{Execution: &revision.Execution}).EffectiveExecution()
			idle[key], _ = time.ParseDuration(execution.IdleTimeout)
			slotCaps[key] = revision.SlotConcurrency(execution)
			slotTargets[key] = revision.SlotTarget(execution)
		}
	}
	router.mu.Lock()
	var replacedKeys []string
	for key, previous := range router.revisions {
		next, kept := revisions[key]
		uidChanged := kept && previous.UID != "" && next.UID != "" && previous.UID != next.UID
		if !kept || uidChanged {
			delete(router.generations, key)
			delete(router.drainingPools, key)
			forgetRevision(previous.Namespace, previous.Revision)
			if uidChanged {
				replacedKeys = append(replacedKeys, key)
			}
		}
	}
	for key := range revisions {
		if _, known := router.generations[key]; !known {
			router.nextGeneration++
			router.generations[key] = router.nextGeneration
		}
	}
	var resetKeys []string
	var uidNotifies [][3]string
	for key, next := range revisions {
		previous, hadPrev := router.revisions[key]
		if (!hadPrev && next.UID != "") || (hadPrev && previous.UID != "" && next.UID != "" && previous.UID != next.UID) {
			resetKeys = append(resetKeys, key)
			uidNotifies = append(uidNotifies, [3]string{next.Namespace, next.Revision, next.UID})
		}
	}
	type revisionResetter interface {
		Reset(namespace, name string)
	}
	for _, key := range resetKeys {
		if ns, revName, ok := strings.Cut(key, "/"); ok {
			if resetter, hasReset := router.homes.(revisionResetter); hasReset {
				resetter.Reset(ns, revName)
			} else {
				router.homes.Forget(ns, revName, "")
			}
		}
	}
	router.revisions = revisions
	replacedSet := make(map[string]bool, len(replacedKeys))
	for _, key := range replacedKeys {
		replacedSet[key] = true
	}
	var removed []*routerPool
	for key, pool := range router.pools {
		if !retain[key] || replacedSet[key] {
			delete(router.pools, key)
			if router.generations[pool.namespace+"/"+pool.revision] != 0 {
				reuseSlots.WithLabelValues(pool.namespace, pool.revision, "busy").Set(0)
				reuseSlots.WithLabelValues(pool.namespace, pool.revision, "idle").Set(0)
				reuseSlotLimit.WithLabelValues(pool.namespace, pool.revision).Set(0)
				pool.mu.Lock()
				wasConcurrent := pool.slotCap != 1
				pool.mu.Unlock()
				if wasConcurrent && !replacedSet[key] {
					if router.drainingPools[key] == nil {
						router.drainingPools[key] = make(map[*routerPool]struct{})
					}
					router.drainingPools[key][pool] = struct{}{}
				}
			}
			removed = append(removed, pool)
			continue
		}
		pool.mu.Lock()
		pool.idle = idle[key]
		pool.slotCap = slotCaps[key]
		pool.slotTarget = slotTargets[key]
		pool.mu.Unlock()
	}
	router.mu.Unlock()
	if router.OnRevisionUIDChanged != nil {
		for _, n := range uidNotifies {
			router.OnRevisionUIDChanged(n[0], n[1], n[2])
		}
	}
	for _, pool := range removed {
		router.endPool(pool, true, time.Now())
	}
	router.homes.Retain(routed)
}

func (router *Router) Handler() http.Handler { return probe.NewHandler(router) }

// ProbeHandler serves only Knative network probes, /healthz, and /readyz
// projection checks, rejecting any reverse-proxy traffic on the admin port.
func (router *Router) ProbeHandler() http.Handler {
	return probe.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if strings.HasPrefix(request.URL.Path, "/__lampyr_config_gen/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		switch request.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
		case "/readyz":
			if !router.readyGate.Load() {
				http.Error(w, "initial route sync is pending", http.StatusServiceUnavailable)
				return
			}
			probeNamespace := request.URL.Query().Get("namespace")
			probeRevision := request.URL.Query().Get("revision")
			if probeNamespace != "" || probeRevision != "" {
				router.mu.RLock()
				current, exists := router.revisions[probeNamespace+"/"+probeRevision]
				router.mu.RUnlock()
				if !exists || current.Version() != request.URL.Query().Get("version") {
					http.Error(w, "Revision projection is not current", http.StatusServiceUnavailable)
					return
				}
			}
			fmt.Fprintln(w, "ready")
		default:
			http.NotFound(w, request)
		}
	}))
}

func (router *Router) Run(ctx context.Context) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if router.routesDir != "" {
				if err := router.Reload(); err != nil {
					log.Printf("reload protected routes: %v", err)
				}
			}
			router.mu.RLock()
			pools := make([]*routerPool, 0, len(router.pools))
			for _, pool := range router.pools {
				pools = append(pools, pool)
			}
			router.mu.RUnlock()
			for _, pool := range pools {
				router.endPool(pool, false, now)
			}
		}
	}
}

func pruneWatchWatermarksLocked(pool *routerPool) {
	if len(pool.minWatchSeq) == 0 {
		return
	}
	if len(pool.slots) == 0 {
		clear(pool.minWatchSeq)
		return
	}
	for key := range pool.minWatchSeq {
		needed := false
		for _, slot := range pool.slots {
			if homeIdentityKey(slot.client) == key.client && slot.grantUID == key.grantUID && slot.watchEpoch == key.epoch {
				needed = true
				break
			}
		}
		if !needed {
			delete(pool.minWatchSeq, key)
		}
	}
}

func (router *Router) endPool(pool *routerPool, closePool bool, now time.Time) {
	pool.mu.Lock()
	pool.closed = pool.closed || closePool
	var waiters []*slotWaiter
	if pool.closed {
		waiters = pool.waiters
		pool.waiters = nil
	}
	var released []slotRelease
	retained := pool.slots[:0]
	for _, slot := range pool.slots {
		if slot.active == 0 && slot.flight == nil && (pool.closed || slot.dead || now.Sub(slot.lastUse) >= pool.idle) {
			released = append(released, pool.releaseForLocked(slot))
		} else {
			retained = append(retained, slot)
		}
	}
	pool.slots = retained
	pruneWatchWatermarksLocked(pool)
	pool.syncBusyLocked()
	pool.mu.Unlock()
	for _, waiter := range waiters {
		close(waiter.ch)
	}
	router.observeReusePool(pool)
	for _, rel := range released {
		router.endSlotLater(rel)
	}
}

func (router *Router) notifySlotDrained(rel slotRelease) {
	if router == nil || router.OnReuseSlotDrained == nil ||
		rel.session == "" || rel.namespace == "" || rel.revision == "" {
		return
	}
	router.releaseMu.Lock()
	closing := router.closing
	router.releaseMu.Unlock()
	if !closing {
		router.OnReuseSlotDrained(rel.namespace, rel.revision)
	}
}

func (router *Router) finishEndSlot(rel slotRelease) {
	router.release(rel)
	drop(rel.client)
}

// endSlotLater is endSlot in the background, so a frozen home, whose
// release takes its whole timeout, holds up neither a request nor the
// reload loop's sweeps.
func (router *Router) endSlotLater(rel slotRelease) {
	if rel.client == nil {
		return
	}
	router.notifySlotDrained(rel)
	if !router.enter() {
		router.finishEndSlot(rel)
		return
	}
	go func() {
		defer router.releases.Done()
		router.finishEndSlot(rel)
	}()
}

// enter joins releases, unless Close has begun.
func (router *Router) enter() bool {
	router.releaseMu.Lock()
	defer router.releaseMu.Unlock()
	if router.closing {
		return false
	}
	router.releases.Add(1)
	return true
}

// endSlot releases a slot's fiber, if it has one, discards any orphaned
// parked session when Release reports NotFound, and drops the slot's hold
// on its home's connection.
func (router *Router) endSlot(rel slotRelease) {
	if rel.client == nil {
		return
	}
	router.notifySlotDrained(rel)
	router.finishEndSlot(rel)
}

// HasUnrotatedReuseSlot reports whether `namespace/revision` still has any live
// reuse slot (or in-flight initial clone) that is not pinned to `wantCallerLeafDER`.
func (router *Router) HasUnrotatedReuseSlot(namespace, revision string, wantCallerLeafDER []byte) bool {
	if router == nil || len(wantCallerLeafDER) == 0 {
		return false
	}
	router.mu.RLock()
	pool := router.pools[namespace+"/"+revision]
	router.mu.RUnlock()
	if pool == nil {
		return false
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	for _, slot := range pool.slots {
		if slot.dead {
			continue
		}
		if slot.fiber.ID == "" {
			if slot.flight != nil {
				return true
			}
			continue
		}
		if slot.fiber.RoutingKey == "" {
			continue
		}
		if slot.fiber.callerCert == nil ||
			len(slot.fiber.callerCert.Certificate) == 0 ||
			!bytes.Equal(slot.fiber.callerCert.Certificate[0], wantCallerLeafDER) {
			return true
		}
	}
	return false
}

// RetireUnmatchedReuseSlots marks busy reuse slots whose caller leaf does not
// match `wantCallerLeafDER` for pending retirement (`retireWhenIdle = true`)
// and immediately evicts any idle unmatched slots.
func (router *Router) RetireUnmatchedReuseSlots(namespace, revision string, wantCallerLeafDER []byte) {
	if len(wantCallerLeafDER) == 0 {
		return
	}
	router.RetireReuseSlotsByLeaf(namespace, revision, func(leaf []byte) bool {
		return !bytes.Equal(leaf, wantCallerLeafDER)
	})
}

// RetireReuseSlotsByLeaf retires HANDOFF slots whose leaf matches retire.
// The predicate runs under the pool lock and must not call the router.
func (router *Router) RetireReuseSlotsByLeaf(namespace, revision string, retire func([]byte) bool) {
	if router == nil {
		return
	}
	router.mu.RLock()
	pool := router.pools[namespace+"/"+revision]
	router.mu.RUnlock()
	if pool == nil {
		return
	}
	var idleReleases []slotRelease
	pool.mu.Lock()
	if !pool.closed {
		kept := pool.slots[:0]
		for _, slot := range pool.slots {
			if slot.dead {
				kept = append(kept, slot)
				continue
			}
			var leaf []byte
			if cert := slot.fiber.callerCert; cert != nil && len(cert.Certificate) > 0 {
				leaf = cert.Certificate[0]
			}
			if slot.fiber.ID == "" || slot.fiber.RoutingKey == "" || !retire(leaf) {
				kept = append(kept, slot)
				continue
			}
			if slot.active == 0 && slot.flight == nil {
				slot.dead = true
				idleReleases = append(idleReleases, pool.releaseForLocked(slot))
				continue
			}
			slot.retireWhenIdle = true
			kept = append(kept, slot)
		}
		pool.slots = kept
		if len(idleReleases) > 0 {
			pruneWatchWatermarksLocked(pool)
			pool.syncBusyLocked()
		}
	}
	pool.mu.Unlock()
	if len(idleReleases) > 0 {
		router.observeReusePool(pool)
		for _, rel := range idleReleases {
			router.endSlotLater(rel)
		}
	}
}

// LiveReuseServerPubCerts returns the public X.509 server certificate PEMs
// held by live reuse slots in `namespace/revision` matching `expectedUID`
// (when non-empty).
func (router *Router) LiveReuseServerPubCerts(namespace, revision, expectedUID string) []string {
	if router == nil {
		return nil
	}
	router.mu.RLock()
	pool := router.pools[namespace+"/"+revision]
	router.mu.RUnlock()
	if pool == nil || (expectedUID != "" && pool.revisionUID != "" && pool.revisionUID != expectedUID) {
		return nil
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	var out []string
	for _, slot := range pool.slots {
		if !slot.dead && slot.fiber.ID != "" && slot.fiber.serverPubCertPEM != "" {
			out = append(out, slot.fiber.serverPubCertPEM)
		}
	}
	return out
}

// resetConnectBackoff has client's connection try its home again at once,
// if client has a connection that backs off.
func resetConnectBackoff(client FiberClient) {
	if connection, ok := client.(interface{ ResetConnectBackoff() }); ok {
		connection.ResetConnectBackoff()
	}
}

func hold(client FiberClient) error {
	if held, ok := client.(heldClient); ok {
		return held.Hold()
	}
	return nil
}

func drop(client FiberClient) {
	if held, ok := client.(heldClient); ok {
		held.Drop()
	}
}

func (router *Router) release(rel slotRelease) {
	if rel.id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := rel.client.Release(ctx, rel.id, true)
	if err == nil {
		return
	}
	if !consumer.NotFound(err) {
		log.Printf("release fiber %s: %v", rel.id, err)
		return
	}
	// If fiberd parked this reuse session under pressure while the slot sat
	// idle, Release by fiberID returns NotFound and leaves the session parked
	// with no TTL; fall through to Discard by session.
	if rel.session == "" {
		return
	}
	discarder, ok := rel.client.(sessionDiscarder)
	if !ok {
		return
	}
	tok := rel.token
	if !rel.poolClosed &&
		(tok == "" || (!rel.expiresAt.IsZero() && !time.Now().Before(rel.expiresAt))) &&
		rel.namespace != "" && rel.revision != "" {
		if fresh, err := router.resolveHeld(ctx, rel.namespace, rel.revision); err == nil {
			if sameHome(fresh.Client, rel.client) && fresh.Token != "" {
				tok = fresh.Token
			}
			drop(fresh.Client)
		}
	}
	if tok == "" {
		return
	}
	if err := discarder.Discard(ctx, tok, rel.session); err != nil &&
		!consumer.NotFound(err) &&
		status.Code(err) != codes.InvalidArgument {
		log.Printf("discard session %s: %v", rel.session, err)
	}
}

func (router *Router) Close() error {
	router.mu.RLock()
	pools := make([]*routerPool, 0, len(router.pools))
	for _, pool := range router.pools {
		pools = append(pools, pool)
	}
	router.mu.RUnlock()
	for _, pool := range pools {
		router.endPool(pool, true, time.Now())
	}
	router.releaseMu.Lock()
	router.closing = true
	router.releaseMu.Unlock()
	router.releases.Wait()
	return router.homes.Close()
}

// acquire resolves a home within ctx and clones within the request's own
// context, which also tells a home that failed from a request that ended.
// The first Clone gets its own AcquireTimeout, starting after the home is
// resolved and any stale fiber let go, so a Clone that runs out of it hung
// on its home. Retries share that deadline: a Clone the home's clone rate
// limit refused waits the refusal's Retry-After and tries again, one the
// home's helper refused for restoring too many Fibers waits a moment and
// tries again, and one no home received, as when a rollout has replaced the
// grant's Pod, asks for the grant's homes again and tries the one named.
// retried, if set, is told of each retry.
type reverifyFunc func(context.Context, func(string)) (clonedFiber, bool, error)

var errRevisionChanged = errors.New("Revision changed during Fiber acquisition")

func (router *Router) acquire(ctx, request context.Context, namespace, revision string, execution project.ExecutionPolicy, retried func(reason string)) (consumer.Fiber, func(LeaseOutcome), error) {
	fiber, finish, _, err := router.acquireSlot(ctx, request, namespace, revision, execution, retried, nil)
	return fiber.Fiber, finish, err
}

func (router *Router) nextRetryGrant(
	request context.Context,
	deadline time.Time,
	namespace, revision string,
	current HomeGrant,
	err error,
	retried func(reason string),
) (HomeGrant, error, bool) {
	var reason string
	var wait time.Duration
	if after, limited := rateLimited(err); limited {
		reason, wait = retryRateLimit, jitter(after)
	} else if restoresBusy(err) {
		reason, wait = retryRestoresBusy, restoresBusyBackoff()
	} else if unsent(request, err) {
		reason = retryUnreachable
	} else {
		return HomeGrant{}, err, false
	}
	if !pause(request, deadline, wait) {
		return HomeGrant{}, err, false
	}
	failed := current.homeKey()
	retryCtx, cancel := context.WithDeadline(request, deadline)
	fresh, resolveErr := router.resolveHeld(retryCtx, namespace, revision)
	retryTimedOut := retryCtx.Err() != nil
	cancel()
	if resolveErr != nil {
		if retryTimedOut {
			return HomeGrant{}, err, false
		}
		return HomeGrant{}, resolveErr, false
	}
	if reason == retryUnreachable && fresh.homeKey() == failed {
		if !pause(request, deadline, jitter(unreachableBackoff)) {
			drop(fresh.Client)
			return HomeGrant{}, err, false
		}
		resetConnectBackoff(fresh.Client)
	}
	if retried != nil {
		retried(reason)
	}
	return fresh, nil, true
}

func (router *Router) acquireSlot(ctx, request context.Context, namespace, revision string, execution project.ExecutionPolicy, retried func(reason string), onCache func(result string)) (clonedFiber, func(LeaseOutcome), reverifyFunc, error) {
	return router.acquireSlotAtGeneration(
		ctx,
		request,
		namespace,
		revision,
		0,
		execution,
		retried,
		onCache,
	)
}

func (router *Router) acquireSlotAtGeneration(
	ctx, request context.Context,
	namespace, revision string,
	revisionGeneration uint64,
	execution project.ExecutionPolicy,
	retried func(reason string),
	onCache func(result string),
) (clonedFiber, func(LeaseOutcome), reverifyFunc, error) {
	// The request holds the connection from before its clone until its
	// fiber is released, or hands the hold to its pooled slot, so a prune
	// never closes it in between.
	grant, err := router.resolveHeld(ctx, namespace, revision)
	if err != nil {
		return clonedFiber{}, nil, nil, err
	}
	deadline := time.Now().Add(router.AcquireTimeout)
	for attempt := 0; ; attempt++ {
		fiber, finish, reverify, err := router.clone(
			request,
			deadline,
			attempt == 0,
			namespace,
			revision,
			revisionGeneration,
			execution,
			grant,
			onCache,
		)
		if err == nil {
			return fiber, finish, reverify, nil
		}
		nextGrant, finalErr, ok := router.nextRetryGrant(request, deadline, namespace, revision, grant, err, retried)
		if !ok {
			return clonedFiber{}, nil, nil, finalErr
		}
		grant = nextGrant
	}
}

// Why acquire retried a Clone, as the clone retry metric names it.
const (
	retryRateLimit    = "rate_limit"
	retryRestoresBusy = "restores_busy"
	retryUnreachable  = "home_unreachable"
)

// restoresBusyBackoff is how long a retry waits after a home's helper
// refused a Clone for restoring too many Fibers: long enough for a restore
// or two to finish, and spread so a refused burst does not come back at
// once. The helper gives no Retry-After.
func restoresBusyBackoff() time.Duration {
	return 250*time.Millisecond + rand.N(750*time.Millisecond)
}

// unreachableBackoff is how long a retry waits before it tries again a home
// no Clone reached, once a fresh answer still names it.
const unreachableBackoff = 250 * time.Millisecond

// rateLimited reports a home's clone rate limit refusing a Clone, and the
// refusal's Retry-After. fiberd sends it as the same SHED miss as memory or
// task pressure, so only its message, core.ErrRateLimit's, tells it apart.
// It limits how fast Fibers start and attach, up to 200 a second, not how
// many run, and at its refill rate it clears within a second, so the
// request waits rather than being shed.
func rateLimited(err error) (time.Duration, bool) {
	var shed *consumer.Shed
	if errors.As(err, &shed) && strings.Contains(shed.Reason, core.ErrRateLimit.Error()) {
		return max(shed.RetryAfter, time.Second), true
	}
	return 0, false
}

// unsent reports a Clone no home received (see notSent) while the request
// itself still runs. Such a Clone cannot have started a Fiber, so trying
// again cannot start a second one.
func unsent(request context.Context, err error) bool {
	var unsent *notSent
	return request.Err() == nil && errors.As(err, &unsent)
}

// jitter spreads a wait over half to one and a half times d, so the
// requests one refusal turned away do not all come back at once.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return d/2 + rand.N(d)
}

// pause waits for d unless that would reach the deadline or the request
// ends first, and reports whether to try again.
func pause(request context.Context, deadline time.Time, d time.Duration) bool {
	if !time.Now().Add(d).Before(deadline) {
		return false
	}
	if d <= 0 {
		return request.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-request.Done():
		return false
	}
}

// clone clones a Fiber on grant's home, whose connection the caller holds,
// by deadline. whole says the Clone has the whole AcquireTimeout: a retry
// that runs out of what was left of it says nothing about the home. The
// Clone's time.Until(deadline) may be taken before its connection is up:
// the client turns it back into deadline before it waits, and fiberd
// measures what is left of that from when the Clone arrives, so a slow
// connect does not give the helper more time than the request has.
func (router *Router) releaseAndWakeReplacement(pool *routerPool, destroyRel slotRelease, replacement *routerSlot, syncRelease bool) {
	if syncRelease || replacement != nil {
		router.endSlot(destroyRel)
	} else {
		router.endSlotLater(destroyRel)
	}
	if replacement == nil {
		return
	}
	var cleanup bool
	pool.mu.Lock()
	if !pool.closed && len(pool.waiters) > 0 {
		waiter := pool.waiters[0]
		pool.waiters = pool.waiters[1:]
		waiter.ch <- replacement
	} else {
		replacement.active = 0
		for index, slot := range pool.slots {
			if slot == replacement {
				pool.slots = append(pool.slots[:index], pool.slots[index+1:]...)
				break
			}
		}
		cleanup = true
	}
	pool.syncBusyLocked()
	pool.mu.Unlock()
	if cleanup {
		router.observeReusePool(pool)
	}
}

func (router *Router) returnHandedSlot(pool *routerPool, handed *routerSlot) {
	if handed == nil {
		return
	}
	var handoffDone bool
	var destroyStale bool
	var staleRel slotRelease
	var replacement *routerSlot
	pool.mu.Lock()
	if handed.retireWhenIdle && handed.active <= 1 && handed.flight == nil {
		handed.dead = true
	}
	if !pool.closed && !handed.dead {
		if next := pool.popWaiterLocked(handed, false); next != nil {
			next.ch <- handed
			handoffDone = true
		}
	}
	if !handoffDone {
		if handed.active > 0 {
			handed.active--
		}
		if (pool.closed || handed.dead) && handed.active == 0 && handed.flight == nil {
			staleRel = pool.releaseForLocked(handed)
			prefix := handed.grantUID
			if prefix == "" {
				prefix = pool.revision
			}
			for idx, slot := range pool.slots {
				if slot == handed {
					if !pool.closed && len(pool.waiters) > 0 && len(pool.slots) <= pool.limit {
						replacement = &routerSlot{
							session: fmt.Sprintf("%s-%d", prefix, router.sequence.Add(1)),
							active:  1,
						}
						pool.slots[idx] = replacement
					} else {
						pool.slots = append(pool.slots[:idx], pool.slots[idx+1:]...)
					}
					break
				}
			}
			destroyStale = true
			pruneWatchWatermarksLocked(pool)
		}
		pool.syncBusyLocked()
	}
	pool.mu.Unlock()
	if !handoffDone {
		router.observeReusePool(pool)
		if destroyStale {
			router.releaseAndWakeReplacement(pool, staleRel, replacement, false)
		}
	}
}

func (router *Router) cloneReuseSlot(
	request context.Context,
	deadline time.Time,
	whole bool,
	waited bool,
	slotCap int64,
	namespace, revision string,
	grant HomeGrant,
	pool *routerPool,
	selected *routerSlot,
) (clonedFiber, bool, error) {
	var preEpoch, preDepartures uint64
	var preOK bool
	if snapper, ok := grant.Client.(watchSnapshotter); ok {
		if preSt, live := snapper.WatchSnapshot(grant.UID); live && preSt.Parked == 0 && preSt.Latest.Seq >= uint64(preSt.Running) {
			preEpoch = preSt.Latest.Epoch
			preDepartures = preSt.Latest.Seq - uint64(preSt.Running)
			preOK = true
		}
	}
	cloneParent := request
	if slotCap != 1 {
		// Shared reuse slots may have concurrent followers waiting on ready;
		// prevent one early-disconnecting caller from canceling their shared Clone.
		cloneParent = context.Background()
	}
	cloneCtx, cancel := context.WithDeadline(cloneParent, deadline)
	fiber, cloneErr := cloneWithCert(cloneCtx, grant.Client, grant.Token, selected.session, time.Until(deadline), nil)
	waitExhausted := waited && cloneCtx.Err() != nil
	cut := (!whole || waited || request.Err() != nil) && (cloneCtx.Err() != nil || request.Err() != nil)
	cancel()
	if cloneErr != nil {
		pool.mu.Lock()
		hasExistingFiber := selected.fiber.ID != ""
		if !hasExistingFiber && fiber.ID != "" {
			selected.fiber.ID = fiber.ID
			selected.grantUID = grant.UID
			selected.token = grant.Token
			selected.expiresAt = grant.ExpiresAt
		}
		pruneWatchWatermarksLocked(pool)
		pool.mu.Unlock()
		if !cut {
			router.forgetHome(request, namespace, revision, grant, cloneErr)
		}
		keepRunning := backpressure(cloneErr) || (waitExhausted && hasExistingFiber)
		return clonedFiber{}, keepRunning, cloneErr
	}
	pool.mu.Lock()
	if pool.minWatchSeq == nil {
		pool.minWatchSeq = make(map[watchSeqKey]uint64)
	}
	seqKey := watchSeqKey{client: homeIdentityKey(grant.Client), grantUID: grant.UID, epoch: fiber.Fence.Epoch}
	if fiber.Fence.Seq > pool.minWatchSeq[seqKey] {
		pool.minWatchSeq[seqKey] = fiber.Fence.Seq
	}
	for _, other := range pool.slots {
		if other != selected && other.grantUID == grant.UID && sameEndpointTarget(other.fiber.Fiber, fiber.Fiber) {
			other.endpointVerified = false
		}
	}
	if fiber.serverPubCertPEM == "" &&
		selected.fiber.serverPubCertPEM != "" &&
		(fiber.ServerKeySHA256 == "" || selected.fiber.ServerKeySHA256 == fiber.ServerKeySHA256) {
		fiber.serverPubCertPEM = selected.fiber.serverPubCertPEM
	}
	if fiber.Kind == consumer.Attach &&
		selected.fiber.callerCert != nil &&
		selected.fiber.ID == fiber.ID &&
		selected.fiber.RoutingKey != "" &&
		selected.fiber.RoutingKey == fiber.RoutingKey {
		fiber.callerCert = selected.fiber.callerCert
	}
	selected.grantUID = grant.UID
	selected.fiber = fiber
	selected.token = grant.Token
	selected.expiresAt = grant.ExpiresAt
	selected.watchEpoch = fiber.Fence.Epoch
	selected.watchSeq = fiber.Fence.Seq
	selected.departures = preDepartures
	selected.departuresKnown = preOK && preEpoch == fiber.Fence.Epoch
	selected.endpointVerified = true
	pruneWatchWatermarksLocked(pool)
	pool.mu.Unlock()
	if router.OnHandoffPubCert != nil && fiber.RoutingKey != "" && fiber.serverPubCertPEM != "" {
		router.OnHandoffPubCert(namespace, revision, pool.revisionUID, fiber.serverPubCertPEM, fiber.callerCert)
	}
	return fiber, true, nil
}

func (router *Router) completeFlight(
	pool *routerPool,
	selected *routerSlot,
	fl *cloneFlight,
	slotCap int64,
	fallbackPrefix string,
	fiber clonedFiber,
	keep bool,
	err error,
) {
	var shouldRelease bool
	var destroyRel slotRelease
	var replacement *routerSlot
	pool.mu.Lock()
	fl.fiber = fiber
	fl.err = err
	fl.keep = keep
	selected.flight = nil
	selected.lastUse = time.Now()
	if selected.retireWhenIdle && selected.active == 0 {
		selected.dead = true
	}
	if err == nil && !selected.dead && !pool.closed && fiber.Endpoint != "" {
		selected.proxying += fl.waiting
		fl.promoted = true
		for (!selected.retireWhenIdle || len(pool.slots) >= pool.limit) && slotHasCapacity(selected.active, slotCap) {
			wasIdle := selected.active == 0
			w := pool.popWaiterLocked(selected, !wasIdle)
			if w == nil {
				break
			}
			selected.active++
			w.ch <- selected
			if wasIdle && !sameHome(w.client, selected.client) {
				break
			}
		}
	} else {
		if err != nil && !keep {
			selected.dead = true
		}
		if !selected.dead && !pool.closed && selected.active == 0 {
			if w := pool.popWaiterLocked(selected, false); w != nil {
				selected.active++
				w.ch <- selected
			}
		}
	}
	if (pool.closed || selected.dead) && selected.active == 0 {
		shouldRelease = true
		destroyRel = pool.releaseForLocked(selected)
		prefix := selected.grantUID
		if prefix == "" {
			prefix = fallbackPrefix
		}
		if prefix == "" {
			prefix = pool.revision
		}
		for idx, slot := range pool.slots {
			if slot == selected {
				if !pool.closed && len(pool.waiters) > 0 && len(pool.slots) <= pool.limit {
					replacement = &routerSlot{
						session: fmt.Sprintf("%s-%d", prefix, router.sequence.Add(1)),
						active:  1,
					}
					pool.slots[idx] = replacement
				} else {
					pool.slots = append(pool.slots[:idx], pool.slots[idx+1:]...)
				}
				break
			}
		}
		pruneWatchWatermarksLocked(pool)
	}
	errSession := selected.session
	close(fl.done)
	pool.syncBusyLocked()
	pool.mu.Unlock()
	router.observeReusePool(pool)
	if shouldRelease {
		router.releaseAndWakeReplacement(pool, destroyRel, replacement, false)
	} else if err != nil {
		router.notifySlotDrained(slotRelease{
			namespace: pool.namespace,
			revision:  pool.revision,
			session:   errSession,
		})
	}
}

func (router *Router) clone(
	request context.Context,
	deadline time.Time,
	whole bool,
	namespace, revision string,
	revisionGeneration uint64,
	execution project.ExecutionPolicy,
	grant HomeGrant,
	onCache func(string),
) (clonedFiber, func(LeaseOutcome), reverifyFunc, error) {
	poolKey := namespace + "/" + revision
	if execution.Mode == project.ExecutionFresh {
		router.mu.RLock()
		currentGeneration := router.generations[poolKey]
		revUID := router.revisions[poolKey].UID
		router.mu.RUnlock()
		if revisionGeneration != 0 && currentGeneration != revisionGeneration {
			drop(grant.Client)
			return clonedFiber{}, nil, nil, errRevisionChanged
		}
		cloneCtx, cancel := context.WithDeadline(request, deadline)
		fiber, err := cloneWithCert(cloneCtx, grant.Client, grant.Token, "", time.Until(deadline), nil)
		cut := !whole && cloneCtx.Err() != nil
		cancel()
		if err != nil {
			drop(grant.Client)
			if !cut {
				router.forgetHome(request, namespace, revision, grant, err)
			}
			return clonedFiber{}, nil, nil, err
		}
		router.mu.RLock()
		currentGeneration = router.generations[poolKey]
		curUID := router.revisions[poolKey].UID
		router.mu.RUnlock()
		if (revisionGeneration != 0 && currentGeneration != revisionGeneration) || (revUID != "" && curUID != revUID) {
			router.endSlot(slotRelease{client: grant.Client, id: fiber.ID})
			return clonedFiber{}, nil, nil, errRevisionChanged
		}
		if router.OnHandoffPubCert != nil && fiber.RoutingKey != "" && fiber.serverPubCertPEM != "" {
			router.OnHandoffPubCert(namespace, revision, revUID, fiber.serverPubCertPEM, fiber.callerCert)
		}
		return fiber, func(LeaseOutcome) { router.endSlot(slotRelease{client: grant.Client, id: fiber.ID}) }, nil, nil
	}
	idle, err := time.ParseDuration(execution.IdleTimeout)
	if err != nil {
		drop(grant.Client)
		return clonedFiber{}, nil, nil, err
	}
	if router.CacheReuseEndpoints {
		if starter, ok := grant.Client.(watchStarter); ok {
			starter.EnsureWatch()
		}
	}
	router.mu.Lock()
	if revisionGeneration != 0 && router.generations[poolKey] != revisionGeneration {
		router.mu.Unlock()
		drop(grant.Client)
		return clonedFiber{}, nil, nil, errRevisionChanged
	}
	slotCap := int64(1)
	slotTarget := 1.0
	var revUID string
	if rev, ok := router.revisions[poolKey]; ok {
		slotCap = rev.SlotConcurrency(execution)
		slotTarget = rev.SlotTarget(execution)
		revUID = rev.UID
	}
	pool := router.pools[poolKey]
	if pool == nil {
		pool = &routerPool{
			namespace:   namespace,
			revision:    revision,
			revisionUID: revUID,
			idle:        idle,
			slotCap:     slotCap,
			slotTarget:  slotTarget,
		}
		router.pools[poolKey] = pool
	}
	router.mu.Unlock()
	pool.mu.Lock()
	if pool.closed {
		pool.mu.Unlock()
		drop(grant.Client)
		return clonedFiber{}, nil, nil, fmt.Errorf("revision is draining")
	}
	var selected *routerSlot
	waited := false
selectSlot:
	for {
		if pool.closed {
			pool.mu.Unlock()
			drop(grant.Client)
			return clonedFiber{}, nil, nil, fmt.Errorf("revision is draining")
		}
		pool.limit = grant.MaxFibers
		pool.slotCap = slotCap
		pool.slotTarget = slotTarget
		for !pool.closed && len(pool.waiters) > 0 && len(pool.slots) < grant.MaxFibers {
			head := pool.waiters[0]
			pool.waiters = pool.waiters[1:]
			grown := &routerSlot{
				session: fmt.Sprintf("%s-%d", grant.UID, router.sequence.Add(1)),
				active:  1,
			}
			pool.slots = append(pool.slots, grown)
			head.ch <- grown
		}
		selected = nil
		for _, slot := range pool.slots {
			if slot.dead || !slotHasCapacity(slot.active, slotCap) {
				continue
			}
			if (slot.active > 0 || slot.flight != nil) && !sameHome(slot.client, grant.Client) {
				continue
			}
			if selected == nil ||
				(selected.retireWhenIdle && !slot.retireWhenIdle) ||
				(selected.retireWhenIdle == slot.retireWhenIdle && (slot.active < selected.active ||
					(slot.active == selected.active && slot.endpointVerified && !selected.endpointVerified))) {
				selected = slot
			}
		}
		if selected != nil {
			wouldExceedTarget := pool.wouldExceedTargetLocked(slotTarget)
			preferFreshOverRetiring := selected.retireWhenIdle && len(pool.waiters) == 0 && len(pool.slots) < grant.MaxFibers
			if !preferFreshOverRetiring && (!wouldExceedTarget || len(pool.waiters) > 0 || len(pool.slots) >= grant.MaxFibers) {
				selected.active++
				break selectSlot
			}
		}
		if len(pool.waiters) == 0 && len(pool.slots) < grant.MaxFibers {
			selected = &routerSlot{
				session: fmt.Sprintf("%s-%d", grant.UID, router.sequence.Add(1)),
				active:  1,
			}
			pool.slots = append(pool.slots, selected)
			break selectSlot
		}
		maxWaiters := max(grant.MaxFibers*16, 1024)
		if len(pool.waiters) >= maxWaiters || !time.Now().Before(deadline) {
			pool.syncBusyLocked()
			pool.mu.Unlock()
			drop(grant.Client)
			return clonedFiber{}, nil, nil, &consumer.Shed{RetryAfter: time.Second}
		}
		waiter := &slotWaiter{ch: make(chan *routerSlot, 1), client: grant.Client}
		pool.waiters = append(pool.waiters, waiter)
		pool.syncBusyLocked()
		pool.mu.Unlock()

		waitCtx, cancelWait := context.WithDeadline(request, deadline)
		select {
		case slot, ok := <-waiter.ch:
			expired := waitCtx.Err() != nil || !time.Now().Before(deadline)
			cancelWait()
			if !ok || slot == nil {
				drop(grant.Client)
				return clonedFiber{}, nil, nil, fmt.Errorf("revision is draining")
			}
			if expired {
				router.returnHandedSlot(pool, slot)
				drop(grant.Client)
				if request.Err() != nil {
					return clonedFiber{}, nil, nil, request.Err()
				}
				return clonedFiber{}, nil, nil, &consumer.Shed{RetryAfter: time.Second}
			}
			selected = slot
			waited = true
			// Re-resolve after waiting so a grant or home refreshed while queued
			// is adopted rather than discarding a slot already on the new home.
			refreshCtx, cancelRefresh := context.WithDeadline(request, deadline)
			freshGrant, refreshErr := router.resolveHeld(refreshCtx, namespace, revision)
			refreshExpired := refreshCtx.Err() != nil
			cancelRefresh()
			if refreshErr != nil {
				router.returnHandedSlot(pool, selected)
				drop(grant.Client)
				if request.Err() != nil {
					return clonedFiber{}, nil, nil, request.Err()
				}
				if refreshExpired {
					return clonedFiber{}, nil, nil, &consumer.Shed{RetryAfter: time.Second}
				}
				return clonedFiber{}, nil, nil, refreshErr
			}
			if request.Err() != nil || !time.Now().Before(deadline) {
				router.returnHandedSlot(pool, selected)
				drop(freshGrant.Client)
				drop(grant.Client)
				if request.Err() != nil {
					return clonedFiber{}, nil, nil, request.Err()
				}
				return clonedFiber{}, nil, nil, &consumer.Shed{RetryAfter: time.Second}
			}
			if router.CacheReuseEndpoints {
				if starter, ok := freshGrant.Client.(watchStarter); ok {
					starter.EnsureWatch()
				}
			}
			pool.mu.Lock()
			if selected.dead || pool.closed {
				pool.mu.Unlock()
				router.returnHandedSlot(pool, selected)
				drop(grant.Client)
				grant = freshGrant
				pool.mu.Lock()
				continue selectSlot
			}
			if selected.client == nil || sameHome(selected.client, freshGrant.Client) || (selected.active == 1 && selected.flight == nil) {
				drop(grant.Client)
				grant = freshGrant
				break selectSlot
			}
			// Shared active slot is pinned to an older home that cannot switch
			// until its seats drain; return our seat and reselect with freshGrant.
			pool.mu.Unlock()
			router.returnHandedSlot(pool, selected)
			drop(grant.Client)
			grant = freshGrant
			pool.mu.Lock()
			continue selectSlot
		case <-waitCtx.Done():
			cancelWait()
			pool.mu.Lock()
			for i, w := range pool.waiters {
				if w == waiter {
					pool.waiters = append(pool.waiters[:i], pool.waiters[i+1:]...)
					break
				}
			}
			var handed *routerSlot
			select {
			case s, ok := <-waiter.ch:
				if ok && s != nil {
					handed = s
				}
			default:
			}
			pool.mu.Unlock()
			router.returnHandedSlot(pool, handed)
			drop(grant.Client)
			if request.Err() != nil {
				return clonedFiber{}, nil, nil, request.Err()
			}
			return clonedFiber{}, nil, nil, &consumer.Shed{RetryAfter: time.Second}
		}
	}
	// A slot's session lives on the home it was first cloned on, and the
	// slot holds that home's connection for as long as it keeps the
	// session. Once that home is no longer the one served, its fiber is
	// released there and the slot starts a new session, so no session runs
	// on two homes.
	var staleRel slotRelease
	if selected.client != nil && !sameHome(selected.client, grant.Client) && selected.active == 1 && selected.flight == nil {
		staleRel = pool.releaseForLocked(selected)
		selected.session = fmt.Sprintf("%s-%d", grant.UID, router.sequence.Add(1))
		selected.grantUID = ""
		selected.fiber, selected.client = clonedFiber{}, nil
		selected.token, selected.expiresAt = "", time.Time{}
		selected.watchEpoch, selected.watchSeq, selected.departures = 0, 0, 0
		selected.departuresKnown, selected.endpointVerified = false, false
	}
	if selected.client != nil && !sameHome(selected.client, grant.Client) {
		pool.mu.Unlock()
		router.returnHandedSlot(pool, selected)
		drop(grant.Client)
		return clonedFiber{}, nil, nil, &consumer.Shed{RetryAfter: time.Second}
	}
	// The slot keeps one hold on its home's connection: one that already
	// holds it lets go of the request's, and an empty one takes it. When
	// the same home rolled over to a renewed connection and no other seat
	// or flight is active on the slot, adopt the new connection without
	// resetting the session so the draining connection closes once idle.
	var replacedSameHome FiberClient
	held := selected.client != nil
	if !held {
		selected.client = grant.Client
	} else if selected.client != grant.Client && selected.active == 1 && selected.flight == nil {
		replacedSameHome = selected.client
		selected.client = grant.Client
		held = false
	}
	slotGrant := grant
	slotGrant.Client = selected.client
	grantUID := grant.UID
	var cachedAttempt atomic.Bool
	var seatProxying bool
	finish := func(outcome LeaseOutcome) {
		wasCached := cachedAttempt.Load()
		pool.mu.Lock()
		selected.lastUse = time.Now()
		if seatProxying && selected.proxying > 0 {
			selected.proxying--
			seatProxying = false
		}
		switch outcome {
		case LeaseInvalidateEndpoint:
			selected.endpointVerified = false
		case LeaseClientCanceled:
			if slotCap == 1 {
				selected.endpointVerified = false
			}
		case LeaseUpstreamFailed:
			if wasCached {
				// A cached reuse session may have been parked under memory
				// pressure; force the next request through Clone(ATTACH) so
				// fiberd resumes or replaces it instead of killing its state.
				selected.endpointVerified = false
			}
		}
		if pool.closed ||
			outcome == LeaseDestroySlot ||
			((outcome == LeaseEvictIfIdle || selected.retireWhenIdle) && selected.active <= 1 && selected.flight == nil) ||
			(outcome == LeaseUpstreamFailed && !wasCached) {
			selected.dead = true
		} else if outcome == LeaseEvictIfIdle {
			selected.retireWhenIdle = true
		}
		if !selected.dead && slotCanHandoff(selected.active, slotCap) {
			if waiter := pool.popWaiterLocked(selected, false); waiter != nil {
				waiter.ch <- selected
				pool.mu.Unlock()
				router.observeReusePool(pool)
				return
			}
		}
		if selected.active > 0 {
			selected.active--
		}
		var shouldRelease bool
		var replacement *routerSlot
		var destroyRel slotRelease
		if selected.dead && selected.active == 0 && selected.flight == nil {
			shouldRelease = true
			destroyRel = pool.releaseForLocked(selected)
			for index, slot := range pool.slots {
				if slot == selected {
					if !pool.closed && len(pool.waiters) > 0 && len(pool.slots) <= pool.limit {
						replacement = &routerSlot{
							session: fmt.Sprintf("%s-%d", grantUID, router.sequence.Add(1)),
							active:  1,
						}
						pool.slots[index] = replacement
					} else {
						pool.slots = append(pool.slots[:index], pool.slots[index+1:]...)
					}
					break
				}
			}
			pruneWatchWatermarksLocked(pool)
		}
		pool.syncBusyLocked()
		pool.mu.Unlock()
		router.observeReusePool(pool)
		if shouldRelease {
			router.releaseAndWakeReplacement(pool, destroyRel, replacement, true)
		}
	}

	waitCloneFlight := func(fl *cloneFlight, initiator bool) (clonedFiber, func(LeaseOutcome), reverifyFunc, error) {
		select {
		case <-fl.done:
		default:
			waitCtx, cancelWait := context.WithDeadline(request, deadline)
			select {
			case <-fl.done:
				cancelWait()
			case <-waitCtx.Done():
				cancelWait()
				pool.mu.Lock()
				if selected.flight == fl {
					fl.waiting--
				} else if fl.promoted {
					seatProxying = true
				}
				pool.mu.Unlock()
				finish(LeaseOK)
				if request.Err() != nil {
					return clonedFiber{}, nil, nil, request.Err()
				}
				return clonedFiber{}, nil, nil, context.DeadlineExceeded
			}
		}
		if fl.promoted {
			seatProxying = true
		}
		pool.mu.Lock()
		dead := selected.dead || pool.closed
		pool.mu.Unlock()
		if fl.err != nil || dead || fl.fiber.Endpoint == "" {
			outcome := LeaseOK
			if initiator && fl.err != nil && !fl.keep {
				outcome = LeaseDestroySlot
			}
			finish(outcome)
			if fl.err != nil {
				return clonedFiber{}, nil, nil, fl.err
			}
			return clonedFiber{}, nil, nil, fmt.Errorf("reuse slot closed during clone")
		}
		router.observeReusePool(pool)
		f := fl.fiber
		if !initiator {
			cachedAttempt.Store(true)
			f.Kind = consumer.Attach
			if router.CacheReuseEndpoints && onCache != nil {
				onCache("hit")
			}
		}
		return f, finish, nil, nil
	}

	if selected.flight != nil {
		if request.Err() != nil || !time.Now().Before(deadline) {
			pool.mu.Unlock()
			if held {
				drop(grant.Client)
			}
			drop(replacedSameHome)
			router.endSlotLater(staleRel)
			finish(LeaseOK)
			if request.Err() != nil {
				return clonedFiber{}, nil, nil, request.Err()
			}
			return clonedFiber{}, nil, nil, context.DeadlineExceeded
		}
		fl := selected.flight
		fl.waiting++
		pool.syncBusyLocked()
		pool.mu.Unlock()
		router.observeReusePool(pool)
		if held {
			drop(grant.Client)
		}
		drop(replacedSameHome)
		router.endSlotLater(staleRel)
		return waitCloneFlight(fl, false)
	}

	now := time.Now()
	watchAllows := false
	var watchSt consumer.Status
	var watchLive bool
	if snapper, ok := grant.Client.(watchSnapshotter); ok {
		watchSt, watchLive = snapper.WatchSnapshot(grant.UID)
	}
	if !watchLive && selected.client != nil && selected.client != grant.Client {
		if snapper, ok := selected.client.(watchSnapshotter); ok {
			watchSt, watchLive = snapper.WatchSnapshot(grant.UID)
		}
	}
	if watchLive {
		// In fiberd's ledger within one epoch, Latest.Seq - Running is
		// invariant across every committed birth/attach/resume and strictly
		// increases by +1 on every exit, park, release, or failed birth.
		// fiberd never parks a grant's slots to admit births within MaxFibers
		// (parking is asynchronous cgroup memory pressure only), so already-
		// verified warm slots stay cached while sibling slots cold-clone.
		minSeq := pool.minWatchSeq[watchSeqKey{client: homeIdentityKey(grant.Client), grantUID: grant.UID, epoch: watchSt.Latest.Epoch}]
		if watchSt.Parked == 0 &&
			watchSt.Latest.Epoch == selected.watchEpoch &&
			watchSt.Latest.Seq >= max(selected.watchSeq, minSeq) &&
			watchSt.Latest.Seq >= uint64(watchSt.Running) {
			curDepartures := watchSt.Latest.Seq - uint64(watchSt.Running)
			if selected.departuresKnown {
				watchAllows = curDepartures == selected.departures
			} else {
				watchAllows = curDepartures == 0
			}
		}
	}
	// Cached keep-alive hits intentionally skip fiberd's per-request attach
	// audit record and attach rate limit; fiberd still audits every create,
	// resume, park, release, discard, and closed-connection reverify attach.
	cached := router.CacheReuseEndpoints &&
		selected.endpointVerified &&
		selected.fiber.Endpoint != "" &&
		selected.token == grant.Token &&
		(selected.expiresAt.IsZero() || now.Before(selected.expiresAt)) &&
		watchAllows
	if cached {
		cachedAttempt.Store(true)
		cachedFiber := selected.fiber
		cachedFiber.Kind = consumer.Attach
		selected.proxying++
		seatProxying = true
		pool.syncBusyLocked()
		pool.mu.Unlock()
		router.observeReusePool(pool)
		if held {
			drop(grant.Client)
		}
		drop(replacedSameHome)
		router.endSlotLater(staleRel)
		acquiredAt := time.Now()
		reverify := func(reqCtx context.Context, retried func(string)) (clonedFiber, bool, error) {
			cachedAttempt.Store(false)
			waitReverifyFlight := func(fl *cloneFlight, hasLiveFiber bool, initiator bool) (clonedFiber, bool, error) {
				select {
				case <-fl.done:
				default:
					waitCtx, cancelWait := context.WithDeadline(reqCtx, deadline)
					select {
					case <-fl.done:
						cancelWait()
					case <-waitCtx.Done():
						cancelWait()
						pool.mu.Lock()
						if selected.flight == fl {
							fl.waiting--
						} else if fl.promoted && selected.proxying > 0 {
							selected.proxying--
						}
						pool.mu.Unlock()
						router.observeReusePool(pool)
						if reqCtx.Err() != nil {
							return clonedFiber{}, true, reqCtx.Err()
						}
						return clonedFiber{}, hasLiveFiber || slotCap != 1, context.DeadlineExceeded
					}
				}
				if fl.promoted {
					seatProxying = true
				}
				pool.mu.Lock()
				dead := selected.dead || pool.closed
				if (fl.err != nil || dead || fl.fiber.Endpoint == "") && seatProxying && selected.proxying > 0 {
					selected.proxying--
					seatProxying = false
				}
				pool.mu.Unlock()
				router.observeReusePool(pool)
				if fl.err != nil || dead || fl.fiber.Endpoint == "" {
					if fl.err != nil {
						return clonedFiber{}, fl.keep && !dead, fl.err
					}
					return clonedFiber{}, false, fmt.Errorf("reuse slot closed during reverify")
				}
				f := fl.fiber
				if !initiator {
					f.Kind = consumer.Attach
				}
				return f, true, nil
			}

			pool.mu.Lock()
			if selected.dead || pool.closed {
				if seatProxying && selected.proxying > 0 {
					selected.proxying--
					seatProxying = false
				}
				pool.mu.Unlock()
				router.observeReusePool(pool)
				return clonedFiber{}, false, fmt.Errorf("revision is draining")
			}
			if seatProxying && selected.proxying > 0 {
				selected.proxying--
				seatProxying = false
			}
			if selected.flight != nil {
				hasLiveFiber := selected.fiber.ID != ""
				if reqCtx.Err() != nil || !time.Now().Before(deadline) {
					pool.mu.Unlock()
					router.observeReusePool(pool)
					if reqCtx.Err() != nil {
						return clonedFiber{}, true, reqCtx.Err()
					}
					return clonedFiber{}, hasLiveFiber, context.DeadlineExceeded
				}
				fl := selected.flight
				fl.waiting++
				pool.mu.Unlock()
				router.observeReusePool(pool)
				return waitReverifyFlight(fl, hasLiveFiber, false)
			}
			selected.endpointVerified = false
			hasLiveFiber := selected.fiber.ID != ""
			if reqCtx.Err() != nil {
				pool.mu.Unlock()
				router.observeReusePool(pool)
				return clonedFiber{}, hasLiveFiber, reqCtx.Err()
			}
			if !time.Now().Before(deadline) {
				pool.mu.Unlock()
				router.observeReusePool(pool)
				return clonedFiber{}, hasLiveFiber, context.DeadlineExceeded
			}
			startGrant := slotGrant
			if selected.client != nil && !sameHome(selected.client, slotGrant.Client) {
				startGrant = HomeGrant{
					UID:       selected.grantUID,
					Token:     selected.token,
					ExpiresAt: selected.expiresAt,
					MaxFibers: pool.limit,
					Client:    selected.client,
				}
			} else if selected.client != nil {
				startGrant.Client = selected.client
			}
			fl := &cloneFlight{done: make(chan struct{}), waiting: 1}
			selected.flight = fl
			pool.syncBusyLocked()
			pool.mu.Unlock()
			router.observeReusePool(pool)

			probeSpent := router.AcquireTimeout > 0 && time.Since(acquiredAt) >= router.AcquireTimeout/10
			budgetSpent := waited || probeSpent
			runReverifyFlight := func(flightCtx context.Context, curGrant HomeGrant, curHeld bool) {
				defer func() {
					if curHeld {
						drop(curGrant.Client)
					}
				}()
				for attempt := 0; ; attempt++ {
					reverified, keepRunning, revErr := router.cloneReuseSlot(
						flightCtx, deadline, whole && !budgetSpent && attempt == 0, budgetSpent, slotCap, namespace, revision, curGrant, pool, selected,
					)
					if revErr == nil {
						router.completeFlight(pool, selected, fl, slotCap, curGrant.UID, reverified, true, nil)
						return
					}
					nextGrant, finalErr, ok := router.nextRetryGrant(flightCtx, deadline, namespace, revision, curGrant, revErr, retried)
					if !ok {
						router.completeFlight(pool, selected, fl, slotCap, curGrant.UID, clonedFiber{}, keepRunning, finalErr)
						return
					}
					if curHeld {
						drop(curGrant.Client)
					}
					curGrant = nextGrant
					curHeld = true
					var switched slotRelease
					var replacedConn FiberClient
					var cannotSwitchShared bool
					pool.mu.Lock()
					if selected.client != nil && !sameHome(selected.client, curGrant.Client) {
						if selected.proxying > 0 {
							cannotSwitchShared = true
						} else {
							switched = pool.releaseForLocked(selected)
							selected.session = fmt.Sprintf("%s-%d", curGrant.UID, router.sequence.Add(1))
							selected.grantUID = ""
							selected.fiber = clonedFiber{}
							selected.client = curGrant.Client
							selected.token, selected.expiresAt = "", time.Time{}
							selected.watchEpoch, selected.watchSeq, selected.departures = 0, 0, 0
							selected.departuresKnown, selected.endpointVerified = false, false
							curHeld = false
						}
					} else if selected.client != nil && selected.client != curGrant.Client && selected.proxying == 0 {
						replacedConn = selected.client
						selected.client = curGrant.Client
						curHeld = false
					} else if selected.client == nil {
						selected.client = curGrant.Client
						curHeld = false
					}
					pool.mu.Unlock()
					drop(replacedConn)
					if cannotSwitchShared {
						router.completeFlight(pool, selected, fl, slotCap, curGrant.UID, clonedFiber{}, false, revErr)
						return
					}
					router.endSlotLater(switched)
				}
			}

			if slotCap == 1 {
				runReverifyFlight(reqCtx, startGrant, false)
			} else {
				if !router.enter() {
					shutErr := fmt.Errorf("fiber-router is shutting down")
					router.completeFlight(pool, selected, fl, slotCap, startGrant.UID, clonedFiber{}, false, shutErr)
					return clonedFiber{}, false, shutErr
				}
				if err := hold(startGrant.Client); err != nil {
					router.releases.Done()
					router.completeFlight(pool, selected, fl, slotCap, startGrant.UID, clonedFiber{}, false, err)
					return clonedFiber{}, false, err
				}
				go func() {
					defer router.releases.Done()
					runReverifyFlight(context.Background(), startGrant, true)
				}()
			}
			return waitReverifyFlight(fl, hasLiveFiber, true)
		}
		return cachedFiber, finish, reverify, nil
	}

	if request.Err() != nil || !time.Now().Before(deadline) {
		pool.mu.Unlock()
		if held {
			drop(grant.Client)
		}
		drop(replacedSameHome)
		router.endSlotLater(staleRel)
		finish(LeaseOK)
		if request.Err() != nil {
			return clonedFiber{}, nil, nil, request.Err()
		}
		return clonedFiber{}, nil, nil, &consumer.Shed{RetryAfter: time.Second}
	}

	fl := &cloneFlight{done: make(chan struct{}), waiting: 1}
	selected.flight = fl
	pool.syncBusyLocked()
	pool.mu.Unlock()
	router.observeReusePool(pool)
	if held {
		drop(grant.Client)
	}
	drop(replacedSameHome)
	// Off the request path, since a hung home would hold it for the whole
	// release timeout. The stale slot's hold keeps that connection open
	// until the release ends, and the new session has a name of its own.
	router.endSlotLater(staleRel)
	if onCache != nil {
		onCache("miss")
	}
	if slotCap == 1 {
		fiber, keepRunning, cloneErr := router.cloneReuseSlot(
			request, deadline, whole, waited, slotCap, namespace, revision, slotGrant, pool, selected,
		)
		router.completeFlight(pool, selected, fl, slotCap, grantUID, fiber, keepRunning, cloneErr)
	} else {
		if !router.enter() {
			shutErr := fmt.Errorf("fiber-router is shutting down")
			router.completeFlight(pool, selected, fl, slotCap, grantUID, clonedFiber{}, false, shutErr)
			finish(LeaseDestroySlot)
			return clonedFiber{}, nil, nil, shutErr
		}
		if err := hold(slotGrant.Client); err != nil {
			router.releases.Done()
			router.completeFlight(pool, selected, fl, slotCap, grantUID, clonedFiber{}, false, err)
			finish(LeaseDestroySlot)
			return clonedFiber{}, nil, nil, err
		}
		go func() {
			defer router.releases.Done()
			defer drop(slotGrant.Client)
			fiber, keepRunning, cloneErr := router.cloneReuseSlot(
				context.Background(), deadline, whole, waited, slotCap, namespace, revision, slotGrant, pool, selected,
			)
			router.completeFlight(pool, selected, fl, slotCap, grantUID, fiber, keepRunning, cloneErr)
		}()
	}
	return waitCloneFlight(fl, true)
}

func (router *Router) observeReusePool(pool *routerPool) {
	key := pool.namespace + "/" + pool.revision
	finalDrain := false
	router.mu.Lock()
	generation := router.generations[key]
	if draining := router.drainingPools[key]; draining != nil {
		if _, tracked := draining[pool]; tracked {
			pool.mu.Lock()
			drained := len(pool.slots) == 0
			pool.mu.Unlock()
			if drained {
				delete(draining, pool)
				if len(draining) == 0 {
					delete(router.drainingPools, key)
				}
				finalDrain = true
			}
		}
	}
	router.mu.Unlock()

	metrics := revisionMetrics{router: router, key: key, generation: generation}
	metrics.record(func() {
		current := router.pools[key]
		draining := router.drainingPools[key]
		_, detached := draining[pool]
		if current != pool && !detached && !finalDrain {
			return
		}

		if current == pool {
			pool.mu.Lock()
			busySlots := pool.syncBusyLocked()
			reuseSlots.WithLabelValues(pool.namespace, pool.revision, "busy").Set(float64(busySlots))
			reuseSlots.WithLabelValues(pool.namespace, pool.revision, "idle").Set(float64(len(pool.slots) - busySlots))
			reuseSlotLimit.WithLabelValues(pool.namespace, pool.revision).Set(float64(pool.limit))
			pool.mu.Unlock()
		}

		activeFibers := 0
		concurrent := false
		count := func(observed *routerPool) {
			observed.mu.Lock()
			defer observed.mu.Unlock()
			if observed.slotCap == 1 {
				return
			}
			concurrent = true
			for _, slot := range observed.slots {
				if slot.proxying > 0 && slot.fiber.ID != "" {
					activeFibers++
				}
			}
		}
		if current != nil {
			count(current)
		}
		for drainingPool := range draining {
			if drainingPool != current {
				count(drainingPool)
			}
		}
		if concurrent || finalDrain {
			fibersBusy.WithLabelValues(pool.namespace, pool.revision).Set(float64(activeFibers))
		}
	})
}

// resolveHeld resolves a home and holds its connection. A refresh can
// prune the connection Resolve returned before it is held, but a prune
// comes only after the cache names the homes that replace it, so one more
// Resolve finds a connection that is open.
func (router *Router) resolveHeld(ctx context.Context, namespace, revision string) (HomeGrant, error) {
	for attempt := 0; ; attempt++ {
		grant, err := router.homes.Resolve(ctx, namespace, revision)
		if err != nil {
			return HomeGrant{}, err
		}
		if err = hold(grant.Client); err == nil {
			return grant, nil
		}
		if attempt > 0 {
			router.homes.Forget(namespace, revision, "")
			return HomeGrant{}, err
		}
	}
}

// forgetHome makes the next clone ask for the grant's homes again and go to
// another home meanwhile, unless the home only shed load or had its grant
// at fibers.max (see shedRetryAfter): a home that refused the grant or went
// away is one a rollout has replaced, has not admitted yet, or whose token
// has lapsed. A request that ended, by its client leaving or its own
// timeout, says nothing about the home, so it neither passes the home over
// nor asks the controller again: a burst of clients leaving would
// otherwise refresh the grant once for each.
func (router *Router) forgetHome(request context.Context, namespace, revision string, grant HomeGrant, err error) {
	if _, shed := shedRetryAfter(err); shed {
		return
	}
	if request.Err() != nil || errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled {
		return
	}
	router.homes.Forget(namespace, revision, grant.homeKey())
}

func (router *Router) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if !router.requests.Begin() {
		http.Error(w, "router is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer router.requests.Done()
	requestStarted := time.Now()
	namespace := request.Header.Get("Knative-Serving-Namespace")
	revisionName := request.Header.Get("Knative-Serving-Revision")
	selected := namespace != "" || revisionName != ""
	if !selected && request.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if !selected && request.URL.Path == "/readyz" {
		probeNamespace := request.URL.Query().Get("namespace")
		probeRevision := request.URL.Query().Get("revision")
		if probeNamespace != "" || probeRevision != "" {
			router.mu.RLock()
			current, exists := router.revisions[probeNamespace+"/"+probeRevision]
			router.mu.RUnlock()
			if !exists || current.Version() != request.URL.Query().Get("version") {
				http.Error(w, "Revision projection is not current", http.StatusServiceUnavailable)
			} else {
				fmt.Fprintln(w, "ready")
			}
			return
		}
	}
	if !grantName.MatchString(namespace) || !grantName.MatchString(revisionName) {
		http.Error(w, "invalid Knative Revision selection", http.StatusBadRequest)
		return
	}
	revisionKey := namespace + "/" + revisionName
	router.mu.RLock()
	revision, known := router.revisions[revisionKey]
	revisionGeneration := router.generations[revisionKey]
	router.mu.RUnlock()
	if !known || revision.Unready {
		http.Error(w, "Knative Revision is not ready", http.StatusServiceUnavailable)
		return
	}
	metric := RequestMetric{
		Service: revision.Revision,
		Method:  request.Method,
		Path:    request.URL.RequestURI(),
	}
	request.Header.Del("Knative-Serving-Namespace")
	request.Header.Del("Knative-Serving-Revision")
	netheader.RewriteHostOut(request)
	// Labels come only from Revisions the router has a route for, and are
	// recorded only while that route still exists.
	metrics := revisionMetrics{router: router, key: revisionKey, generation: revisionGeneration}
	recorder := &statusRecorder{ResponseWriter: w}
	w = recorder
	clientCtx := request.Context()
	var revisionCtx context.Context
	stage := "acquire"
	finishStage := func() {
		if stage == "" {
			return
		}
		finished := stage
		stage = ""
		metrics.record(func() {
			requestsInFlight.WithLabelValues(namespace, revision.Revision, finished).Dec()
		})
	}
	transitionStage := func(next string) {
		previous := stage
		stage = next
		metrics.record(func() {
			requestsInFlight.WithLabelValues(namespace, revision.Revision, previous).Dec()
			requestsInFlight.WithLabelValues(namespace, revision.Revision, next).Inc()
		})
	}
	metrics.record(func() {
		requestsInFlight.WithLabelValues(namespace, revision.Revision, stage).Inc()
	})
	defer finishStage()
	received := time.Now()
	var websocketStarted time.Time
	recorder.onSwitch = func() {
		websocketStarted = time.Now()
		metrics.record(func() {
			websocketSessions.WithLabelValues(namespace, revision.Revision).Inc()
		})
	}
	defer func() {
		status := requestStatus(recorder, clientCtx, revisionCtx)
		metrics.record(func() {
			observeRequest(namespace, revision.Revision, status, received)
		})
		if router.observer != nil {
			metric.Status = status
			metric.Duration = time.Since(requestStarted)
			router.observer(metric)
		}
	}()
	execution, err := (project.Manifest{Execution: &revision.Execution}).EffectiveExecution()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	// Close waits for the request until its fiber is released, after the
	// proxy returns, so no fiber outlives the router on its home. The
	// server ends the request's context when its drain runs out.
	if !router.enter() {
		http.Error(w, "fiber-router is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer router.releases.Done()
	timeout, _ := time.ParseDuration(revision.Timeout)
	ctx, cancel := context.WithTimeout(request.Context(), timeout)
	defer cancel()
	revisionCtx = ctx
	request = request.WithContext(ctx)
	serverSpan := trace.SpanFromContext(request.Context())
	serverSpan.SetAttributes(
		attribute.String("lampyr.namespace", namespace),
		attribute.String("lampyr.revision", revision.Revision),
		attribute.String("lampyr.execution.mode", execution.Mode),
	)
	start := time.Now()
	acquireTraceCtx, acquireSpan := otel.Tracer(tracerName).Start(ctx, "lampyr.fiber.acquire")
	acquireSpan.SetAttributes(
		attribute.String("lampyr.namespace", namespace),
		attribute.String("lampyr.revision", revision.Revision),
		attribute.String("lampyr.execution.mode", execution.Mode),
	)
	var cacheRecorded sync.Once
	recordReuseCache := func(result string) {
		if execution.Mode != project.ExecutionReuse {
			return
		}
		cacheRecorded.Do(func() {
			metrics.record(func() {
				reuseCacheTotal.WithLabelValues(namespace, revision.Revision, result).Inc()
			})
		})
	}
	onRetry := func(reason string) {
		metrics.record(func() { cloneRetriesTotal.WithLabelValues(namespace, revision.Revision, reason).Inc() })
	}
	allowConcurrent := revision.SlotConcurrency(execution) != 1
	acquireCtx, stopAcquire := context.WithTimeout(acquireTraceCtx, router.AcquireTimeout)
	fiber, finish, reverify, err := router.acquireSlotAtGeneration(
		acquireCtx, acquireTraceCtx, namespace, revision.Revision, revisionGeneration, execution, onRetry,
		recordReuseCache,
	)
	stopAcquire()
	var upgradeCleanup func()
	if err == nil && reverify != nil && request.Header.Get("Upgrade") != "" {
		// Protocol upgrades always open a new TCP connection, so verify the
		// session synchronously rather than relying on an idle keep-alive pool.
		recordReuseCache("reverify")
		var keepRunning bool
		fiber, keepRunning, err = reverify(acquireTraceCtx, onRetry)
		if err != nil {
			errOutcome := LeaseOK
			if !keepRunning {
				errOutcome = LeaseDestroySlot
			}
			upgradeCleanup = func() { finish(errOutcome) }
		} else {
			reverify = nil
		}
	}
	initialAcquired := time.Since(start)
	metric.CloneDuration = initialAcquired
	writeAcquireFailure := func(acqErr error) {
		recorder.fail()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			log.Printf("acquire revision %s/%s fiber: %v", namespace, revision.Revision, acqErr)
			http.Error(w, "the Revision's timeout passed before a Fiber was available", http.StatusGatewayTimeout)
			return
		}
		var refused *GrantsRefused
		if errors.As(acqErr, &refused) {
			w.Header().Set("Retry-After", fmt.Sprintf("%.0f", refused.RetryAfter.Seconds()))
			log.Printf("acquire revision %s/%s fiber: %v", namespace, revision.Revision, acqErr)
		} else if retryAfter, shed := shedRetryAfter(acqErr); shed {
			if clientCtx.Err() == nil {
				metrics.record(func() { shedTotal.WithLabelValues(namespace, revision.Revision).Inc() })
			}
			w.Header().Set("Retry-After", fmt.Sprintf("%.0f", retryAfter.Seconds()))
		} else {
			log.Printf("acquire revision %s/%s fiber: %v", namespace, revision.Revision, acqErr)
		}
		http.Error(w, "no Fiber is available for this Revision", http.StatusServiceUnavailable)
	}
	var acquireRecorded sync.Once
	recordAcquireSuccess := func(acquiredFiber consumer.Fiber, dur time.Duration, endAt time.Time) {
		acquireRecorded.Do(func() {
			metric.CloneDuration = dur
			metric.FiberID = acquiredFiber.ID
			metric.FiberKind = acquiredFiber.Kind.String()
			acquireSpan.SetAttributes(
				attribute.String("lampyr.fiber.id", acquiredFiber.ID),
				attribute.String("lampyr.fiber.kind", acquiredFiber.Kind.String()),
			)
			if !endAt.IsZero() {
				acquireSpan.End(trace.WithTimestamp(endAt))
			} else {
				acquireSpan.End()
			}
			serverSpan.SetAttributes(
				attribute.String("lampyr.fiber.id", acquiredFiber.ID),
				attribute.String("lampyr.fiber.kind", acquiredFiber.Kind.String()),
			)
			metrics.record(func() {
				fiberAcquireSeconds.WithLabelValues(namespace, revision.Revision, acquiredFiber.Kind.String()).Observe(dur.Seconds())
			})
		})
	}
	recordAcquireFailure := func(acqErr error, dur time.Duration) {
		acquireRecorded.Do(func() {
			metric.CloneDuration = dur
			acquireSpan.RecordError(acqErr)
			acquireSpan.SetStatus(otelcodes.Error, "Fiber acquisition failed")
			acquireSpan.End()
			errKind := "error"
			if clientCtx.Err() != nil {
				errKind = "canceled"
			}
			metrics.record(func() {
				fiberAcquireSeconds.WithLabelValues(namespace, revision.Revision, errKind).Observe(dur.Seconds())
			})
		})
	}
	if err != nil {
		recordAcquireFailure(err, initialAcquired)
		if upgradeCleanup != nil {
			upgradeCleanup()
		}
		writeAcquireFailure(err)
		return
	}
	cachedReadyAt := start.Add(initialAcquired)
	cloneMS := initialAcquired.Milliseconds()
	if reverify == nil {
		recordAcquireSuccess(fiber.Fiber, initialAcquired, cachedReadyAt)
	}
	transitionStage("proxy")
	if !allowConcurrent {
		metrics.record(func() {
			fibersBusy.WithLabelValues(namespace, revision.Revision).Inc()
		})
	}
	outcome := LeaseOK
	defer func() {
		if !allowConcurrent {
			metrics.record(func() { fibersBusy.WithLabelValues(namespace, revision.Revision).Dec() })
		}
		finish(outcome)
	}()
	defer finishStage()
	// Once the response has started, ReverseProxy reports a broken copy
	// (client or Fiber gone) by panicking with ErrAbortHandler. Note it, so
	// the request isn't recorded as its upstream status and the Fiber isn't
	// pooled again, then let the server abort the connection.
	defer func() {
		if recorder.switched {
			ended := time.Now()
			wsOutcome := websocketOutcome(recorder, revisionCtx)
			var spanErr error
			switch wsOutcome {
			case "timeout":
				spanErr = context.DeadlineExceeded
			case "error":
				spanErr = errors.New("WebSocket proxy failed")
			}
			// The protocol switch is written on the hijacked connection, so
			// otelhttp cannot observe 101. End its span here before it records
			// the default 200 after the session returns.
			finishServerSpan(serverSpan, http.StatusSwitchingProtocols, spanErr)
			metrics.record(func() {
				websocketSessions.WithLabelValues(namespace, revision.Revision).Dec()
				websocketSessionSeconds.WithLabelValues(
					namespace,
					revision.Revision,
					wsOutcome,
				).Observe(ended.Sub(websocketStarted).Seconds())
			})
		}
	}()
	defer func() {
		if failure := recover(); failure != nil {
			if failure == http.ErrAbortHandler {
				if reverify != nil {
					recordReuseCache("hit")
				}
				recordAcquireSuccess(fiber.Fiber, initialAcquired, cachedReadyAt)
				if allowConcurrent {
					if clientCtx.Err() != nil && !errors.Is(revisionCtx.Err(), context.DeadlineExceeded) {
						outcome = LeaseClientCanceled
					} else {
						outcome = LeaseUpstreamFailed
					}
				} else {
					outcome = LeaseDestroySlot
				}
				recorder.fail()
				finishAbortServerSpan(serverSpan, recorder, clientCtx, revisionCtx)
			}
			panic(failure)
		}
	}()
	serveProxy := func(currentFiber clonedFiber, idleOnly bool) bool {
		target, parseErr := url.Parse(strings.Replace(currentFiber.Endpoint, "tcp://", "http://", 1))
		if parseErr != nil || target.Scheme != "http" || target.Host == "" {
			recordAcquireSuccess(currentFiber.Fiber, initialAcquired, cachedReadyAt)
			outcome = LeaseDestroySlot
			http.Error(w, "Fiberd returned an invalid HTTP fiber endpoint", http.StatusBadGateway)
			return false
		}
		var bodyGuard *preserveOnVerifyBody
		var needsReverify bool
		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.Transport = router.transport
		if request.ProtoMajor == 2 {
			proxy.Transport = router.h2cTransport
		}
		proxy.FlushInterval = -1
		proxy.ModifyResponse = func(response *http.Response) error {
			if idleOnly {
				recordAcquireSuccess(currentFiber.Fiber, initialAcquired, cachedReadyAt)
			}
			if response.StatusCode == http.StatusSwitchingProtocols {
				if connection, ok := response.Body.(io.ReadWriteCloser); ok {
					response.Body = recorder.observeUpgrade(connection)
				}
			}
			if _, present := response.Header["Content-Type"]; !present {
				// Preserve untyped streams instead of letting net/http sniff HTML.
				w.Header()["Content-Type"] = nil
			}
			response.Header.Set("X-Fiberd-Clone-Ms", fmt.Sprint(cloneMS))
			response.Header.Set("X-Fiberd-Clone", currentFiber.Kind.String())
			return nil
		}
		proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, proxyErr error) {
			if idleOnly &&
				recorder.code == 0 &&
				!recorder.switched &&
				(bodyGuard == nil || !bodyGuard.wasRead.Load()) &&
				errors.Is(proxyErr, errCachedEndpointNeedsVerify) {
				needsReverify = true
				return
			}
			if idleOnly {
				recordAcquireSuccess(currentFiber.Fiber, initialAcquired, cachedReadyAt)
			}
			recorder.fail()
			log.Printf("proxy revision %s fiber %s endpoint %s: %v", revision.Revision, currentFiber.ID, currentFiber.Endpoint, proxyErr)
			if errors.Is(ctx.Err(), context.DeadlineExceeded) ||
				errors.Is(proxyErr, context.DeadlineExceeded) {
				if allowConcurrent {
					outcome = LeaseUpstreamFailed
				} else {
					outcome = LeaseDestroySlot
				}
				http.Error(w, "the Revision's timeout passed before its Fiber answered", http.StatusGatewayTimeout)
				return
			}
			if clientCtx.Err() != nil {
				if allowConcurrent {
					outcome = LeaseClientCanceled
				} else {
					outcome = LeaseDestroySlot
				}
			} else {
				outcome = LeaseUpstreamFailed
			}
			http.Error(w, "the Revision's Fiber did not answer", http.StatusBadGateway)
		}
		reqCtx := context.WithValue(ctx, fiberPoolIDKey{}, currentFiber.ID)
		reqCtx = WithFiberHandoffCertContext(
			reqCtx,
			currentFiber.RoutingKey,
			currentFiber.serverPubCertPEM,
			currentFiber.callerCert,
		)
		origBody := request.Body
		if idleOnly {
			reqCtx = context.WithValue(reqCtx, idleOnlyDialKey{}, true)
		}
		proxyReq := request.WithContext(reqCtx)
		if idleOnly && origBody != nil && origBody != http.NoBody {
			bodyGuard = &preserveOnVerifyBody{ReadCloser: origBody}
			proxyReq.Body = bodyGuard
		}
		proxy.ServeHTTP(w, proxyReq)
		if idleOnly && !needsReverify {
			recordReuseCache("hit")
			recordAcquireSuccess(currentFiber.Fiber, initialAcquired, cachedReadyAt)
		}
		return needsReverify
	}
	if serveProxy(fiber, reverify != nil) {
		recordReuseCache("reverify")
		transitionStage("acquire")
		reverified, keepRunning, revErr := reverify(acquireTraceCtx, onRetry)
		totalAcquired := time.Since(start)
		cloneMS = totalAcquired.Milliseconds()
		if revErr != nil {
			if !keepRunning {
				outcome = LeaseDestroySlot
			}
			recordAcquireFailure(revErr, totalAcquired)
			writeAcquireFailure(revErr)
			return
		}
		fiber = reverified
		recordAcquireSuccess(fiber.Fiber, totalAcquired, time.Time{})
		transitionStage("proxy")
		serveProxy(fiber, false)
	}
}
