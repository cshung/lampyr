// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package fiberdintegration

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hyperlight-dev/lampyr/internal/project"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// ReverifiedLease holds the verified endpoint, Fiber identity, Clone kind, and
// acquisition duration returned by Lease.Reverify without mutating exported
// Lease fields.
type ReverifiedLease struct {
	EndpointHostPort string
	FiberID          string
	CloneKind        string
	CloneMS          int64
	RoutingKey       string
	ServerPubCertPEM string
	CallerCert       *tls.Certificate
}

// IsHandoff reports whether this ReverifiedLease targets a fiberd HANDOFF
// endpoint over mutual TLS.
func (rev ReverifiedLease) IsHandoff() bool {
	return rev.RoutingKey != ""
}

// Lease holds one acquired Fiber endpoint for an external data plane (such as
// agentgateway) until the HTTP response, stream, or WebSocket finishes.
type Lease struct {
	EndpointHostPort string
	FiberID          string
	RevisionUID      string
	CloneKind        string
	CloneMS          int64
	RoutingKey       string
	ServerPubCertPEM string
	CallerCert       *tls.Certificate
	Timeout          time.Duration
	Deadline         time.Time
	AllowConcurrent  bool

	once             sync.Once
	mu               sync.Mutex
	finished         bool
	switched         bool
	wasCached        bool
	stage            string
	wsStarted        time.Time
	reverifyDone     chan struct{}
	reverified       ReverifiedLease
	reverifyFailure  *AcquireFailure
	finishSet        bool
	finishStatus     int
	finishOutcome    LeaseOutcome
	acquireRecorded  sync.Once
	acquireSpan      trace.Span
	received         time.Time
	started          time.Time
	acqStart         time.Time
	initAcquired     time.Duration
	namespace        string
	revision         string
	metric           RequestMetric
	metrics          revisionMetrics
	router           *Router
	finishSlot       func(LeaseOutcome)
	reverifyFn       reverifyFunc
	onRetry          func(string)
	recordReuseCache func(string)
	cancelCtx        context.CancelFunc
	clientCtx        context.Context
	revCtx           context.Context
	spanCtx          context.Context
	acqTraceCtx      context.Context
	serverSpan       trace.Span
}

func leaseCompletionSeverity(status int, outcome LeaseOutcome) int {
	outcomeSeverity := 1
	switch outcome {
	case LeaseClientCanceled:
		outcomeSeverity = 2
	case LeaseUpstreamFailed, LeaseInvalidateEndpoint:
		outcomeSeverity = 3
	case LeaseDestroySlot:
		outcomeSeverity = 4
	}
	statusSeverity := 0
	switch {
	case status >= 500:
		statusSeverity = 3
	case status >= 400:
		statusSeverity = 2
	case status > 0:
		statusSeverity = 1
	}
	return outcomeSeverity*10 + statusSeverity
}

func leaseFinishedFailure() *AcquireFailure {
	return &AcquireFailure{
		Status: http.StatusServiceUnavailable,
		Body:   "lease is already finished\n",
	}
}

func (lease *Lease) mergeFinishLocked(status int, outcome LeaseOutcome) {
	if !lease.finishSet ||
		leaseCompletionSeverity(status, outcome) >
			leaseCompletionSeverity(lease.finishStatus, lease.finishOutcome) {
		lease.finishSet = true
		lease.finishStatus = status
		lease.finishOutcome = outcome
	}
}

func (lease *Lease) mergeFinish(status int, outcome LeaseOutcome) {
	lease.mu.Lock()
	lease.mergeFinishLocked(status, outcome)
	lease.mu.Unlock()
}

// Context returns the request context carrying this Lease's server span and
// Revision deadline for upstream trace propagation.
func (lease *Lease) Context() context.Context {
	return lease.spanCtx
}

func (lease *Lease) transitionStage(next string) {
	lease.mu.Lock()
	if lease.finished || lease.stage == "" || lease.stage == next {
		lease.mu.Unlock()
		return
	}
	prev := lease.stage
	lease.stage = next
	lease.mu.Unlock()
	lease.metrics.record(func() {
		requestsInFlight.WithLabelValues(lease.namespace, lease.revision, prev).Dec()
		requestsInFlight.WithLabelValues(lease.namespace, lease.revision, next).Inc()
	})
}

func (lease *Lease) recordAcquireSuccess(fiberID, fiberKind string, dur time.Duration, endAt time.Time) {
	lease.acquireRecorded.Do(func() {
		lease.acquireSpan.SetAttributes(
			attribute.String("lampyr.fiber.id", fiberID),
			attribute.String("lampyr.fiber.kind", fiberKind),
		)
		if !endAt.IsZero() {
			lease.acquireSpan.End(trace.WithTimestamp(endAt))
		} else {
			lease.acquireSpan.End()
		}
		lease.serverSpan.SetAttributes(
			attribute.String("lampyr.fiber.id", fiberID),
			attribute.String("lampyr.fiber.kind", fiberKind),
		)
		lease.metrics.record(func() {
			fiberAcquireSeconds.WithLabelValues(lease.namespace, lease.revision, fiberKind).Observe(dur.Seconds())
		})
	})
}

func (lease *Lease) recordAcquireFailure(err error, dur time.Duration) {
	lease.acquireRecorded.Do(func() {
		lease.acquireSpan.RecordError(err)
		lease.acquireSpan.SetStatus(otelcodes.Error, "Fiber acquisition failed")
		lease.acquireSpan.End()
		errKind := "error"
		if lease.clientCtx.Err() != nil {
			errKind = "canceled"
		}
		lease.metrics.record(func() {
			fiberAcquireSeconds.WithLabelValues(lease.namespace, lease.revision, errKind).Observe(dur.Seconds())
		})
	})
}

// IsHandoff reports whether this Lease targets a fiberd HANDOFF endpoint over
// mutual TLS.
func (lease *Lease) IsHandoff() bool {
	return lease != nil && lease.RoutingKey != ""
}

// Cached reports whether this Lease's initial EndpointHostPort came from
// fiber-router's warm reuse endpoint cache and has not yet completed Reverify.
// After Reverify succeeds, callers dialing a new connection MUST use the
// ReverifiedLease snapshot returned by Reverify rather than Lease's immutable
// initial EndpointHostPort/FiberID fields.
func (lease *Lease) Cached() bool {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	return lease.wasCached && lease.reverified.EndpointHostPort == ""
}

// CloneResult reports the acquisition that supplied the final upstream target.
func (lease *Lease) CloneResult() (string, int64) {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.reverified.EndpointHostPort != "" {
		return lease.reverified.CloneKind, lease.reverified.CloneMS
	}
	return lease.CloneKind, lease.CloneMS
}

// Reverify synchronously verifies a cached reuse slot via Clone(ATTACH) and
// returns an immutable ReverifiedLease snapshot without mutating exported Lease
// fields.
func (lease *Lease) Reverify(ctx context.Context) (ReverifiedLease, *AcquireFailure) {
	return lease.reverify(ctx, false)
}

// ReverifyAfterFailure differs from an idle pool miss: the guest may
// already be running the request. Do not return a single-seat Fiber to
// service if the check fails before establishing a new incarnation.
func (lease *Lease) ReverifyAfterFailure(ctx context.Context) (ReverifiedLease, *AcquireFailure) {
	return lease.reverify(ctx, true)
}

func (lease *Lease) reverify(ctx context.Context, afterFailure bool) (ReverifiedLease, *AcquireFailure) {
	lease.mu.Lock()
	if lease.finished {
		lease.mu.Unlock()
		return ReverifiedLease{}, leaseFinishedFailure()
	}
	if lease.reverifyDone != nil {
		done := lease.reverifyDone
		lease.mu.Unlock()
		select {
		case <-done:
			lease.mu.Lock()
			finished := lease.finished
			rev, fail := lease.reverified, lease.reverifyFailure
			lease.mu.Unlock()
			if finished && fail == nil {
				return ReverifiedLease{}, leaseFinishedFailure()
			}
			return rev, fail
		case <-ctx.Done():
			return ReverifiedLease{}, &AcquireFailure{
				Status: http.StatusServiceUnavailable,
				Body:   "no Fiber is available for this Revision\n",
			}
		}
	}
	fn := lease.reverifyFn
	if fn == nil {
		snap := ReverifiedLease{
			EndpointHostPort: lease.EndpointHostPort,
			FiberID:          lease.FiberID,
			CloneKind:        lease.CloneKind,
			CloneMS:          lease.CloneMS,
			RoutingKey:       lease.RoutingKey,
			ServerPubCertPEM: lease.ServerPubCertPEM,
			CallerCert:       lease.CallerCert,
		}
		lease.mu.Unlock()
		return snap, nil
	}
	done := make(chan struct{})
	lease.reverifyDone = done
	lease.reverifyFn = nil
	lease.mu.Unlock()

	lease.recordReuseCache("reverify")
	lease.transitionStage("acquire")
	mergedCtx, cancelMerged := context.WithCancel(lease.acqTraceCtx)
	stop := context.AfterFunc(ctx, cancelMerged)
	reverified, keepRunning, err := fn(mergedCtx, lease.onRetry)
	stop()
	cancelMerged()
	totalAcquired := time.Since(lease.acqStart)

	if err != nil {
		lease.recordAcquireFailure(err, totalAcquired)
		outcome := LeaseOK
		if !keepRunning || (afterFailure && !lease.AllowConcurrent) {
			outcome = LeaseDestroySlot
		}
		failStatus := http.StatusServiceUnavailable
		failBody := "no Fiber is available for this Revision\n"
		var retryAfterHeader string
		if errors.Is(lease.revCtx.Err(), context.DeadlineExceeded) {
			failStatus = http.StatusGatewayTimeout
			failBody = "the Revision's timeout passed before a Fiber was available\n"
		} else {
			var refused *GrantsRefused
			if errors.As(err, &refused) {
				retryAfterHeader = fmt.Sprintf("%.0f", refused.RetryAfter.Seconds())
			} else if retryAfter, shed := shedRetryAfter(err); shed {
				if lease.clientCtx.Err() == nil {
					lease.metrics.record(func() { shedTotal.WithLabelValues(lease.namespace, lease.revision).Inc() })
				}
				retryAfterHeader = fmt.Sprintf("%.0f", retryAfter.Seconds())
			}
		}
		failure := &AcquireFailure{
			Status:     failStatus,
			Body:       failBody,
			RetryAfter: retryAfterHeader,
		}
		recorded := failStatus
		if lease.clientCtx.Err() != nil {
			recorded = statusClientClosed
		}
		lease.mu.Lock()
		lease.reverifyFailure = failure
		lease.metric.CloneDuration = totalAcquired
		lease.mergeFinishLocked(recorded, outcome)
		close(done)
		lease.mu.Unlock()
		lease.Finish(recorded, outcome)
		return ReverifiedLease{}, failure
	}

	target, parseErr := url.Parse(strings.Replace(reverified.Endpoint, "tcp://", "http://", 1))
	if parseErr != nil || target.Scheme != "http" || target.Host == "" {
		lease.recordAcquireSuccess(reverified.ID, reverified.Kind.String(), totalAcquired, time.Time{})
		failure := &AcquireFailure{
			Status: http.StatusBadGateway,
			Body:   "Fiberd returned an invalid HTTP fiber endpoint\n",
		}
		lease.mu.Lock()
		lease.reverifyFailure = failure
		lease.metric.CloneDuration = totalAcquired
		lease.metric.FiberID = reverified.ID
		lease.metric.FiberKind = reverified.Kind.String()
		lease.mergeFinishLocked(http.StatusBadGateway, LeaseDestroySlot)
		close(done)
		lease.mu.Unlock()
		lease.Finish(http.StatusBadGateway, LeaseDestroySlot)
		return ReverifiedLease{}, failure
	}

	lease.recordAcquireSuccess(reverified.ID, reverified.Kind.String(), totalAcquired, time.Time{})
	lease.transitionStage("proxy")
	snap := ReverifiedLease{
		EndpointHostPort: target.Host,
		FiberID:          reverified.ID,
		CloneKind:        reverified.Kind.String(),
		CloneMS:          totalAcquired.Milliseconds(),
		RoutingKey:       reverified.RoutingKey,
		ServerPubCertPEM: reverified.serverPubCertPEM,
		CallerCert:       reverified.callerCert,
	}
	lease.mu.Lock()
	if lease.finished {
		failure := leaseFinishedFailure()
		lease.reverifyFailure = failure
		lease.metric.CloneDuration = totalAcquired
		lease.metric.FiberID = reverified.ID
		lease.metric.FiberKind = reverified.Kind.String()
		close(done)
		lease.mu.Unlock()
		return ReverifiedLease{}, failure
	}
	lease.reverified = snap
	lease.metric.CloneDuration = totalAcquired
	lease.metric.FiberID = reverified.ID
	lease.metric.FiberKind = reverified.Kind.String()
	close(done)
	lease.mu.Unlock()
	return snap, nil
}

// OnWebSocketSwitch records that the leased connection upgraded to WebSocket.
// Safe to call concurrently with Finish; ignored if Finish already ran.
func (lease *Lease) OnWebSocketSwitch() {
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.finished || lease.switched {
		return
	}
	lease.switched = true
	lease.wsStarted = time.Now()
	lease.metrics.record(func() {
		websocketSessions.WithLabelValues(lease.namespace, lease.revision).Inc()
	})
}

func (router *Router) hasLiveReuseFiber(namespace, revision, fiberID string) bool {
	if router == nil || fiberID == "" {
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
		if !slot.dead && slot.fiber.ID == fiberID {
			return true
		}
	}
	return false
}

// EvictForRotation destroys an unshared leased Fiber slot whose caller leaf
// certificate has rotated, releasing all in-flight lease accounting without
// recording a synthetic HTTP error metric. If other concurrent requests still
// occupy seats on a shared reuse slot, the slot is left alive and false is
// returned so active streams drain without shedding spare concurrency.
func (lease *Lease) EvictForRotation() bool {
	if lease == nil {
		return false
	}
	var evicted bool
	lease.once.Do(func() {
		defer lease.router.requests.Done()
		defer lease.router.releases.Done()
		lease.cancelCtx()

		lease.mu.Lock()
		lease.finished = true
		lease.reverifyFn = nil
		revDone := lease.reverifyDone
		finalStage := lease.stage
		lease.stage = ""
		lease.mu.Unlock()
		if revDone != nil {
			<-revDone
		}

		lease.acquireRecorded.Do(func() {
			lease.acquireSpan.End()
		})
		lease.serverSpan.End()
		lease.metrics.record(func() {
			if finalStage != "" {
				requestsInFlight.WithLabelValues(lease.namespace, lease.revision, finalStage).Dec()
			}
			if !lease.AllowConcurrent {
				fibersBusy.WithLabelValues(lease.namespace, lease.revision).Dec()
			}
		})
		lease.finishSlot(LeaseEvictIfIdle)
		evicted = !lease.router.hasLiveReuseFiber(lease.namespace, lease.revision, lease.FiberID)
	})
	return evicted
}

// Finish releases or returns the Fiber slot and records request metrics.
// Safe to call multiple times; only the first call has effect.
func (lease *Lease) Finish(status int, outcome LeaseOutcome) {
	lease.mergeFinish(status, outcome)
	lease.once.Do(func() {
		defer lease.router.requests.Done()
		defer lease.router.releases.Done()
		lease.cancelCtx()

		lease.mu.Lock()
		lease.finished = true
		wasCachedHit := lease.reverifyFn != nil
		lease.reverifyFn = nil
		revDone := lease.reverifyDone
		lease.mu.Unlock()
		if revDone != nil {
			<-revDone
		}

		lease.mu.Lock()
		status = lease.finishStatus
		outcome = lease.finishOutcome
		switched := lease.switched
		wsStarted := lease.wsStarted
		finalStage := lease.stage
		lease.stage = ""
		metricSnap := lease.metric
		lease.mu.Unlock()

		if wasCachedHit {
			lease.recordReuseCache("hit")
			lease.recordAcquireSuccess(metricSnap.FiberID, metricSnap.FiberKind, lease.initAcquired, lease.acqStart.Add(lease.initAcquired))
		}

		if switched {
			ended := time.Now()
			wsOutcome := "closed"
			switch {
			case errors.Is(lease.revCtx.Err(), context.DeadlineExceeded):
				wsOutcome = "timeout"
			case outcome == LeaseUpstreamFailed || outcome == LeaseDestroySlot:
				wsOutcome = "error"
			}
			var spanErr error
			switch wsOutcome {
			case "timeout":
				spanErr = context.DeadlineExceeded
			case "error":
				spanErr = errors.New("WebSocket proxy failed")
			}
			finishServerSpan(lease.serverSpan, http.StatusSwitchingProtocols, spanErr)
			lease.metrics.record(func() {
				websocketSessions.WithLabelValues(lease.namespace, lease.revision).Dec()
				websocketSessionSeconds.WithLabelValues(
					lease.namespace,
					lease.revision,
					wsOutcome,
				).Observe(ended.Sub(wsStarted).Seconds())
			})
			status = http.StatusSwitchingProtocols
		} else {
			if outcome != LeaseOK || status <= 0 {
				switch {
				case lease.clientCtx.Err() != nil:
					status = statusClientClosed
				case errors.Is(lease.revCtx.Err(), context.DeadlineExceeded):
					status = http.StatusGatewayTimeout
				case status <= 0 || status < 400:
					status = http.StatusBadGateway
				}
			}
			var spanErr error
			if status >= 500 {
				spanErr = fmt.Errorf("HTTP status %d", status)
			} else if status == statusClientClosed {
				spanErr = context.Canceled
			}
			finishServerSpan(lease.serverSpan, status, spanErr)
		}

		lease.metrics.record(func() {
			if finalStage != "" {
				requestsInFlight.WithLabelValues(lease.namespace, lease.revision, finalStage).Dec()
			}
			if !lease.AllowConcurrent {
				fibersBusy.WithLabelValues(lease.namespace, lease.revision).Dec()
			}
			observeRequest(lease.namespace, lease.revision, status, lease.received)
		})
		lease.finishSlot(outcome)
		if lease.router.observer != nil {
			metricSnap.Status = status
			metricSnap.Duration = time.Since(lease.started)
			lease.router.observer(metricSnap)
		}
	})
}

// Revisions returns a snapshot of currently loaded Revision routes.
func (router *Router) Revisions() map[string]RevisionRoute {
	router.mu.RLock()
	defer router.mu.RUnlock()
	out := make(map[string]RevisionRoute, len(router.revisions))
	for k, v := range router.revisions {
		if v.ContainerConcurrency != nil {
			cc := *v.ContainerConcurrency
			v.ContainerConcurrency = &cc
		}
		if v.TargetConcurrency != nil {
			target := *v.TargetConcurrency
			v.TargetConcurrency = &target
		}
		if v.ActiveState != nil {
			as := *v.ActiveState
			v.ActiveState = &as
		}
		out[k] = v
	}
	return out
}

// AcquireFailure describes an HTTP error when a Fiber cannot be acquired.
type AcquireFailure struct {
	Status     int
	Body       string
	RetryAfter string
}

// HTTP1Transport returns the router's FiberID-keyed HTTP/1.1 transport with
// idle-only dial enforcement and OpenTelemetry client tracing.
func (router *Router) HTTP1Transport() http.RoundTripper {
	return router.transport
}

// H2CTransport returns the router's FiberID-keyed cleartext HTTP/2 transport
// with idle-only dial enforcement and OpenTelemetry client tracing.
func (router *Router) H2CTransport() http.RoundTripper {
	return router.h2cTransport
}

// WithFiberPoolContext tags ctx with fiberID for FiberID-keyed connection
// pooling and optionally restricts the transport to existing idle keep-alive
// connections (returning an error matched by IsCachedPoolMiss when no idle
// connection exists so the caller can invoke Lease.Reverify before dialing).
func WithFiberPoolContext(ctx context.Context, fiberID string, idleOnly bool) context.Context {
	ctx = context.WithValue(ctx, fiberPoolIDKey{}, fiberID)
	ctx = context.WithValue(ctx, idleOnlyDialKey{}, idleOnly)
	return ctx
}

// NewVerifyBodyGuard wraps a request body so an idle-only RoundTrip that fails
// with IsCachedPoolMiss before reading any bytes does not close the underlying
// body stream before a reverified retry.
func NewVerifyBodyGuard(body io.ReadCloser) (io.ReadCloser, func() bool) {
	if body == nil || body == http.NoBody {
		return body, func() bool { return false }
	}
	g := &preserveOnVerifyBody{ReadCloser: body}
	return g, g.wasRead.Load
}

type routeTimeoutKey struct{}

// WithRouteTimeout bounds Fiber acquisition and Lease.Deadline by timeout when
// timeout is positive and shorter than the Revision's own timeout, reporting
// expiry as 504 Gateway Timeout while preserving client-cancellation accounting.
func WithRouteTimeout(ctx context.Context, timeout time.Duration) context.Context {
	if timeout <= 0 {
		return ctx
	}
	return context.WithValue(ctx, routeTimeoutKey{}, timeout)
}

// IsCachedPoolMiss reports whether err came from an idle-only Fiber transport
// refusing to open a new TCP connection on a cached reuse endpoint.
func IsCachedPoolMiss(err error) bool {
	return errors.Is(err, errCachedEndpointNeedsVerify)
}

// BeginAcquisition acquires or reuses a Fiber for namespace/revisionName without
// proxying HTTP bytes, returning a Lease whose EndpointHostPort a gateway
// routes to. HANDOFF reads may use a per-incarnation SNI pool with a
// lease-bound recheck on retry. For DIRECT, callers MUST pair cached
// Leases (Lease.Cached() == true) with FiberID-keyed idle-only pooling
// (Router.HTTP1Transport / Router.H2CTransport + WithFiberPoolContext) and call
// Lease.Reverify on every pool miss (IsCachedPoolMiss) before dialing a new TCP
// socket so a lagging Watch snapshot cannot connect to a recycled port of
// another session. External proxies that only pool by host:port without
// FiberID-keyed idle-only enforcement MUST either call BeginUpgradeAcquisition
// or run with CacheReuseEndpoints disabled.
func (router *Router) BeginAcquisition(
	clientCtx context.Context,
	namespace, revisionName, method, path string,
) (*Lease, *AcquireFailure) {
	return router.beginAcquisition(clientCtx, namespace, revisionName, method, path, false)
}

// BeginUpgradeAcquisition acquires a Fiber for an unpooled protocol upgrade
// (such as WebSocket), synchronously re-verifying cached reuse slots via Clone
// before dialing a new TCP connection.
func (router *Router) BeginUpgradeAcquisition(
	clientCtx context.Context,
	namespace, revisionName, method, path string,
) (*Lease, *AcquireFailure) {
	return router.beginAcquisition(clientCtx, namespace, revisionName, method, path, true)
}

func (router *Router) beginAcquisition(
	clientCtx context.Context,
	namespace, revisionName, method, path string,
	verifyUpgrade bool,
) (*Lease, *AcquireFailure) {
	if !router.requests.Begin() {
		return nil, &AcquireFailure{
			Status: http.StatusServiceUnavailable,
			Body:   "router is shutting down\n",
		}
	}
	transferred := false
	defer func() {
		if !transferred {
			router.requests.Done()
		}
	}()
	requestStarted := time.Now()
	if !grantName.MatchString(namespace) || !grantName.MatchString(revisionName) {
		return nil, &AcquireFailure{
			Status: http.StatusBadRequest,
			Body:   "invalid Knative Revision selection\n",
		}
	}
	revisionKey := namespace + "/" + revisionName
	router.mu.RLock()
	revision, known := router.revisions[revisionKey]
	revisionGeneration := router.generations[revisionKey]
	router.mu.RUnlock()
	if !known || revision.Unready {
		return nil, &AcquireFailure{
			Status: http.StatusServiceUnavailable,
			Body:   "Knative Revision is not ready\n",
		}
	}
	execution, err := (project.Manifest{Execution: &revision.Execution}).EffectiveExecution()
	if err != nil {
		return nil, &AcquireFailure{
			Status: http.StatusServiceUnavailable,
			Body:   err.Error() + "\n",
		}
	}
	if !router.enter() {
		return nil, &AcquireFailure{
			Status: http.StatusServiceUnavailable,
			Body:   "fiber-router is shutting down\n",
		}
	}
	defer func() {
		if !transferred {
			router.releases.Done()
		}
	}()

	if method == "" {
		method = http.MethodGet
	}
	if path == "" {
		path = "/"
	}
	metrics := revisionMetrics{router: router, key: revisionKey, generation: revisionGeneration}
	received := time.Now()
	metric := RequestMetric{
		Service: revision.Revision,
		Method:  method,
		Path:    path,
	}
	metrics.record(func() {
		requestsInFlight.WithLabelValues(namespace, revision.Revision, "acquire").Inc()
	})

	timeout, _ := time.ParseDuration(revision.Timeout)
	if rt, ok := clientCtx.Value(routeTimeoutKey{}).(time.Duration); ok && rt > 0 && (timeout <= 0 || rt < timeout) {
		timeout = rt
	}
	revCtx, cancel := context.WithTimeout(clientCtx, timeout)
	deadline, _ := revCtx.Deadline()
	defer func() {
		if !transferred {
			cancel()
		}
	}()
	spanCtx, serverSpan := otel.Tracer(tracerName).Start(
		revCtx,
		"lampyr.router.request",
		trace.WithSpanKind(trace.SpanKindServer),
	)
	serverSpan.SetAttributes(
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

	start := time.Now()
	acquireTraceCtx, acquireSpan := otel.Tracer(tracerName).Start(spanCtx, "lampyr.fiber.acquire")
	acquireSpan.SetAttributes(
		attribute.String("lampyr.namespace", namespace),
		attribute.String("lampyr.revision", revision.Revision),
		attribute.String("lampyr.execution.mode", execution.Mode),
	)
	allowConcurrent := revision.SlotConcurrency(execution) != 1
	acquireCtx, stopAcquire := context.WithTimeout(acquireTraceCtx, router.AcquireTimeout)
	fiber, finish, reverify, err := router.acquireSlotAtGeneration(
		acquireCtx,
		acquireTraceCtx,
		namespace,
		revision.Revision,
		revisionGeneration,
		execution,
		onRetry,
		recordReuseCache,
	)
	stopAcquire()
	var upgradeCleanup func()
	if err == nil && reverify != nil && verifyUpgrade {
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
	if err == nil && revCtx.Err() != nil {
		err = revCtx.Err()
		expiredOutcome := LeaseDestroySlot
		if allowConcurrent {
			expiredOutcome = LeaseOK
		}
		upgradeCleanup = func() { finish(expiredOutcome) }
	}
	acquired := time.Since(start)
	metric.CloneDuration = acquired

	if err != nil {
		acquireSpan.RecordError(err)
		acquireSpan.SetStatus(otelcodes.Error, "Fiber acquisition failed")
		acquireSpan.End()
		errKind := "error"
		if clientCtx.Err() != nil {
			errKind = "canceled"
		}
		metrics.record(func() {
			requestsInFlight.WithLabelValues(namespace, revision.Revision, "acquire").Dec()
			fiberAcquireSeconds.WithLabelValues(namespace, revision.Revision, errKind).Observe(acquired.Seconds())
		})
		if upgradeCleanup != nil {
			upgradeCleanup()
		}
		failStatus := http.StatusServiceUnavailable
		failBody := "no Fiber is available for this Revision\n"
		var retryAfterHeader string
		if errors.Is(revCtx.Err(), context.DeadlineExceeded) {
			log.Printf("acquire revision %s/%s fiber: %v", namespace, revision.Revision, err)
			failStatus = http.StatusGatewayTimeout
			failBody = "the Revision's timeout passed before a Fiber was available\n"
		} else {
			var refused *GrantsRefused
			if errors.As(err, &refused) {
				retryAfterHeader = fmt.Sprintf("%.0f", refused.RetryAfter.Seconds())
				log.Printf("acquire revision %s/%s fiber: %v", namespace, revision.Revision, err)
			} else if retryAfter, shed := shedRetryAfter(err); shed {
				if clientCtx.Err() == nil {
					metrics.record(func() { shedTotal.WithLabelValues(namespace, revision.Revision).Inc() })
				}
				retryAfterHeader = fmt.Sprintf("%.0f", retryAfter.Seconds())
			} else {
				log.Printf("acquire revision %s/%s fiber: %v", namespace, revision.Revision, err)
			}
		}
		recorded := failStatus
		if clientCtx.Err() != nil {
			recorded = statusClientClosed
		}
		finishServerSpan(serverSpan, recorded, err)
		metrics.record(func() {
			observeRequest(namespace, revision.Revision, recorded, received)
		})
		if router.observer != nil {
			metric.Status = recorded
			metric.Duration = time.Since(requestStarted)
			router.observer(metric)
		}
		return nil, &AcquireFailure{
			Status:     failStatus,
			Body:       failBody,
			RetryAfter: retryAfterHeader,
		}
	}

	metric.FiberID = fiber.ID
	metric.FiberKind = fiber.Kind.String()

	target, parseErr := url.Parse(strings.Replace(fiber.Endpoint, "tcp://", "http://", 1))
	if parseErr != nil || target.Scheme != "http" || target.Host == "" {
		if reverify != nil {
			recordReuseCache("hit")
		}
		acquireSpan.SetAttributes(
			attribute.String("lampyr.fiber.id", fiber.ID),
			attribute.String("lampyr.fiber.kind", fiber.Kind.String()),
		)
		acquireSpan.End()
		serverSpan.SetAttributes(
			attribute.String("lampyr.fiber.id", fiber.ID),
			attribute.String("lampyr.fiber.kind", fiber.Kind.String()),
		)
		finishServerSpan(serverSpan, http.StatusBadGateway, errors.New("invalid fiber endpoint"))
		metrics.record(func() {
			requestsInFlight.WithLabelValues(namespace, revision.Revision, "acquire").Dec()
			fiberAcquireSeconds.WithLabelValues(namespace, revision.Revision, fiber.Kind.String()).Observe(acquired.Seconds())
			observeRequest(namespace, revision.Revision, http.StatusBadGateway, received)
		})
		finish(LeaseDestroySlot)
		if router.observer != nil {
			metric.Status = http.StatusBadGateway
			metric.Duration = time.Since(requestStarted)
			router.observer(metric)
		}
		return nil, &AcquireFailure{
			Status: http.StatusBadGateway,
			Body:   "Fiberd returned an invalid HTTP fiber endpoint\n",
		}
	}

	metrics.record(func() {
		requestsInFlight.WithLabelValues(namespace, revision.Revision, "acquire").Dec()
		requestsInFlight.WithLabelValues(namespace, revision.Revision, "proxy").Inc()
		if !allowConcurrent {
			fibersBusy.WithLabelValues(namespace, revision.Revision).Inc()
		}
	})

	transferred = true
	lease := &Lease{
		EndpointHostPort: target.Host,
		FiberID:          fiber.ID,
		RevisionUID:      revision.UID,
		CloneKind:        fiber.Kind.String(),
		CloneMS:          acquired.Milliseconds(),
		RoutingKey:       fiber.RoutingKey,
		ServerPubCertPEM: fiber.serverPubCertPEM,
		CallerCert:       fiber.callerCert,
		Timeout:          timeout,
		Deadline:         deadline,
		AllowConcurrent:  allowConcurrent,
		wasCached:        reverify != nil,
		stage:            "proxy",
		acquireSpan:      acquireSpan,
		received:         received,
		started:          requestStarted,
		acqStart:         start,
		initAcquired:     acquired,
		namespace:        namespace,
		revision:         revision.Revision,
		metric:           metric,
		metrics:          metrics,
		router:           router,
		finishSlot:       finish,
		reverifyFn:       reverify,
		onRetry:          onRetry,
		recordReuseCache: recordReuseCache,
		cancelCtx:        cancel,
		clientCtx:        clientCtx,
		revCtx:           revCtx,
		spanCtx:          spanCtx,
		acqTraceCtx:      acquireTraceCtx,
		serverSpan:       serverSpan,
	}
	if reverify == nil {
		lease.recordAcquireSuccess(fiber.ID, fiber.Kind.String(), acquired, start.Add(acquired))
	}
	return lease, nil
}
