// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	netheader "knative.dev/networking/pkg/http/header"
)

// WebSocketHandler handles HTTP/1.1 Upgrade: websocket requests, reuse-mode
// Fiber routes (enforcing FiberID-keyed idle-only connection pooling and
// Reverify on pool miss), and mixed HTTP/1.1 + h2c split routes forwarded by
// agentgateway.
type WebSocketHandler struct {
	Router       *fiberdintegration.Router
	Table        *Table
	BaseCtx      context.Context
	Transport    http.RoundTripper
	H2CTransport http.RoundTripper

	h1Once  sync.Once
	h1Def   http.RoundTripper
	h2cOnce sync.Once
	h2cDef  http.RoundTripper
	buffers proxyBufferPool

	drainMu  sync.Mutex
	stopping bool
	inFlight int
	drained  chan struct{}
}

// Keep ReverseProxy's default copy size, but share scratch space across requests.
type proxyBuffer [32 * 1024]byte

type proxyBufferPool struct {
	pool sync.Pool
}

func (p *proxyBufferPool) Get() []byte {
	buf, _ := p.pool.Get().(*proxyBuffer)
	if buf == nil {
		buf = new(proxyBuffer)
	}
	return buf[:]
}

func (p *proxyBufferPool) Put(buf []byte) {
	// The next response may belong to a different workload.
	clear(buf)
	p.pool.Put((*proxyBuffer)(buf))
}

// StopAccepting causes subsequent requests to fail with 503 while existing
// requests (including Service-backed HTTP and hijacked WebSockets) drain.
func (h *WebSocketHandler) StopAccepting() {
	h.drainMu.Lock()
	defer h.drainMu.Unlock()
	if !h.stopping {
		h.stopping = true
		h.drained = make(chan struct{})
		if h.inFlight == 0 {
			close(h.drained)
		}
	}
}

// Wait blocks until all in-flight WebSocketHandler requests (including
// Service-backed HTTP and hijacked WebSockets) finish or ctx expires.
func (h *WebSocketHandler) Wait(ctx context.Context) error {
	h.StopAccepting()
	h.drainMu.Lock()
	ch := h.drained
	h.drainMu.Unlock()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *WebSocketHandler) beginRequest() bool {
	h.drainMu.Lock()
	defer h.drainMu.Unlock()
	if h.stopping {
		return false
	}
	h.inFlight++
	return true
}

func (h *WebSocketHandler) endRequest() {
	h.drainMu.Lock()
	defer h.drainMu.Unlock()
	h.inFlight--
	if h.stopping && h.inFlight == 0 && h.drained != nil {
		close(h.drained)
	}
}

type cancelBoundBody struct {
	io.ReadWriteCloser
	stop func() bool
}

func (c *cancelBoundBody) CloseWrite() error {
	if cw, ok := c.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *cancelBoundBody) Close() error {
	if c.stop != nil {
		c.stop()
	}
	return c.ReadWriteCloser.Close()
}

type hijackBoundWriter struct {
	http.ResponseWriter
	baseCtx context.Context
}

func (hw *hijackBoundWriter) Unwrap() http.ResponseWriter {
	return hw.ResponseWriter
}

func (hw *hijackBoundWriter) Flush() {
	if f, ok := hw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (hw *hijackBoundWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := hw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil || hw.baseCtx == nil {
		return conn, rw, err
	}
	stop := context.AfterFunc(hw.baseCtx, func() { _ = conn.Close() })
	return &cancelBoundConn{Conn: conn, stop: stop}, rw, nil
}

type cancelBoundConn struct {
	net.Conn
	stop func() bool
}

func (c *cancelBoundConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *cancelBoundConn) Close() error {
	if c.stop != nil {
		c.stop()
	}
	return c.Conn.Close()
}

type writeTrackedWriter struct {
	http.ResponseWriter
	failed *atomic.Bool
}

func (wt *writeTrackedWriter) Unwrap() http.ResponseWriter {
	return wt.ResponseWriter
}

func (wt *writeTrackedWriter) Flush() {
	if f, ok := wt.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (wt *writeTrackedWriter) Write(p []byte) (int, error) {
	n, err := wt.ResponseWriter.Write(p)
	if err != nil {
		wt.failed.Store(true)
	}
	return n, err
}

func (wt *writeTrackedWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := wt.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not support hijacking")
	}
	return hj.Hijack()
}

func (h *WebSocketHandler) http1Transport() http.RoundTripper {
	if h.Transport != nil {
		return h.Transport
	}
	if h.Router != nil && h.Router.HTTP1Transport() != nil {
		return h.Router.HTTP1Transport()
	}
	h.h1Once.Do(func() {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		tr.MaxIdleConns = 1024
		tr.MaxIdleConnsPerHost = 32
		h.h1Def = tr
	})
	return h.h1Def
}

func (h *WebSocketHandler) h2cTransport() http.RoundTripper {
	if h.H2CTransport != nil {
		return h.H2CTransport
	}
	if h.Router != nil && h.Router.H2CTransport() != nil {
		return h.Router.H2CTransport()
	}
	h.h2cOnce.Do(func() {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		tr.MaxIdleConns = 1024
		tr.MaxIdleConnsPerHost = 32
		tr.Protocols = new(http.Protocols)
		tr.Protocols.SetUnencryptedHTTP2(true)
		h.h2cDef = tr
	})
	return h.h2cDef
}

type wsObservedBody struct {
	io.ReadWriteCloser
	failed *atomic.Bool
}

func isBenignUpgradeClose(err error) bool {
	return err == nil ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed)
}

func (b *wsObservedBody) Read(p []byte) (int, error) {
	n, err := b.ReadWriteCloser.Read(p)
	if !isBenignUpgradeClose(err) {
		b.failed.Store(true)
	}
	return n, err
}

func (b *wsObservedBody) Write(p []byte) (int, error) {
	n, err := b.ReadWriteCloser.Write(p)
	if !isBenignUpgradeClose(err) {
		b.failed.Store(true)
	}
	return n, err
}

type wsObservedBodyCloseWriter struct {
	*wsObservedBody
	cw interface{ CloseWrite() error }
}

func (b *wsObservedBodyCloseWriter) CloseWrite() error {
	err := b.cw.CloseWrite()
	if !isBenignUpgradeClose(err) {
		b.failed.Store(true)
	}
	return err
}

func observeWSBody(body io.ReadWriteCloser, failed *atomic.Bool) io.ReadWriteCloser {
	obs := &wsObservedBody{ReadWriteCloser: body, failed: failed}
	if cw, ok := body.(interface{ CloseWrite() error }); ok {
		return &wsObservedBodyCloseWriter{wsObservedBody: obs, cw: cw}
	}
	return obs
}

type duplexSafeBody struct {
	body        io.ReadCloser
	rc          *http.ResponseController
	mu          sync.Mutex
	drained     bool
	wg          sync.WaitGroup
	interrupted atomic.Bool
	closing     atomic.Bool
	sawEOF      atomic.Bool
}

func (d *duplexSafeBody) Read(p []byte) (int, error) {
	if d.interrupted.Load() {
		return 0, context.DeadlineExceeded
	}
	if d.closing.Load() {
		return 0, io.EOF
	}
	d.wg.Add(1)
	defer d.wg.Done()
	if d.interrupted.Load() {
		return 0, context.DeadlineExceeded
	}
	if d.closing.Load() {
		return 0, io.EOF
	}
	n, err := d.body.Read(p)
	if errors.Is(err, io.EOF) {
		d.sawEOF.Store(true)
	}
	return n, err
}

func (d *duplexSafeBody) Close() error {
	return nil
}

func (d *duplexSafeBody) interrupt() {
	d.interrupted.Store(true)
	d.mu.Lock()
	if !d.drained && !d.sawEOF.Load() {
		_ = d.rc.SetReadDeadline(time.Now())
	}
	d.mu.Unlock()
}

func (d *duplexSafeBody) drainBeforeReturn(req *http.Request) {
	d.closing.Store(true)
	d.mu.Lock()
	d.drained = true
	if !d.sawEOF.Load() {
		_ = d.rc.SetReadDeadline(time.Now())
	}
	d.mu.Unlock()
	d.wg.Wait()
	req.Body = d.body
	if d.sawEOF.Load() {
		_ = d.rc.SetReadDeadline(time.Time{})
	} else {
		_ = d.body.Close()
	}
}

func (h *WebSocketHandler) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if !h.beginRequest() {
		http.Error(w, "fiber-router is shutting down", http.StatusServiceUnavailable)
		return
	}
	defer h.endRequest()

	routeID := request.Header.Get("X-Lampyr-Route-Id")
	fromExtHTTP := request.Header.Get("X-Lampyr-External-Http") == "1"
	fromExternal := fromExtHTTP || request.Header.Get("X-Lampyr-External") == "1"
	request.Header.Del("X-Lampyr-Route-Id")
	request.Header.Del("X-Lampyr-External")
	request.Header.Del("X-Lampyr-External-Http")
	request.Header.Del("Knative-Serving-Namespace")
	request.Header.Del("Knative-Serving-Revision")

	if h.Table == nil || h.Router == nil {
		http.Error(w, "Knative Route is not ready", http.StatusServiceUnavailable)
		return
	}
	if routeID == "" {
		http.Error(w, "invalid Knative Route selection", http.StatusBadRequest)
		return
	}
	var (
		rule RouteRule
		ok   bool
	)
	if orderedList, isOrdered := strings.CutPrefix(routeID, "ordered:"); isOrdered {
		rule, ok = h.lookupOrderedRule(orderedList, request, fromExternal)
		if !ok {
			http.NotFound(w, request)
			return
		}
		if fromExtHTTP && rule.External && rule.HTTPRedirect {
			redirHost := request.Host
			if hostOnly, _, err := net.SplitHostPort(redirHost); err == nil && hostOnly != "" {
				redirHost = hostOnly
			}
			target := "https://" + redirHost + request.URL.RequestURI()
			http.Redirect(w, request, target, http.StatusMovedPermanently)
			return
		}
	} else {
		rule, ok = h.Table.lookupReadOnly(routeID)
		if !ok {
			http.Error(w, "Knative Route is not ready", http.StatusServiceUnavailable)
			return
		}
	}
	for _, k := range sortedHeaderKeys(rule.Append) {
		request.Header.Set(k, rule.Append[k])
	}
	if rule.RewriteHost != "" {
		request.Host = rule.RewriteHost
		request.Header.Del("Host")
	}
	split, ok := rule.SelectSplit()
	if !ok {
		http.Error(w, "Knative Route has no traffic split", http.StatusServiceUnavailable)
		return
	}
	for _, k := range sortedHeaderKeys(split.AppendHeaders) {
		request.Header.Set(k, split.AppendHeaders[k])
	}
	request.Header.Del("Knative-Serving-Namespace")
	request.Header.Del("Knative-Serving-Revision")
	netheader.RewriteHostOut(request)

	var duplexBody *duplexSafeBody
	isWSUpgrade := websocket.IsWebSocketUpgrade(request)
	if request.ProtoMajor == 1 {
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		if request.Body != nil && request.Body != http.NoBody {
			duplexBody = &duplexSafeBody{body: request.Body, rc: rc}
			request.Body = duplexBody
			defer duplexBody.drainBeforeReturn(request)
		}
	}
	traceCtx := otel.GetTextMapPropagator().Extract(request.Context(), propagation.HeaderCarrier(request.Header))
	if split.ServiceHost != "" {
		svcProxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: split.ServiceHost})
		svcProxy.BufferPool = &h.buffers
		if (split.H2C || rule.H2C) && !isWSUpgrade {
			svcProxy.Transport = h.h2cTransport()
		} else {
			svcProxy.Transport = h.http1Transport()
		}
		svcProxy.FlushInterval = -1
		svcClientCtx := request.Context()
		svcReqCtx := traceCtx
		var svcDeadline time.Time
		if rule.Timeout > 0 {
			svcDeadline = time.Now().Add(rule.Timeout)
			var cancelSvc context.CancelFunc
			svcReqCtx, cancelSvc = context.WithDeadline(svcReqCtx, svcDeadline)
			defer cancelSvc()
		}
		var svcWriteFailed atomic.Bool
		var svcUpgraded atomic.Bool
		svcRC := http.NewResponseController(w)
		if !svcDeadline.IsZero() {
			_ = svcRC.SetWriteDeadline(svcDeadline.Add(2 * time.Second))
			defer func() {
				if !svcWriteFailed.Load() && !svcUpgraded.Load() {
					_ = svcRC.SetWriteDeadline(time.Time{})
				}
			}()
		}
		svcProxy.ModifyResponse = func(resp *http.Response) error {
			if resp.StatusCode == http.StatusSwitchingProtocols {
				svcUpgraded.Store(true)
				if !svcDeadline.IsZero() {
					_ = svcRC.SetWriteDeadline(time.Time{})
				}
				if h.BaseCtx != nil {
					if conn, ok := resp.Body.(io.ReadWriteCloser); ok {
						stop := context.AfterFunc(h.BaseCtx, func() { _ = conn.Close() })
						resp.Body = &cancelBoundBody{ReadWriteCloser: conn, stop: stop}
					}
				}
				return nil
			}
			if !svcDeadline.IsZero() {
				_ = svcRC.SetWriteDeadline(svcDeadline)
			}
			return nil
		}
		svcProxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
			if !svcDeadline.IsZero() {
				_ = svcRC.SetWriteDeadline(time.Now().Add(2 * time.Second))
			}
			timedOut := !svcDeadline.IsZero() && (errors.Is(svcReqCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || !time.Now().Before(svcDeadline))
			if timedOut && (svcClientCtx.Err() == nil || (duplexBody != nil && duplexBody.interrupted.Load())) {
				http.Error(w, "upstream service timed out", http.StatusGatewayTimeout)
				return
			}
			if svcClientCtx.Err() != nil {
				return
			}
			http.Error(w, "upstream service did not answer", http.StatusBadGateway)
		}
		stopClient := context.AfterFunc(svcClientCtx, func() {})
		if svcReqCtx != svcClientCtx || h.BaseCtx != nil {
			var cancelOnClient context.CancelFunc
			svcReqCtx, cancelOnClient = context.WithCancel(svcReqCtx)
			stopClient = context.AfterFunc(svcClientCtx, cancelOnClient)
			if h.BaseCtx != nil {
				stopBase := context.AfterFunc(h.BaseCtx, cancelOnClient)
				defer stopBase()
			}
			defer cancelOnClient()
		}
		if duplexBody != nil {
			stopBody := context.AfterFunc(svcReqCtx, duplexBody.interrupt)
			defer stopBody()
		}
		defer stopClient()
		svcWriter := w
		if !svcDeadline.IsZero() {
			svcWriter = &writeTrackedWriter{ResponseWriter: svcWriter, failed: &svcWriteFailed}
		}
		if h.BaseCtx != nil && isWSUpgrade {
			svcWriter = &hijackBoundWriter{ResponseWriter: svcWriter, baseCtx: h.BaseCtx}
		}
		svcProxy.ServeHTTP(svcWriter, request.WithContext(svcReqCtx))
		return
	}

	if split.Namespace == "" || split.Revision == "" {
		http.Error(w, "invalid Knative Revision selection", http.StatusBadRequest)
		return
	}

	var routeDeadline time.Time
	if rule.Timeout > 0 {
		routeDeadline = time.Now().Add(rule.Timeout)
	}
	useH2C := (split.H2C || rule.H2C) && !isWSUpgrade
	hasCustomTransport := (useH2C && h.H2CTransport != nil) || (!useH2C && h.Transport != nil)

	clientCtx := request.Context()
	if h.BaseCtx != nil {
		var cancelAcq context.CancelFunc
		traceCtx, cancelAcq = context.WithCancel(traceCtx)
		stopBaseAcq := context.AfterFunc(h.BaseCtx, cancelAcq)
		defer stopBaseAcq()
		defer cancelAcq()
	}
	acqCtx := fiberdintegration.WithRouteTimeout(traceCtx, rule.Timeout)
	var (
		lease   *fiberdintegration.Lease
		failure *fiberdintegration.AcquireFailure
	)
	if isWSUpgrade || hasCustomTransport {
		lease, failure = h.Router.BeginUpgradeAcquisition(
			acqCtx,
			split.Namespace,
			split.Revision,
			request.Method,
			request.URL.RequestURI(),
		)
	} else {
		lease, failure = h.Router.BeginAcquisition(
			acqCtx,
			split.Namespace,
			split.Revision,
			request.Method,
			request.URL.RequestURI(),
		)
	}
	if failure != nil {
		if failure.RetryAfter != "" {
			w.Header().Set("Retry-After", failure.RetryAfter)
		}
		http.Error(w, strings.TrimSuffix(failure.Body, "\n"), failure.Status)
		return
	}

	effectiveDeadline := lease.Deadline
	if !routeDeadline.IsZero() && routeDeadline.Before(effectiveDeadline) {
		effectiveDeadline = routeDeadline
	}

	var upgradeCopyFailed atomic.Bool
	reverifyFailed := false
	recordedStatus := http.StatusOK
	outcome := fiberdintegration.LeaseOK
	defer func() {
		if reverifyFailed {
			return
		}
		if !time.Now().Before(effectiveDeadline) && outcome == fiberdintegration.LeaseOK {
			if lease.AllowConcurrent {
				outcome = fiberdintegration.LeaseUpstreamFailed
			} else {
				outcome = fiberdintegration.LeaseDestroySlot
			}
			recordedStatus = http.StatusGatewayTimeout
		} else if upgradeCopyFailed.Load() && outcome == fiberdintegration.LeaseOK {
			outcome = fiberdintegration.LeaseUpstreamFailed
		}
		lease.Finish(recordedStatus, outcome)
	}()

	proxyBaseCtx, cancelProxy := context.WithDeadline(lease.Context(), effectiveDeadline)
	stopClient := context.AfterFunc(clientCtx, cancelProxy)
	defer stopClient()
	if h.BaseCtx != nil {
		stopBase := context.AfterFunc(h.BaseCtx, cancelProxy)
		defer stopBase()
	}
	if duplexBody != nil {
		stopBody := context.AfterFunc(proxyBaseCtx, duplexBody.interrupt)
		defer stopBody()
	}
	defer cancelProxy()

	var downstreamWriteFailed atomic.Bool
	var revUpgraded atomic.Bool
	revRC := http.NewResponseController(w)
	if !effectiveDeadline.IsZero() {
		_ = revRC.SetWriteDeadline(effectiveDeadline.Add(2 * time.Second))
		defer func() {
			if !downstreamWriteFailed.Load() && !revUpgraded.Load() {
				_ = revRC.SetWriteDeadline(time.Time{})
			}
		}()
	}

	defer func() {
		if failure := recover(); failure != nil {
			if failure == http.ErrAbortHandler {
				if !time.Now().Before(effectiveDeadline) {
					if lease.AllowConcurrent {
						outcome = fiberdintegration.LeaseUpstreamFailed
					} else {
						outcome = fiberdintegration.LeaseDestroySlot
					}
					recordedStatus = http.StatusGatewayTimeout
				} else if clientCtx.Err() != nil {
					outcome = cancelOutcome(lease)
					recordedStatus = 499
				} else if !lease.AllowConcurrent {
					outcome = fiberdintegration.LeaseDestroySlot
					recordedStatus = http.StatusBadGateway
				} else {
					outcome = fiberdintegration.LeaseUpstreamFailed
					recordedStatus = http.StatusBadGateway
				}
			}
			panic(failure)
		}
	}()

	canIdleVerify := !isWSUpgrade && !hasCustomTransport && lease.Cached()
	origBody := request.Body

	serveAttempt := func(
		hostPort, fiberID, cloneKind string,
		cloneMS int64,
		routingKey, serverPubCertPEM string,
		callerCert *tls.Certificate,
		idleOnly bool,
	) bool {
		needsReverify := false
		attemptCtx := fiberdintegration.WithFiberPoolContext(proxyBaseCtx, fiberID, idleOnly)
		attemptCtx = fiberdintegration.WithFiberHandoffCertContext(attemptCtx, routingKey, serverPubCertPEM, callerCert)
		proxyReq := request.WithContext(attemptCtx)
		if hasCustomTransport {
			otel.GetTextMapPropagator().Inject(lease.Context(), propagation.HeaderCarrier(proxyReq.Header))
		}
		wasRead := func() bool { return false }
		if idleOnly && origBody != nil && origBody != http.NoBody {
			var guarded io.ReadCloser
			guarded, wasRead = fiberdintegration.NewVerifyBodyGuard(origBody)
			proxyReq.Body = guarded
		} else {
			proxyReq.Body = origBody
		}

		target := &url.URL{Scheme: "http", Host: hostPort}
		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.BufferPool = &h.buffers
		if useH2C {
			proxy.Transport = h.h2cTransport()
		} else {
			proxy.Transport = h.http1Transport()
		}
		proxy.FlushInterval = -1
		var headersSent atomic.Bool
		proxy.ModifyResponse = func(response *http.Response) error {
			headersSent.Store(true)
			recordedStatus = response.StatusCode
			if response.StatusCode == http.StatusSwitchingProtocols {
				revUpgraded.Store(true)
				if !effectiveDeadline.IsZero() {
					_ = revRC.SetWriteDeadline(time.Time{})
				}
				lease.OnWebSocketSwitch()
				if conn, ok := response.Body.(io.ReadWriteCloser); ok {
					observed := observeWSBody(conn, &upgradeCopyFailed)
					stop := context.AfterFunc(proxyBaseCtx, func() { _ = observed.Close() })
					response.Body = &cancelBoundBody{ReadWriteCloser: observed, stop: stop}
				}
			} else if !effectiveDeadline.IsZero() {
				_ = revRC.SetWriteDeadline(effectiveDeadline)
			}
			if _, present := response.Header["Content-Type"]; !present {
				w.Header()["Content-Type"] = nil
			}
			response.Header.Set("X-Fiberd-Clone-Ms", fmt.Sprint(cloneMS))
			response.Header.Set("X-Fiberd-Clone", cloneKind)
			return nil
		}
		proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
			if idleOnly && !headersSent.Load() && !wasRead() && fiberdintegration.IsCachedPoolMiss(err) {
				needsReverify = true
				return
			}
			if !effectiveDeadline.IsZero() {
				_ = revRC.SetWriteDeadline(time.Now().Add(2 * time.Second))
			}
			if errors.Is(proxyBaseCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || !time.Now().Before(effectiveDeadline) {
				if lease.AllowConcurrent {
					outcome = fiberdintegration.LeaseUpstreamFailed
				} else {
					outcome = fiberdintegration.LeaseDestroySlot
				}
				recordedStatus = http.StatusGatewayTimeout
				http.Error(w, "the Revision's timeout passed before its Fiber answered", http.StatusGatewayTimeout)
				return
			}
			if clientCtx.Err() != nil {
				outcome = cancelOutcome(lease)
				recordedStatus = 499
				return
			}
			outcome = fiberdintegration.LeaseUpstreamFailed
			recordedStatus = http.StatusBadGateway
			http.Error(w, "the Revision's Fiber did not answer", http.StatusBadGateway)
		}
		revWriter := w
		if !effectiveDeadline.IsZero() {
			revWriter = &writeTrackedWriter{ResponseWriter: revWriter, failed: &downstreamWriteFailed}
		}
		if isWSUpgrade {
			revWriter = &hijackBoundWriter{ResponseWriter: revWriter, baseCtx: proxyBaseCtx}
		}
		proxy.ServeHTTP(revWriter, proxyReq)
		return needsReverify
	}

	if serveAttempt(
		lease.EndpointHostPort,
		lease.FiberID,
		lease.CloneKind,
		lease.CloneMS,
		lease.RoutingKey,
		lease.ServerPubCertPEM,
		lease.CallerCert,
		canIdleVerify,
	) {
		revSnap, revFail := lease.Reverify(proxyBaseCtx)
		if revFail != nil {
			reverifyFailed = true
			if errors.Is(proxyBaseCtx.Err(), context.DeadlineExceeded) || !time.Now().Before(effectiveDeadline) {
				http.Error(w, "the Revision's timeout passed before a Fiber was available", http.StatusGatewayTimeout)
				return
			}
			if revFail.RetryAfter != "" {
				w.Header().Set("Retry-After", revFail.RetryAfter)
			}
			http.Error(w, strings.TrimSuffix(revFail.Body, "\n"), revFail.Status)
			return
		}
		serveAttempt(
			revSnap.EndpointHostPort,
			revSnap.FiberID,
			revSnap.CloneKind,
			revSnap.CloneMS,
			revSnap.RoutingKey,
			revSnap.ServerPubCertPEM,
			revSnap.CallerCert,
			false,
		)
	}
}

func (h *WebSocketHandler) lookupOrderedRule(orderedList string, request *http.Request, fromExternal bool) (RouteRule, bool) {
	reqHost := strings.ToLower(strings.TrimSpace(request.Host))
	if hostOnly, _, err := net.SplitHostPort(reqHost); err == nil {
		reqHost = hostOnly
	}
	reqPath := request.URL.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	for _, rawID := range strings.Split(orderedList, ",") {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		cand, ok := h.Table.lookupReadOnly(id)
		if !ok {
			continue
		}
		if fromExternal && !cand.External {
			continue
		}
		if !ruleHostMatchesRequest(cand.Hostnames, reqHost) {
			continue
		}
		if !hasLiteralPrefix(normalizeRulePath(cand.PathPrefix), reqPath) {
			continue
		}
		if !requestHasHeaders(request.Header, cand.Headers) {
			continue
		}
		return cand, true
	}
	return RouteRule{}, false
}

func requestHasHeaders(have http.Header, want map[string]string) bool {
	for name, value := range want {
		if !slices.Contains(have.Values(name), value) {
			return false
		}
	}
	return true
}

func ruleHostMatchesRequest(hostnames []string, reqHost string) bool {
	if len(hostnames) == 0 {
		return true
	}
	for _, h := range hostnames {
		nh := strings.ToLower(strings.TrimSpace(h))
		if nh == "" || nh == "*" || nh == reqHost {
			return true
		}
		if strings.HasPrefix(nh, "*.") {
			suffix := nh[1:]
			if strings.HasSuffix(reqHost, suffix) && len(reqHost) > len(suffix) {
				return true
			}
		}
	}
	return false
}
