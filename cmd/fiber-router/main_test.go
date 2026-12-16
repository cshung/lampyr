// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"gopkg.in/yaml.v3"

	"github.com/hyperlight-dev/lampyr/internal/agentgateway"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
)

func TestWriteProbeResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.RequestURI() != "/readyz?version=test" {
			t.Fatalf("unexpected probe path: %s", request.URL.RequestURI())
		}
		response.WriteHeader(http.StatusServiceUnavailable)
		_, _ = response.Write([]byte("pending"))
	}))
	defer server.Close()

	_, portText, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := net.LookupPort("tcp", portText)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := writeProbeResponse(port, "/readyz?version=test", &output); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(output.String(), "HTTP/1.1 503 Service Unavailable\r\n") {
		t.Fatalf("unexpected response: %q", output.String())
	}
	if !strings.HasSuffix(output.String(), "\r\n\r\npending") {
		t.Fatalf("missing response body: %q", output.String())
	}
}

func TestGatewayDefaultCertificateIsExplicit(t *testing.T) {
	cfg, err := parseFlagsTo(nil, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.gatewayDefaultCert != "" || cfg.gatewayDefaultKey != "" {
		t.Fatalf(
			"default gateway certificate = (%q, %q), want explicit opt-in",
			cfg.gatewayDefaultCert,
			cfg.gatewayDefaultKey,
		)
	}
	for _, args := range [][]string{
		{"-gateway-default-cert=/tls/tls.crt"},
		{"-gateway-default-key=/tls/tls.key"},
	} {
		if _, err := parseFlagsTo(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted incomplete default certificate flags: %v", args)
		}
	}
	if _, err := parseFlagsTo([]string{
		"-gateway-default-cert=/tls/tls.crt",
		"-gateway-default-key=/tls/tls.key",
	}, &bytes.Buffer{}); err != nil {
		t.Fatalf("rejected complete default certificate flags: %v", err)
	}
}

func TestWriteProbeResponseRejectsInvalidInput(t *testing.T) {
	for _, test := range []struct {
		port int
		path string
	}{
		{0, "/readyz"},
		{65536, "/readyz"},
		{8080, "readyz"},
		{8080, "/readyz\nother"},
	} {
		if err := writeProbeResponse(test.port, test.path, &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted port %d path %q", test.port, test.path)
		}
	}
}

func TestTraceRouterRequestExcludesOnlyRouterProbes(t *testing.T) {
	for _, test := range []struct {
		name     string
		path     string
		selected bool
		want     bool
	}{
		{"health probe", "/healthz", false, false},
		{"readiness probe", "/readyz", false, false},
		{"selected health path", "/healthz", true, true},
		{"selected readiness path", "/readyz", true, true},
		{"application path", "/", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", test.path, nil)
			if test.selected {
				request.Header.Set("Knative-Serving-Namespace", "default")
				request.Header.Set("Knative-Serving-Revision", "demo-00001")
			}
			if got := traceRouterRequest(request); got != test.want {
				t.Fatalf("traceRouterRequest() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestTraceRouterHandlerUsesStableServerSpanName(t *testing.T) {
	previous := otel.GetTracerProvider()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		_ = provider.Shutdown(t.Context())
		otel.SetTracerProvider(previous)
	})
	handler := traceRouterHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://router/application", nil))
	for _, span := range recorder.Ended() {
		if span.SpanKind() == trace.SpanKindServer {
			if got := span.Name(); got != "lampyr.router.request" {
				t.Fatalf("server span name = %q, want lampyr.router.request", got)
			}
			return
		}
	}
	t.Fatal("server span was not recorded")
}

func TestParseFlagsCacheReuseEndpoints(t *testing.T) {
	cfg, err := parseFlags(nil)
	if err != nil {
		t.Fatalf("parseFlags(nil): %v", err)
	}
	if !cfg.cacheReuseEndpoints {
		t.Fatal("default cacheReuseEndpoints = false, want true")
	}

	cfgOff, err := parseFlags([]string{"--cache-reuse-endpoints=false"})
	if err != nil {
		t.Fatalf("parseFlags(--cache-reuse-endpoints=false): %v", err)
	}
	if cfgOff.cacheReuseEndpoints {
		t.Fatal("--cache-reuse-endpoints=false kept cacheReuseEndpoints = true")
	}

	var helpOut bytes.Buffer
	_, err = parseFlagsTo([]string{"--help"}, &helpOut)
	if got := flagExitCode(err); got != 0 {
		t.Fatalf("flagExitCode(--help) = %d, want 0", got)
	}
	_, err = parseFlagsTo([]string{"--unknown-flag"}, &helpOut)
	if got := flagExitCode(err); got != 2 {
		t.Fatalf("flagExitCode(--unknown-flag) = %d, want 2", got)
	}
}

// order records what a shutdown did, in order.
type order struct {
	mu     sync.Mutex
	events []string
}

func (o *order) add(event string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, event)
}

func (o *order) list() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.events)
}

type fakeRouter struct{ order *order }

func (r fakeRouter) Run(ctx context.Context) {
	<-ctx.Done()
	r.order.add("run stopped")
}

func (r fakeRouter) Close() error {
	r.order.add("router closed")
	return nil
}

// The router closes only after the requests in flight drained and its
// reload loop stopped, so neither uses a closed router.
func TestServeClosesTheRouterAfterTheDrainAndTheLoop(t *testing.T) {
	events := &order{}
	started, finish := make(chan struct{}), make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-finish
		events.add("request done")
	})}
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := &closingListener{Listener: inner, closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error)
	go func() { served <- serve(ctx, listener, server, fakeRouter{events}) }()
	requested := make(chan error, 1)
	go func() {
		response, err := http.Get("http://" + listener.Addr().String() + "/")
		if err == nil {
			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				err = fmt.Errorf("status %s", response.Status)
			}
		}
		requested <- err
	}()
	<-started
	cancel()
	// Shutdown closes the listener first, and Serve returns as soon as it
	// does; a serve that went on without waiting for the drain would stop
	// the loop and close the router from here, which the order below
	// catches if this check runs first.
	<-listener.closed
	if got := events.list(); len(got) != 0 {
		t.Fatalf("during the drain %v, want the router untouched", got)
	}
	select {
	case err := <-served:
		t.Fatalf("serve returned %v during the drain", err)
	default:
	}
	close(finish)
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if err := <-requested; err != nil {
		t.Fatalf("the drained request failed: %v", err)
	}
	if got, want := events.list(), []string{"request done", "run stopped", "router closed"}; !slices.Equal(got, want) {
		t.Fatalf("shutdown order %v, want %v", got, want)
	}
}

// closingListener tells when Shutdown has closed it.
type closingListener struct {
	net.Listener
	once   sync.Once
	closed chan struct{}
}

func (listener *closingListener) Close() error {
	err := listener.Listener.Close()
	listener.once.Do(func() { close(listener.closed) })
	return err
}

// releasingRouter closes, as Router.Close does, only once every request
// has released its fiber, here once every handler has ended.
type releasingRouter struct {
	fakeRouter
	releases *sync.WaitGroup
}

func (r releasingRouter) Close() error {
	r.releases.Wait()
	return r.fakeRouter.Close()
}

// At the drain deadline a stream and a hijacked connection, which Shutdown
// does not wait for, see their request contexts end, so the router's
// requests release their fibers. Serve can return before their handlers
// have: once Shutdown gives up at the deadline, nothing waits for them but
// Router.Close, which waits for every release, as this fake does.
func TestServeEndsLongRequestsAtTheDrainDeadline(t *testing.T) {
	drain := drainTimeout
	drainTimeout = 200 * time.Millisecond
	t.Cleanup(func() { drainTimeout = drain })
	events := &order{}
	var running, releases sync.WaitGroup
	running.Add(2)
	releases.Add(2)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/websocket" {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
		} else {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}
		running.Done()
		<-request.Context().Done()
		events.add(request.URL.Path + " ended")
		releases.Done()
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error)
	go func() { served <- serve(ctx, listener, server, releasingRouter{fakeRouter{events}, &releases}) }()
	for _, path := range []string{"/stream", "/websocket"} {
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: router\r\n\r\n"))
	}
	running.Wait()
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after the drain deadline")
	}
	got := events.list()
	stream, websocket := slices.Index(got, "/stream ended"), slices.Index(got, "/websocket ended")
	stopped, closed := slices.Index(got, "run stopped"), slices.Index(got, "router closed")
	if len(got) != 4 || stream < 0 || websocket < 0 || stopped < 0 || closed != 3 {
		t.Fatalf("shutdown order %v, want both requests ended and the loop stopped before the router closed", got)
	}
}

// A listener that fails with no shutdown still ends the requests in
// flight, or Router.Close would wait for their fibers forever.
func TestServeEndsRequestsWhenTheListenerFails(t *testing.T) {
	events := &order{}
	var releases sync.WaitGroup
	releases.Add(1)
	started := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		<-request.Context().Done()
		events.add("request ended")
		releases.Done()
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- serve(ctx, listener, server, releasingRouter{fakeRouter{events}, &releases}) }()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte("GET /stream HTTP/1.1\r\nHost: router\r\n\r\n"))
	<-started
	listener.Close()
	select {
	case err := <-served:
		if err == nil {
			t.Fatal("serve returned nil, want the listener's error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not return after the listener failed")
	}
	// Serve stops the loop while the handler may still be seeing its
	// context end, so only Router.Close's wait for the release puts the
	// request ahead of anything.
	got := events.list()
	ended, stopped := slices.Index(got, "request ended"), slices.Index(got, "run stopped")
	if len(got) != 3 || ended < 0 || stopped < 0 || slices.Index(got, "router closed") != 2 {
		t.Fatalf("shutdown order %v, want the request ended and the loop stopped before the router closed", got)
	}
}

func TestServeEndsHijackedOnlyWebSocketAtDrainDeadline(t *testing.T) {
	drain := drainTimeout
	drainTimeout = 100 * time.Millisecond
	t.Cleanup(func() { drainTimeout = drain })

	events := &order{}
	var running, releases sync.WaitGroup
	abort := make(chan struct{})
	running.Add(1)
	releases.Add(1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		running.Done()
		select {
		case <-request.Context().Done():
		case <-abort:
		}
		events.add("websocket ended")
		releases.Done()
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, listener, server, releasingRouter{fakeRouter{events}, &releases}) }()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET /websocket HTTP/1.1\r\nHost: router\r\n\r\n"))

	running.Wait()
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(800 * time.Millisecond):
		close(abort)
		t.Fatal("serve hung past drainTimeout when only a hijacked WebSocket was active")
	}
	got := events.list()
	if slices.Index(got, "websocket ended") < 0 || slices.Index(got, "router closed") != len(got)-1 {
		t.Fatalf("shutdown order %v, want websocket ended before router closed", got)
	}
}

func TestManifestRouterContainerArgsParseWithAcquireTimeoutOverride(t *testing.T) {
	raw, err := os.ReadFile("../../k8s/fiber-router.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var routerArgs []string
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if doc["kind"] != "Deployment" {
			continue
		}
		spec := doc["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		for _, c := range spec["containers"].([]any) {
			cm := c.(map[string]any)
			if cm["name"] == "router" {
				for _, a := range cm["args"].([]any) {
					routerArgs = append(routerArgs, a.(string))
				}
			}
		}
	}
	if len(routerArgs) == 0 {
		t.Fatal("router container args not found in k8s/fiber-router.yaml")
	}
	cfg, err := parseFlags(append(slices.Clone(routerArgs), "-acquire-timeout=30s"))
	if err != nil {
		t.Fatalf("parseFlags with manifest + acquire-timeout args: %v", err)
	}
	if cfg.acquireTimeout != 30*time.Second || cfg.gatewayConfig != "/var/run/lampyr-gateway/config.yaml" || cfg.listen != ":18090" {
		t.Fatalf("unexpected parsed flags: %+v", cfg)
	}
}

type noopResolver struct{}

func (noopResolver) Resolve(context.Context, string, string) (fiberdintegration.HomeGrant, error) {
	return fiberdintegration.HomeGrant{}, fmt.Errorf("unused")
}
func (noopResolver) Forget(string, string, string) {}
func (noopResolver) Retain(map[string]bool)        {}
func (noopResolver) Close() error                  { return nil }

func TestAgwDrainWaitsForServiceHTTPRequests(t *testing.T) {
	prev := drainTimeout
	drainTimeout = time.Second
	t.Cleanup(func() { drainTimeout = prev })

	svcEntered := make(chan struct{})
	svcRelease := make(chan struct{})
	svcUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(svcEntered)
		select {
		case <-svcRelease:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("service-drained-ok"))
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(svcUpstream.Close)

	router, err := fiberdintegration.NewRouter(noopResolver{}, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	table := agentgateway.NewTable()
	table.Replace([]agentgateway.RouteRule{{
		ID:         "svc-only",
		External:   true,
		PathPrefix: "/",
		Splits:     []agentgateway.WeightedSplit{{ServiceHost: strings.TrimPrefix(svcUpstream.URL, "http://"), Percent: 100}},
	}})

	agwReqCtx, cancelAgwRequests := context.WithCancel(context.Background())
	defer cancelAgwRequests()
	wsHandler := &agentgateway.WebSocketHandler{Router: router, Table: table, BaseCtx: agwReqCtx}
	wsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wsServer := &http.Server{
		Handler:     wsHandler,
		BaseContext: func(net.Listener) context.Context { return agwReqCtx },
	}
	go func() { _ = wsServer.Serve(wsLis) }()
	t.Cleanup(func() { _ = wsServer.Close() })

	grpcSrv := grpc.NewServer()
	t.Cleanup(grpcSrv.Stop)

	respCh := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, "http://"+wsLis.Addr().String()+"/slow-svc", nil)
		req.Header.Set("X-Lampyr-Route-Id", "svc-only")
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			respCh <- doErr
			return
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || buf.String() != "service-drained-ok" {
			respCh <- fmt.Errorf("status=%d body=%q", resp.StatusCode, buf.String())
			return
		}
		respCh <- nil
	}()

	<-svcEntered
	drainDone := make(chan struct{})
	drainFn := newAgwDrain(router, wsHandler, wsServer, grpcSrv, cancelAgwRequests)
	go func() {
		drainFn()
		close(drainDone)
	}()

	time.Sleep(50 * time.Millisecond)
	close(svcRelease)
	<-drainDone

	if err := <-respCh; err != nil {
		t.Fatalf("active Service-backed request was truncated during agwDrain: %v", err)
	}
}
