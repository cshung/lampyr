// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	consumer "github.com/Azure/fiberd/sdk/go/client"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/gorilla/websocket"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"
)

type fakeFiberClient struct {
	mu          sync.Mutex
	endpoint    string
	clones      int
	released    []string
	cloneNotify chan struct{}
	blockClone  chan struct{}
}

func (c *fakeFiberClient) Clone(ctx context.Context, _, _ string, _ time.Duration, _ []byte) (consumer.Fiber, error) {
	if c.cloneNotify != nil {
		select {
		case c.cloneNotify <- struct{}{}:
		default:
		}
	}
	if c.blockClone != nil {
		select {
		case <-c.blockClone:
		case <-ctx.Done():
			return consumer.Fiber{}, ctx.Err()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clones++
	return consumer.Fiber{
		ID:       fmt.Sprintf("fiber-%d", c.clones),
		Endpoint: "tcp://" + c.endpoint,
		Kind:     consumer.Create,
	}, nil
}

func (c *fakeFiberClient) Release(_ context.Context, id string, _ bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.released = append(c.released, id)
	return nil
}

type fakeHomeResolver struct {
	client *fakeFiberClient
}

func (r fakeHomeResolver) Resolve(context.Context, string, string) (fiberdintegration.HomeGrant, error) {
	return fiberdintegration.HomeGrant{
		UID:       "grant-1",
		Token:     "token-1",
		MaxFibers: 8,
		Client:    r.client,
	}, nil
}

func (r fakeHomeResolver) Forget(string, string, string) {}
func (r fakeHomeResolver) Retain(map[string]bool)        {}
func (r fakeHomeResolver) Close() error                  { return nil }

func setupTestRouter(t *testing.T, mode string, handler http.Handler) (*fiberdintegration.Router, *fakeFiberClient) {
	t.Helper()
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)

	fc := &fakeFiberClient{
		endpoint: strings.TrimPrefix(upstream.URL, "http://"),
	}
	routesDir := t.TempDir()
	execPolicy := project.ExecutionPolicy{Mode: mode}
	if mode == project.ExecutionReuse {
		execPolicy.IdleTimeout = "30s"
	}
	rev := fiberdintegration.RevisionRoute{
		Kind:      "revision",
		Namespace: "default",
		Revision:  "hello-00001",
		Execution: execPolicy,
		Timeout:   "30s",
		Routed:    true,
	}
	raw, err := json.Marshal(rev)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(routesDir, "revision-default_hello-00001.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	router, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	router.CacheReuseEndpoints = true
	t.Cleanup(func() { _ = router.Close() })
	return router, fc
}

func TestExtProcAcquiresEndpointAndReleasesFreshFiber(t *testing.T) {
	router, fc := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "route-1",
		External:   true,
		Hostnames:  []string{"hello.default.localhost"},
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "hello-00001",
			Percent:   100,
		}},
	}})

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcServer, &ExtProcServer{
		Router: router,
		Table:  table,
	})
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	client := extprocv3.NewExternalProcessorClient(conn)
	stream, err := client.Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	routeMeta, _ := structpb.NewStruct(map[string]any{"id": "route-1"})
	if err := stream.Send(&extprocv3.ProcessingRequest{
		MetadataContext: &corev3.Metadata{
			FilterMetadata: map[string]*structpb.Struct{
				"lampyr.route": routeMeta,
			},
		},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				EndOfStream: true,
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":method", RawValue: []byte("GET")},
						{Key: ":path", RawValue: []byte("/hello")},
					},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	reqResp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	gotTarget := reqResp.GetDynamicMetadata().GetFields()["fiberTarget"].GetStringValue()
	if gotTarget != fc.endpoint {
		t.Fatalf("extproc.fiberTarget = %q, want %q", gotTarget, fc.endpoint)
	}

	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				EndOfStream: false,
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":status", RawValue: []byte("200")},
						{Key: "content-length", RawValue: []byte("2")},
					},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	respResp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	var sawCloneHeader bool
	for _, h := range respResp.GetResponseHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
		if h.GetHeader().GetKey() == "x-fiberd-clone" && string(h.GetHeader().GetRawValue()) == "CREATE" {
			sawCloneHeader = true
		}
	}
	if !sawCloneHeader {
		t.Fatalf("missing x-fiberd-clone response header in %+v", respResp)
	}

	// ResponseHeaders and a non-final gRPC body chunk must keep the lease
	// active until response trailers complete the stream.
	fc.mu.Lock()
	releasedMidBody := len(fc.released)
	fc.mu.Unlock()
	if releasedMidBody != 0 {
		t.Fatalf("fresh fiber was released before response body finished: %v", fc.released)
	}

	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{
				Body:        []byte{0, 0, 0, 0, 2, 'o', 'k'},
				EndOfStream: false,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	bodyResp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	streamed := bodyResp.GetResponseBody().GetResponse().GetBodyMutation().GetStreamedResponse()
	if streamed == nil || streamed.GetEndOfStream() {
		t.Fatalf("non-final gRPC body response = %+v", bodyResp)
	}
	noEarlyReleaseUntil := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(noEarlyReleaseUntil) {
		fc.mu.Lock()
		releasedBeforeTrailers := len(fc.released)
		fc.mu.Unlock()
		if releasedBeforeTrailers != 0 {
			t.Fatalf("fresh fiber was released before gRPC trailers: %v", fc.released)
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := stream.Send(&extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseTrailers{
			ResponseTrailers: &extprocv3.HttpTrailers{
				Trailers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: "grpc-status", RawValue: []byte("0")},
					{Key: "grpc-message", RawValue: []byte("ok")},
				}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	trailerResp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if trailers := trailerResp.GetResponseTrailers(); trailers == nil || trailers.GetHeaderMutation() != nil {
		t.Fatalf("gRPC trailers were not preserved unchanged: %+v", trailerResp)
	}
	_ = stream.CloseSend()
	_, _ = stream.Recv()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		fc.mu.Lock()
		n := len(fc.released)
		fc.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	fc.mu.Lock()
	if len(fc.released) != 1 || fc.released[0] != "fiber-1" {
		fc.mu.Unlock()
		t.Fatalf("fresh fiber released = %v, want [fiber-1]", fc.released)
	}
	fc.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if len(fc.released) != 1 {
		t.Fatalf("fresh fiber released more than once: %v", fc.released)
	}
}

func TestExtProcMidStreamEOFDestroysSingleConcurrencyReuseSlot(t *testing.T) {
	router, fc := setupTestRouter(t, project.ExecutionReuse, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "reuse-c1",
		External:   true,
		Hostnames:  []string{"reuse.default.localhost"},
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "hello-00001",
			Percent:   100,
		}},
	}})

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcServer, &ExtProcServer{Router: router, Table: table})
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	client := extprocv3.NewExternalProcessorClient(conn)
	stream, err := client.Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	routeMeta, _ := structpb.NewStruct(map[string]any{"id": "reuse-c1"})
	if err := stream.Send(&extprocv3.ProcessingRequest{
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{"lampyr.route": routeMeta}},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				EndOfStream: true,
				Headers:     &corev3.HeaderMap{Headers: []*corev3.HeaderValue{{Key: ":method", RawValue: []byte("GET")}, {Key: ":path", RawValue: []byte("/slow")}}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	// Half-close the ext_proc stream before response headers arrive (simulating
	// agentgateway dropping tx_req when a client disconnects mid-request).
	if err := stream.CloseSend(); err != nil {
		t.Fatal(err)
	}
	_, _ = stream.Recv()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		fc.mu.Lock()
		n := len(fc.released)
		fc.mu.Unlock()
		if n == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("c=1 reuse slot was not destroyed on premature ext_proc EOF")
}

func TestWebSocketHandlerHoldsFiberUntilSocketClose(t *testing.T) {
	upgrader := websocket.Upgrader{}
	router, fc := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			mt, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(mt, msg); err != nil {
				return
			}
		}
	}))
	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "ws-route",
		External:   true,
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "hello-00001",
			Percent:   100,
		}},
	}})
	srv := httptest.NewServer(&WebSocketHandler{Router: router, Table: table})
	t.Cleanup(srv.Close)

	hdr := http.Header{"X-Lampyr-Route-Id": []string{"ws-route"}}
	wsConn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws", hdr)
	if err != nil {
		t.Fatalf("websocket dial: %v", err)
	}
	if resp.Header.Get("X-Fiberd-Clone") != "CREATE" {
		t.Fatalf("X-Fiberd-Clone = %q, want CREATE", resp.Header.Get("X-Fiberd-Clone"))
	}
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_, echoed, err := wsConn.ReadMessage()
	if err != nil || string(echoed) != "hello" {
		t.Fatalf("websocket echo = %q, %v", echoed, err)
	}
	fc.mu.Lock()
	releasedWhileOpen := len(fc.released)
	fc.mu.Unlock()
	if releasedWhileOpen != 0 {
		t.Fatalf("fresh fiber was released while WebSocket remained open: %v", fc.released)
	}

	_ = wsConn.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		fc.mu.Lock()
		n := len(fc.released)
		fc.mu.Unlock()
		if n == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("fresh fiber was not released after WebSocket closed")
}

func TestCancelBoundBodyRejectsMissingCloseWrite(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	body := &cancelBoundBody{ReadWriteCloser: left}
	if err := body.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("CloseWrite without underlying support = %v, want errors.ErrUnsupported", err)
	}
}

func TestExtProcAndWebSocketIgnoreSpoofedKnativeRevisionHeaders(t *testing.T) {
	router, fc := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "public-route",
		External:   true,
		Hostnames:  []string{"public.default.localhost"},
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "hello-00001",
			Percent:   100,
		}},
	}})

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcServer, &ExtProcServer{Router: router, Table: table})
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	client := extprocv3.NewExternalProcessorClient(conn)
	stream, err := client.Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	routeMeta, _ := structpb.NewStruct(map[string]any{"id": "public-route"})
	if err := stream.Send(&extprocv3.ProcessingRequest{
		MetadataContext: &corev3.Metadata{
			FilterMetadata: map[string]*structpb.Struct{"lampyr.route": routeMeta},
		},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				EndOfStream: true,
				Headers: &corev3.HeaderMap{
					Headers: []*corev3.HeaderValue{
						{Key: ":method", RawValue: []byte("GET")},
						{Key: ":path", RawValue: []byte("/")},
						{Key: "knative-serving-namespace", RawValue: []byte("other-ns")},
						{Key: "knative-serving-revision", RawValue: []byte("secret-rev")},
					},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("spoofed headers caused unexpected immediate error: %+v", resp.GetImmediateResponse())
	}
	if got := resp.GetDynamicMetadata().GetFields()["fiberTarget"].GetStringValue(); got != fc.endpoint {
		t.Fatalf("fiberTarget = %q, want %q", got, fc.endpoint)
	}
	_ = stream.CloseSend()

	wsHandler := &WebSocketHandler{Router: router, Table: table}
	wsReq := httptest.NewRequest(http.MethodGet, "/ws", nil)
	wsReq.Header.Set("Knative-Serving-Namespace", "default")
	wsReq.Header.Set("Knative-Serving-Revision", "hello-00001")
	wsRec := httptest.NewRecorder()
	wsHandler.ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusBadRequest {
		t.Fatalf("WebSocketHandler without X-Lampyr-Route-Id returned %d, want 400", wsRec.Code)
	}
}

func TestStableRouteIDAndRetiredGraceLookup(t *testing.T) {
	r1 := RouteRule{
		External:   true,
		Hostnames:  []string{"b.example", "a.example"},
		PathPrefix: "/v1",
		Splits:     []WeightedSplit{{Namespace: "ns", Revision: "rev-1", Percent: 100}},
	}
	r2 := RouteRule{
		External:   true,
		Hostnames:  []string{"a.example", "b.example"},
		PathPrefix: "/v1",
		Splits:     []WeightedSplit{{Namespace: "ns", Revision: "rev-1", Percent: 100}},
	}
	id1 := StableRouteID("ing", "ns", "app", r1)
	id2 := StableRouteID("ing", "ns", "app", r2)
	if id1 != id2 {
		t.Fatalf("StableRouteID differed for identical host sets: %q vs %q", id1, id2)
	}
	if hyphenA, hyphenB := StableRouteID("rev", "a-b", "c", r1), StableRouteID("rev", "a", "b-c", r1); hyphenA == hyphenB {
		t.Fatalf("StableRouteID collided for hyphenated namespace/name pairs: %q", hyphenA)
	}
	r1.ID = id1
	table := NewTable()
	table.Replace([]RouteRule{r1})

	r3 := r1
	r3.PathPrefix = "/v2"
	r3.ID = StableRouteID("ing", "ns", "app", r3)
	table.Replace([]RouteRule{r3})

	if got, ok := table.Lookup(id1); !ok || got.PathPrefix != "/v1" {
		t.Fatalf("retired route ID %q not preserved during grace window: ok=%v, rule=%+v", id1, ok, got)
	}
	if got, ok := table.Lookup(r3.ID); !ok || got.PathPrefix != "/v2" {
		t.Fatalf("new route ID %q not found: ok=%v", r3.ID, ok)
	}
}

func TestTableLookupReturnsIndependentCopy(t *testing.T) {
	table := NewTable()
	table.Replace([]RouteRule{{
		ID:        "route-1",
		Hostnames: []string{"a.example"},
		Headers:   map[string]string{"x-match": "1"},
		Append:    map[string]string{"x-append": "1"},
		Splits: []WeightedSplit{{
			Namespace:     "ns",
			Revision:      "rev-1",
			Percent:       100,
			AppendHeaders: map[string]string{"x-split": "1"},
		}},
	}})

	got, ok := table.Lookup("route-1")
	if !ok {
		t.Fatal("route-1 not found")
	}
	got.Hostnames[0] = "mutated"
	got.Headers["x-match"] = "mutated"
	got.Append["x-append"] = "mutated"
	got.Splits[0].AppendHeaders["x-split"] = "mutated"

	again, _ := table.Lookup("route-1")
	if again.Hostnames[0] != "a.example" ||
		again.Headers["x-match"] != "1" ||
		again.Append["x-append"] != "1" ||
		again.Splits[0].AppendHeaders["x-split"] != "1" {
		t.Fatalf("Lookup result aliases stored rule: %+v", again)
	}
}

func TestRenderConfigHTTPRedirectAndMixedProtocolSplit(t *testing.T) {
	redirRule := RouteRule{
		ID:           "redir-1",
		External:     true,
		HTTPRedirect: true,
		Hostnames:    []string{"secure.default.localhost"},
		PathPrefix:   "/",
		Splits:       []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Percent: 100}},
	}
	rendered, err := RenderConfig(ConfigOptions{
		DefaultCert: "/tls/crt",
		DefaultKey:  "/tls/key",
	}, []RouteRule{redirRule})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rendered), "requestRedirect:") || !strings.Contains(string(rendered), "redir-1-http-redirect") {
		t.Fatalf("expected requestRedirect route in rendered config:\n%s", rendered)
	}
	if !strings.Contains(string(rendered), `default(proxy.error.reason, "") == "UpstreamFailure" && response.code == 503 ? 502 : response.code`) {
		t.Fatalf("expected UpstreamFailure 502 status transformation in rendered config:\n%s", rendered)
	}

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	upstreamLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstreamSrv := &http.Server{
		Protocols: protocols,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Upstream-Proto", r.Proto)
			_, _ = io.WriteString(w, r.Proto)
		}),
	}
	go func() { _ = upstreamSrv.Serve(upstreamLis) }()
	t.Cleanup(func() { _ = upstreamSrv.Close() })

	fc := &fakeFiberClient{endpoint: upstreamLis.Addr().String()}
	routesDir := t.TempDir()
	for _, revName := range []string{"h2c-rev", "h1-rev"} {
		raw, mErr := json.Marshal(fiberdintegration.RevisionRoute{
			Kind:      "revision",
			Namespace: "default",
			Revision:  revName,
			Execution: project.ExecutionPolicy{Mode: project.ExecutionFresh},
			Timeout:   "30s",
			Routed:    true,
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		if wErr := os.WriteFile(filepath.Join(routesDir, "revision-default_"+revName+".json"), raw, 0o644); wErr != nil {
			t.Fatal(wErr)
		}
	}
	router, err := fiberdintegration.NewRouter(fakeHomeResolver{client: fc}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "mixed-route",
		External:   true,
		PathPrefix: "/",
		Splits: []WeightedSplit{
			{Namespace: "default", Revision: "h2c-rev", H2C: true, Percent: 100},
			{Namespace: "default", Revision: "h1-rev", H2C: false, Percent: 0},
		},
	}})

	wsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wsSrv := &http.Server{
		Handler:   &WebSocketHandler{Router: router, Table: table},
		Protocols: protocols,
	}
	go func() { _ = wsSrv.Serve(wsLis) }()
	t.Cleanup(func() { _ = wsSrv.Close() })

	h2cTr := &http.Transport{Protocols: new(http.Protocols)}
	h2cTr.Protocols.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: h2cTr, Timeout: 5 * time.Second}

	req, err := http.NewRequest(http.MethodPost, "http://"+wsLis.Addr().String()+"/pkg.Service/Call", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Lampyr-Route-Id", "mixed-route")
	req.Header.Set("Content-Type", "application/grpc")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("h2c request through mixed-protocol server failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "HTTP/2.0" {
		t.Fatalf("h2c response = %d %q, want 200 HTTP/2.0", resp.StatusCode, body)
	}
}

func TestDataplaneServicePoliciesDuplexTimeoutAbortAndReusePoolSafety(t *testing.T) {
	// 1. Service-only routes must emit HTTP version, requestTimeout, and a -ws
	// sub-route for H2C services; non-H2C Fiber backends must emit explicit HTTP/1.1.
	svcAndFiber, err := RenderConfig(ConfigOptions{}, []RouteRule{
		{
			ID:         "svc-h2c",
			External:   true,
			Hostnames:  []string{"svc.default.localhost"},
			PathPrefix: "/",
			Timeout:    7 * time.Second,
			Splits: []WeightedSplit{
				{ServiceHost: "grpc-svc.default.svc:8080", H2C: true, Percent: 50, AppendHeaders: map[string]string{"x-split": "a"}},
				{ServiceHost: "http-svc.default.svc:8080", H2C: false, Percent: 50, AppendHeaders: map[string]string{"x-split": "b"}},
			},
		},
		{
			ID:         "fiber-h1",
			External:   true,
			Hostnames:  []string{"h1.default.localhost"},
			PathPrefix: "/",
			Splits:     []WeightedSplit{{Namespace: "default", Revision: "rev-1", H2C: false, Percent: 100}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	renderedText := string(svcAndFiber)
	if !strings.Contains(renderedText, "svc-h2c-ws") {
		t.Fatalf("expected WebSocket sub-route svc-h2c-ws for H2C service route:\n%s", renderedText)
	}
	if strings.Count(renderedText, "requestTimeout: 7s") < 2 {
		t.Fatalf("expected requestTimeout: 7s on both service backends:\n%s", renderedText)
	}
	if !strings.Contains(renderedText, "version: HTTP/1.1") || !strings.Contains(renderedText, "version: HTTP/2.0") {
		t.Fatalf("expected explicit HTTP/1.1 and HTTP/2.0 backend versions:\n%s", renderedText)
	}

	// 2. W3C traceparent extraction + upstream injection, HTTP/1.1 full duplex,
	// route Timeout cap (< Revision timeout), and c=1 ErrAbortHandler slot destroy.
	prevProp := otel.GetTextMapPropagator()
	prevTP := otel.GetTracerProvider()
	tp := sdktrace.NewTracerProvider()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		otel.SetTextMapPropagator(prevProp)
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.Background())
	})

	var upstreamTraceparent sync.Map
	router, fc := setupTestRouter(t, project.ExecutionReuse, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamTraceparent.Store(r.URL.Path, r.Header.Get("Traceparent"))
		switch r.URL.Path {
		case "/slow-route":
			select {
			case <-time.After(2 * time.Second):
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
			}
		case "/truncate":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("short"))
			w.(http.Flusher).Flush()
			if hj, ok := w.(http.Hijacker); ok {
				if c, _, herr := hj.Hijack(); herr == nil {
					_ = c.Close()
				}
			}
		case "/duplex":
			_ = http.NewResponseController(w).EnableFullDuplex()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
			w.(http.Flusher).Flush()
			b, _ := io.ReadAll(r.Body)
			_, _ = w.Write(b)
		case "/echo-body":
			b, _ := io.ReadAll(r.Body)
			_, _ = w.Write(b)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	// Pin Reuse Revision to containerConcurrency=1 with CacheReuseEndpoints=true.
	routesDir := t.TempDir()
	one := int64(1)
	rawC1, err := json.Marshal(fiberdintegration.RevisionRoute{
		Kind:                 "revision",
		Namespace:            "default",
		Revision:             "hello-00001",
		Execution:            project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "30s"},
		ContainerConcurrency: &one,
		Timeout:              "30s",
		Routed:               true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(routesDir, "revision-default_hello-00001.json"), rawC1, 0o644); err != nil {
		t.Fatal(err)
	}
	whC1 := &watchedFakeHome{
		fakeFiberClient: fc,
		status:          consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1, Seq: 1}, Running: 1},
		live:            true,
	}
	routerC1, err := fiberdintegration.NewRouter(watchedHomeResolver{client: whC1}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	routerC1.CacheReuseEndpoints = true
	t.Cleanup(func() { _ = routerC1.Close() })
	_ = router

	table := NewTable()
	table.Replace([]RouteRule{
		{
			ID:         "short-timeout",
			External:   true,
			PathPrefix: "/",
			Timeout:    80 * time.Millisecond,
			Splits:     []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Reuse: true, Percent: 100}},
		},
		{
			ID:         "normal-route",
			External:   true,
			PathPrefix: "/",
			Timeout:    5 * time.Second,
			Splits:     []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Reuse: true, Percent: 100}},
		},
	})

	wsSrv := httptest.NewServer(&WebSocketHandler{Router: routerC1, Table: table})
	t.Cleanup(wsSrv.Close)

	// 2a. Route timeout (80ms) caps proxy deadline below 30s Revision timeout.
	start := time.Now()
	toReq, _ := http.NewRequest(http.MethodGet, wsSrv.URL+"/slow-route", nil)
	toReq.Header.Set("X-Lampyr-Route-Id", "short-timeout")
	toReq.Header.Set("Traceparent", "00-33333333333333333333333333333333-4444444444444444-01")
	toResp, err := http.DefaultClient.Do(toReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = toResp.Body.Close()
	if toResp.StatusCode != http.StatusGatewayTimeout || time.Since(start) > 600*time.Millisecond {
		t.Fatalf("route timeout status=%d elapsed=%v, want 504 within ~80ms", toResp.StatusCode, time.Since(start))
	}
	if gotTP, _ := upstreamTraceparent.Load("/slow-route"); !strings.Contains(fmt.Sprint(gotTP), "33333333333333333333333333333333") {
		t.Fatalf("upstream Traceparent = %v, want trace ID 33333333333333333333333333333333", gotTP)
	}

	// 2b. Full-duplex HTTP/1.1 streaming: server flushes "ready\n" before client writes "ping".
	dupCtx, cancelDup := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelDup()
	pr, pw := io.Pipe()
	dupReq, _ := http.NewRequestWithContext(dupCtx, http.MethodPost, wsSrv.URL+"/duplex", pr)
	dupReq.Header.Set("X-Lampyr-Route-Id", "normal-route")
	dupResp, err := http.DefaultClient.Do(dupReq)
	if err != nil {
		_ = pw.Close()
		t.Fatalf("full-duplex POST failed: %v", err)
	}
	readyBuf := make([]byte, 6)
	if _, err := io.ReadFull(dupResp.Body, readyBuf); err != nil || string(readyBuf) != "ready\n" {
		_ = pw.Close()
		_ = dupResp.Body.Close()
		t.Fatalf("full-duplex initial read = %q (%v), want ready\\n", readyBuf, err)
	}
	_, _ = pw.Write([]byte("ping"))
	_ = pw.Close()
	rest, _ := io.ReadAll(dupResp.Body)
	_ = dupResp.Body.Close()
	if string(rest) != "ping" {
		t.Fatalf("full-duplex echoed %q, want ping", rest)
	}

	// 2c. ExtProcServer extracts incoming traceparent and injects server-span traceparent upstream.
	epLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	epGrpc := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(epGrpc, &ExtProcServer{Router: routerC1, Table: table})
	go func() { _ = epGrpc.Serve(epLis) }()
	t.Cleanup(epGrpc.Stop)
	epConn, err := grpc.NewClient(epLis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = epConn.Close() })
	epClient := extprocv3.NewExternalProcessorClient(epConn)
	epStream, err := epClient.Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	routeMeta, _ := structpb.NewStruct(map[string]any{"id": "normal-route"})
	if err := epStream.Send(&extprocv3.ProcessingRequest{
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{"lampyr.route": routeMeta}},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				EndOfStream: true,
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":method", RawValue: []byte("GET")},
					{Key: ":path", RawValue: []byte("/extproc-trace")},
					{Key: "traceparent", RawValue: []byte("00-11111111111111111111111111111111-2222222222222222-01")},
				}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	epHdrResp, err := epStream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	var injectedTP string
	for _, hv := range epHdrResp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders() {
		if hv.Header.Key == "traceparent" {
			injectedTP = string(hv.Header.RawValue)
		}
	}
	if !strings.Contains(injectedTP, "11111111111111111111111111111111") || strings.HasSuffix(injectedTP, "-2222222222222222-01") {
		t.Fatalf("ExtProc injected traceparent = %q, want same trace ID with new router span ID", injectedTP)
	}
	_ = epStream.CloseSend()
	_, _ = epStream.Recv()

	// 2d. Warm cached c=1 reuse slot, then verify truncated upstream body triggers
	// ErrAbortHandler with LeaseDestroySlot (destroying the cached c=1 slot).
	warmReq, _ := http.NewRequest(http.MethodGet, wsSrv.URL+"/warm", nil)
	warmReq.Header.Set("X-Lampyr-Route-Id", "normal-route")
	if warmResp, werr := http.DefaultClient.Do(warmReq); werr != nil {
		t.Fatal(werr)
	} else {
		_, _ = io.ReadAll(warmResp.Body)
		_ = warmResp.Body.Close()
	}
	fc.mu.Lock()
	releasedBefore := len(fc.released)
	fc.mu.Unlock()
	trReq, _ := http.NewRequest(http.MethodGet, wsSrv.URL+"/truncate", nil)
	trReq.Header.Set("X-Lampyr-Route-Id", "normal-route")
	trResp, err := http.DefaultClient.Do(trReq)
	if err == nil {
		_, _ = io.ReadAll(trResp.Body)
		_ = trResp.Body.Close()
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		fc.mu.Lock()
		releasedAfter := len(fc.released)
		fc.mu.Unlock()
		if releasedAfter > releasedBefore {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("c=1 reuse slot was not destroyed after truncated upstream response (ErrAbortHandler)")
}

type watchedFakeHome struct {
	*fakeFiberClient
	mu     sync.Mutex
	status consumer.Status
	live   bool
}

func (w *watchedFakeHome) Clone(ctx context.Context, tok, sess string, d time.Duration, p []byte) (consumer.Fiber, error) {
	f, err := w.fakeFiberClient.Clone(ctx, tok, sess, d, p)
	if err != nil {
		return f, err
	}
	f.Fence = consumer.Fence{GrantUID: "grant-1", Epoch: 1, Seq: 1}
	return f, nil
}

func (w *watchedFakeHome) WatchSnapshot(string) (consumer.Status, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status, w.live
}

func BenchmarkReuseHTTPProxy(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"message":"hello from Node.js","path":"/benchmark"}`)
	}))
	b.Cleanup(upstream.Close)
	home := &watchedFakeHome{
		fakeFiberClient: &fakeFiberClient{endpoint: upstream.Listener.Addr().String()},
		status:          consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1, Seq: 1}, Running: 1},
		live:            true,
	}
	router, err := fiberdintegration.NewRouter(watchedHomeResolver{client: home}, "")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { router.Close() })
	router.CacheReuseEndpoints = true
	router.SetRevisions(map[string]fiberdintegration.RevisionRoute{
		"default/reuse": {
			Kind: "revision", Namespace: "default", Revision: "reuse", Routed: true, Timeout: "30s",
			Execution: project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "5m"},
		},
	})
	table := NewTable()
	table.Replace([]RouteRule{{
		ID: "reuse", PathPrefix: "/",
		Splits: []WeightedSplit{{Namespace: "default", Revision: "reuse", Reuse: true, Percent: 100}},
	}})
	handler := &WebSocketHandler{Router: router, Table: table, BaseCtx: b.Context()}
	req := httptest.NewRequest(http.MethodGet, "/benchmark", nil)
	req.Header.Set("X-Lampyr-Route-Id", "reuse")
	proxy := func() {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req.Clone(b.Context()))
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			b.Fatalf("proxy returned %d: %s", w.Code, w.Body)
		}
	}
	proxy()
	b.ReportAllocs()
	for b.Loop() {
		proxy()
	}
	if home.clones != 1 {
		b.Fatalf("expected a single warm Fiber, got %d clones", home.clones)
	}
}

func TestWebSocketHandlerReusePoolMissReverifiesAndPreservesBody(t *testing.T) {
	var upstreamRequests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if upstreamRequests.Add(1) == 2 {
			w.Header().Set("Connection", "close")
		}
		b, _ := io.ReadAll(r.Body)
		_, _ = w.Write(b)
	}))
	t.Cleanup(upstream.Close)

	fc := &fakeFiberClient{endpoint: strings.TrimPrefix(upstream.URL, "http://")}
	wh := &watchedFakeHome{
		fakeFiberClient: fc,
		status:          consumer.Status{GrantUID: "grant-1", Latest: consumer.Fence{Epoch: 1, Seq: 1}, Running: 1},
		live:            true,
	}
	routesDir := t.TempDir()
	raw, err := json.Marshal(fiberdintegration.RevisionRoute{
		Kind:      "revision",
		Namespace: "default",
		Revision:  "reuse-rev",
		Execution: project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "30s"},
		Timeout:   "30s",
		Routed:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(routesDir, "revision-default_reuse-rev.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	router, err := fiberdintegration.NewRouter(
		struct {
			fakeHomeResolver
		}{fakeHomeResolver{}},
		routesDir,
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = router.Close()

	// Build router directly against watchedFakeHome so Lease.Cached() returns true.
	router, err = fiberdintegration.NewRouter(watchedHomeResolver{client: wh}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	router.CacheReuseEndpoints = true
	t.Cleanup(func() { _ = router.Close() })

	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "reuse-route",
		External:   true,
		PathPrefix: "/",
		Splits:     []WeightedSplit{{Namespace: "default", Revision: "reuse-rev", Reuse: true, Percent: 100}},
	}})
	wsSrv := httptest.NewServer(&WebSocketHandler{Router: router, Table: table})
	t.Cleanup(wsSrv.Close)

	// 1. Cold miss establishes Fiber-1 and pools an idle connection keyed by fiber-1.
	r1, _ := http.NewRequest(http.MethodPost, wsSrv.URL+"/echo", strings.NewReader("warm-1"))
	r1.Header.Set("X-Lampyr-Route-Id", "reuse-route")
	resp1, err := http.DefaultClient.Do(r1)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if string(b1) != "warm-1" {
		t.Fatalf("resp1 = %q, want warm-1", b1)
	}

	// 2. Warm keep-alive hit uses pooled connection with 0 extra Clone RPCs.
	r2, _ := http.NewRequest(http.MethodPost, wsSrv.URL+"/echo", strings.NewReader("warm-2"))
	r2.Header.Set("X-Lampyr-Route-Id", "reuse-route")
	resp2, err := http.DefaultClient.Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(b2) != "warm-2" {
		t.Fatalf("resp2 = %q, want warm-2", b2)
	}
	fc.mu.Lock()
	clonesAfterWarm := fc.clones
	fc.mu.Unlock()
	if clonesAfterWarm != 1 {
		t.Fatalf("clones after warm pooled hit = %d, want 1", clonesAfterWarm)
	}

	// 3. The second response closes its keep-alive connection. Move the session
	// to a new server while Watch lags; the streaming POST must deterministically
	// hit IsCachedPoolMiss, Reverify, and deliver the full body intact.
	rebornSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "REBORN:%s", b)
	}))
	t.Cleanup(rebornSrv.Close)
	fc.mu.Lock()
	fc.endpoint = strings.TrimPrefix(rebornSrv.URL, "http://")
	fc.mu.Unlock()

	r3, _ := http.NewRequest(http.MethodPost, wsSrv.URL+"/echo", io.NopCloser(strings.NewReader("streamed-secret")))
	r3.ContentLength = -1
	r3.Header.Set("X-Lampyr-Route-Id", "reuse-route")
	resp3, err := http.DefaultClient.Do(r3)
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || string(b3) != "REBORN:streamed-secret" {
		t.Fatalf("resp3 after pool-miss Reverify = %d %q, want 200 REBORN:streamed-secret", resp3.StatusCode, b3)
	}
}

type watchedHomeResolver struct {
	client *watchedFakeHome
}

func (r watchedHomeResolver) Resolve(context.Context, string, string) (fiberdintegration.HomeGrant, error) {
	return fiberdintegration.HomeGrant{UID: "grant-1", Token: "token-1", MaxFibers: 8, Client: r.client}, nil
}
func (watchedHomeResolver) Forget(string, string, string) {}
func (watchedHomeResolver) Retain(map[string]bool)        {}
func (watchedHomeResolver) Close() error                  { return nil }

type slowHomeResolver struct {
	client fiberdintegration.FiberClient
}

func (r slowHomeResolver) Resolve(context.Context, string, string) (fiberdintegration.HomeGrant, error) {
	return fiberdintegration.HomeGrant{UID: "grant-1", Token: "token-1", MaxFibers: 8, Client: r.client}, nil
}
func (slowHomeResolver) Forget(string, string, string) {}
func (slowHomeResolver) Retain(map[string]bool)        {}
func (slowHomeResolver) Close() error                  { return nil }

type slowCloneFiberClient struct {
	*fakeFiberClient
	delay time.Duration
}

func (s *slowCloneFiberClient) Clone(ctx context.Context, tok, sess string, d time.Duration, p []byte) (consumer.Fiber, error) {
	select {
	case <-time.After(s.delay):
		return s.fakeFiberClient.Clone(ctx, tok, sess, d, p)
	case <-ctx.Done():
		return consumer.Fiber{}, ctx.Err()
	}
}

type blockingSendServerStream struct {
	grpc.ServerStream
	ctx       context.Context
	reqs      chan *extprocv3.ProcessingRequest
	blockBody bool
	unblock   chan struct{}
}

func (b *blockingSendServerStream) Context() context.Context { return b.ctx }
func (b *blockingSendServerStream) Recv() (*extprocv3.ProcessingRequest, error) {
	m, ok := <-b.reqs
	if !ok {
		return nil, io.EOF
	}
	return m, nil
}
func (b *blockingSendServerStream) Send(resp *extprocv3.ProcessingResponse) error {
	if b.blockBody && resp.GetResponseBody() != nil {
		<-b.unblock
	}
	return nil
}

func TestExtProcBlockedSendServiceTimeoutAndAcquisitionRouteTimeout(t *testing.T) {
	// 1. Service split exceeding rule.Timeout in WebSocketHandler must return 504 (not 502).
	slowSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(slowSvc.Close)
	svcHost := strings.TrimPrefix(slowSvc.URL, "http://")

	baseFC := &fakeFiberClient{endpoint: svcHost}
	slowFC := &slowCloneFiberClient{fakeFiberClient: baseFC, delay: 500 * time.Millisecond}
	routesDir := t.TempDir()
	raw, _ := json.Marshal(fiberdintegration.RevisionRoute{
		Kind:      "revision",
		Namespace: "default",
		Revision:  "hello-00001",
		Execution: project.ExecutionPolicy{Mode: project.ExecutionFresh},
		Timeout:   "30s",
		Routed:    true,
	})
	if err := os.WriteFile(filepath.Join(routesDir, "revision-default_hello-00001.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	slowRouter, err := fiberdintegration.NewRouter(slowHomeResolver{client: slowFC}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = slowRouter.Close() })

	table := NewTable()
	table.Replace([]RouteRule{
		{
			ID:         "svc-timeout",
			External:   true,
			PathPrefix: "/",
			Timeout:    60 * time.Millisecond,
			Splits:     []WeightedSplit{{ServiceHost: svcHost, Percent: 100}},
		},
		{
			ID:         "acq-timeout",
			External:   true,
			PathPrefix: "/",
			Timeout:    60 * time.Millisecond,
			Splits:     []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Percent: 100}},
		},
	})
	wsSrv := httptest.NewServer(&WebSocketHandler{Router: slowRouter, Table: table})
	t.Cleanup(wsSrv.Close)

	svcReq, _ := http.NewRequest(http.MethodGet, wsSrv.URL+"/svc", nil)
	svcReq.Header.Set("X-Lampyr-Route-Id", "svc-timeout")
	svcResp, err := http.DefaultClient.Do(svcReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = svcResp.Body.Close()
	if svcResp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("Service timeout status = %d, want 504", svcResp.StatusCode)
	}

	// 2. Slow Clone acquisition exceeding rule.Timeout must return 504 (not 503).
	acqReq, _ := http.NewRequest(http.MethodGet, wsSrv.URL+"/acq", nil)
	acqReq.Header.Set("X-Lampyr-Route-Id", "acq-timeout")
	acqResp, err := http.DefaultClient.Do(acqReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = acqResp.Body.Close()
	if acqResp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("Acquisition route timeout status = %d, want 504", acqResp.StatusCode)
	}

	// 3. Blocked stream.Send on body chunk must not hold Lease past route timeout.
	fastRouter, fastFC := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	epSrv := &ExtProcServer{Router: fastRouter, Table: table}
	unblock := make(chan struct{})
	t.Cleanup(func() { close(unblock) })
	reqs := make(chan *extprocv3.ProcessingRequest, 4)
	routeMeta, _ := structpb.NewStruct(map[string]any{"id": "acq-timeout"})
	reqs <- &extprocv3.ProcessingRequest{
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{"lampyr.route": routeMeta}},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				EndOfStream: true,
				Headers:     &corev3.HeaderMap{Headers: []*corev3.HeaderValue{{Key: ":method", RawValue: []byte("GET")}, {Key: ":path", RawValue: []byte("/stream")}}},
			},
		},
	}
	reqs <- &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseHeaders{
			ResponseHeaders: &extprocv3.HttpHeaders{
				EndOfStream: false,
				Headers:     &corev3.HeaderMap{Headers: []*corev3.HeaderValue{{Key: ":status", RawValue: []byte("200")}}},
			},
		},
	}
	reqs <- &extprocv3.ProcessingRequest{
		Request: &extprocv3.ProcessingRequest_ResponseBody{
			ResponseBody: &extprocv3.HttpBody{Body: []byte("chunk"), EndOfStream: false},
		},
	}
	bs := &blockingSendServerStream{ctx: context.Background(), reqs: reqs, blockBody: true, unblock: unblock}
	done := make(chan error, 1)
	go func() { done <- epSrv.Process(bs) }()
	select {
	case <-done:
	case <-time.After(600 * time.Millisecond):
		t.Fatal("ExtProcServer.Process hung past 60ms route timeout while stream.Send was blocked")
	}
	waitRel := time.Now().Add(time.Second)
	for time.Now().Before(waitRel) {
		fastFC.mu.Lock()
		n := len(fastFC.released)
		fastFC.mu.Unlock()
		if n == 1 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("fresh Fiber lease was not released after blocked stream.Send hit deadline")
}

func TestRenderConfigInternalHTTPSIsolatesPrivateRoutes(t *testing.T) {
	privRule := RouteRule{
		ID:         "priv-1",
		External:   false,
		Hostnames:  []string{"priv.default.svc.cluster.local"},
		PathPrefix: "/",
		Splits:     []WeightedSplit{{Namespace: "default", Revision: "priv-00001", Percent: 100}},
	}
	pubRule := RouteRule{
		ID:         "pub-1",
		External:   true,
		Hostnames:  []string{"pub.default.example.com"},
		PathPrefix: "/",
		Splits:     []WeightedSplit{{Namespace: "default", Revision: "pub-00001", Percent: 100}},
	}
	rendered, err := RenderConfig(ConfigOptions{
		DefaultCert: "/tls/default.crt",
		DefaultKey:  "/tls/default.key",
		ExtraTLS: []SNITLS{
			{
				Name:         "sni-priv",
				Hostname:     "priv.default.svc.cluster.local",
				CertFile:     "/tls/priv.crt",
				KeyFile:      "/tls/priv.key",
				InternalOnly: true,
			},
			{
				Name:     "sni-pub",
				Hostname: "pub.default.example.com",
				CertFile: "/tls/pub.crt",
				KeyFile:  "/tls/pub.key",
			},
		},
	}, []RouteRule{privRule, pubRule})
	if err != nil {
		t.Fatal(err)
	}
	cfgText := string(rendered)
	if !strings.Contains(cfgText, "internal-https:") || !strings.Contains(cfgText, "port: 8444") {
		t.Fatalf("expected internal-https gateway on port 8444:\n%s", cfgText)
	}

	// Internal-only SNI cert must be served only on internal-https, never external-https.
	var doc map[string]any
	if err := yaml.Unmarshal(rendered, &doc); err != nil {
		t.Fatal(err)
	}
	gws := doc["gateways"].(map[string]any)
	extHTTPS := gws["external-https"].(map[string]any)
	for _, raw := range extHTTPS["listeners"].([]any) {
		l := raw.(map[string]any)
		if l["hostname"] == "priv.default.svc.cluster.local" {
			t.Fatalf("private SNI certificate leaked onto external-https:\n%s", cfgText)
		}
	}
	intHTTPS := gws["internal-https"].(map[string]any)
	foundPrivSNI := false
	for _, raw := range intHTTPS["listeners"].([]any) {
		l := raw.(map[string]any)
		if l["hostname"] == "priv.default.svc.cluster.local" {
			foundPrivSNI = true
		}
	}
	if !foundPrivSNI {
		t.Fatalf("internal-https missing private SNI certificate:\n%s", cfgText)
	}

	for _, raw := range doc["routes"].([]any) {
		r := raw.(map[string]any)
		name, _ := r["name"].(string)
		var gwNames []string
		for _, g := range r["gateways"].([]any) {
			gwNames = append(gwNames, g.(string))
		}
		joined := strings.Join(gwNames, ",")
		if strings.HasPrefix(name, "priv-1") {
			if joined != "internal-http,internal-https" {
				t.Fatalf("route %s gateways = %q, want internal-http,internal-https", name, joined)
			}
		}
		if name == "pub-1" {
			if joined != "external-http,external-https,internal-http,internal-https" {
				t.Fatalf("route %s gateways = %q, want external-http,external-https,internal-http,internal-https", name, joined)
			}
		}
	}

	// ClusterLocal TLS without DefaultCert must create internal-https only (no external-https).
	privOnlyRendered, err := RenderConfig(ConfigOptions{
		ExtraTLS: []SNITLS{{
			Name:         "sni-priv-only",
			Hostname:     "priv.default.svc.cluster.local",
			CertFile:     "/tls/priv.crt",
			KeyFile:      "/tls/priv.key",
			InternalOnly: true,
		}},
	}, []RouteRule{privRule})
	if err != nil {
		t.Fatal(err)
	}
	var privDoc map[string]any
	if err := yaml.Unmarshal(privOnlyRendered, &privDoc); err != nil {
		t.Fatal(err)
	}
	privGWs := privDoc["gateways"].(map[string]any)
	if _, exists := privGWs["external-https"]; exists {
		t.Fatalf("external-https must not be created when only internal-only TLS exists:\n%s", privOnlyRendered)
	}
	if _, exists := privGWs["internal-https"]; !exists {
		t.Fatalf("internal-https must be created when internal-only TLS exists:\n%s", privOnlyRendered)
	}

	// Hostless SNI entries must not emit competing catch-all listeners alongside default-tls.
	catchAllRendered, err := RenderConfig(ConfigOptions{
		DefaultCert: "/tls/default.crt",
		DefaultKey:  "/tls/default.key",
		ExtraTLS: []SNITLS{
			{Name: "catchall-1", CertFile: "/tls/ca1.crt", KeyFile: "/tls/ca1.key", InternalOnly: true},
			{Name: "catchall-2", CertFile: "/tls/ca2.crt", KeyFile: "/tls/ca2.key", InternalOnly: true},
		},
	}, []RouteRule{privRule})
	if err != nil {
		t.Fatal(err)
	}
	var catchAllDoc map[string]any
	if err := yaml.Unmarshal(catchAllRendered, &catchAllDoc); err != nil {
		t.Fatal(err)
	}
	intListeners := catchAllDoc["gateways"].(map[string]any)["internal-https"].(map[string]any)["listeners"].([]any)
	hostlessCount := 0
	var catchAllCert string
	for _, raw := range intListeners {
		m := raw.(map[string]any)
		if _, hasHost := m["hostname"]; !hasHost {
			hostlessCount++
			catchAllCert, _ = m["tls"].(map[string]any)["cert"].(string)
		}
	}
	if hostlessCount != 1 || catchAllCert != "/tls/default.crt" {
		t.Fatalf("internal-https catch-all = (%d, %q), want (1, /tls/default.crt):\n%s", hostlessCount, catchAllCert, catchAllRendered)
	}
}

type blockingInitialRecvStream struct {
	extprocv3.ExternalProcessor_ProcessServer
	ctx     context.Context
	unblock chan struct{}
}

func (b *blockingInitialRecvStream) Context() context.Context { return b.ctx }
func (b *blockingInitialRecvStream) Recv() (*extprocv3.ProcessingRequest, error) {
	select {
	case <-b.unblock:
		return nil, io.EOF
	case <-b.ctx.Done():
		return nil, b.ctx.Err()
	}
}
func (b *blockingInitialRecvStream) Send(*extprocv3.ProcessingResponse) error { return nil }

func TestWave3ConfigDurationOrderProbeExtProcRecvAndWSDrain(t *testing.T) {
	// 1. Sub-second and fractional timeouts (60ms, 1.5s), rule Order priority, and probe fallback 404.
	rendered, err := RenderConfig(ConfigOptions{
		Generation: "gen42",
	}, []RouteRule{
		{
			ID:         "zzz-first-path",
			Order:      1,
			External:   true,
			Hostnames:  []string{"app.default.localhost"},
			PathPrefix: "/special",
			Timeout:    60 * time.Millisecond,
			Splits:     []WeightedSplit{{ServiceHost: "svc.default.svc.cluster.local:80", Percent: 100}},
		},
		{
			ID:         "aaa-second-path",
			Order:      2,
			External:   true,
			Hostnames:  []string{"app.default.localhost"},
			PathPrefix: "/",
			Timeout:    1500 * time.Millisecond,
			Splits:     []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Percent: 100}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgStr := string(rendered)
	if !strings.Contains(cfgStr, "requestTimeout: 60ms") || !strings.Contains(cfgStr, "requestTimeout: 1.5s") {
		t.Fatalf("expected exact sub-second/fractional requestTimeout values in config:\n%s", cfgStr)
	}
	idxFirst := strings.Index(cfgStr, "name: o00000001-zzz-first-path\n")
	idxSecond := strings.Index(cfgStr, "name: o00000002-aaa-second-path\n")
	if idxFirst < 0 || idxSecond < 0 || idxFirst > idxSecond {
		t.Fatalf("expected Order=1 route key (o00000001-zzz-first-path) before Order=2 route key (o00000002-aaa-second-path):\n%s", cfgStr)
	}
	if !strings.Contains(cfgStr, "lampyr-config-probe-reject") {
		t.Fatalf("expected probe fallback rejection route for ConfigProbeHost:\n%s", cfgStr)
	}

	// 2. Canceling ExtProcServer.BaseCtx must unblock Process while initial stream.Recv is waiting.
	baseCtx, cancelBase := context.WithCancel(context.Background())
	epSrv := &ExtProcServer{BaseCtx: baseCtx}
	unblockRecv := make(chan struct{})
	t.Cleanup(func() { close(unblockRecv) })
	procDone := make(chan error, 1)
	go func() {
		procDone <- epSrv.Process(&blockingInitialRecvStream{ctx: context.Background(), unblock: unblockRecv})
	}()
	time.Sleep(20 * time.Millisecond)
	cancelBase()
	select {
	case <-procDone:
	case <-time.After(300 * time.Millisecond):
		t.Fatal("ExtProcServer.Process remained blocked in initial Recv after BaseCtx canceled")
	}

	// 3. WebSocketHandler.Wait tracks active Service-backed hijacked WebSocket upgrades and BaseCtx closes them.
	wsUpgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	svcWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, uErr := wsUpgrader.Upgrade(w, r, nil)
		if uErr != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, rErr := c.ReadMessage(); rErr != nil {
				return
			}
		}
	}))
	t.Cleanup(svcWS.Close)
	svcWSHost := strings.TrimPrefix(svcWS.URL, "http://")

	router, _ := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "svc-ws",
		External:   true,
		PathPrefix: "/",
		Splits:     []WeightedSplit{{ServiceHost: svcWSHost, Percent: 100}},
	}})
	wsBaseCtx, cancelWSBase := context.WithCancel(context.Background())
	defer cancelWSBase()
	wsh := &WebSocketHandler{Router: router, Table: table, BaseCtx: wsBaseCtx}
	wsFront := httptest.NewServer(wsh)
	t.Cleanup(wsFront.Close)

	conn, _, err := websocket.DefaultDialer.Dial("ws://"+strings.TrimPrefix(wsFront.URL, "http://")+"/live", http.Header{
		"X-Lampyr-Route-Id": []string{"svc-ws"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	wsh.StopAccepting()
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelShort()
	if err := wsh.Wait(shortCtx); err == nil {
		t.Fatal("expected WebSocketHandler.Wait to block while hijacked Service WebSocket is active")
	}
	cancelWSBase()
	waitCtx, cancelWait := context.WithTimeout(context.Background(), time.Second)
	defer cancelWait()
	if err := wsh.Wait(waitCtx); err != nil {
		t.Fatalf("expected WebSocketHandler.Wait to finish once BaseCtx closed hijacked Service WebSocket: %v", err)
	}

	// 4. Stalled downstream TCP client on a large non-upgrade response must not hold Fiber lease past deadline.
	bigChunk := strings.Repeat("X", 4<<20)
	bigRouter, bigFC := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, bigChunk)
	}))
	bigTable := NewTable()
	bigTable.Replace([]RouteRule{{
		ID:         "stalled-downstream",
		External:   true,
		PathPrefix: "/",
		Timeout:    80 * time.Millisecond,
		Splits:     []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Percent: 100}},
	}})
	bigSrv := httptest.NewServer(&WebSocketHandler{Router: bigRouter, Table: bigTable})
	t.Cleanup(bigSrv.Close)

	rawConn, err := net.Dial("tcp", strings.TrimPrefix(bigSrv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	if tcpConn, ok := rawConn.(*net.TCPConn); ok {
		_ = tcpConn.SetReadBuffer(1024)
	}
	_, _ = io.WriteString(rawConn, "GET /big HTTP/1.1\r\nHost: localhost\r\nX-Lampyr-Route-Id: stalled-downstream\r\n\r\n")

	relDeadline := time.Now().Add(700 * time.Millisecond)
	released := false
	for time.Now().Before(relDeadline) {
		bigFC.mu.Lock()
		n := len(bigFC.released)
		bigFC.mu.Unlock()
		if n == 1 {
			released = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !released {
		t.Fatal("stalled downstream reader held Fiber lease past route write deadline")
	}

	// 5. H2C timeout through WebSocketHandler must still deliver clean HTTP 504 (not RST_STREAM).
	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetHTTP1(true)
	h2cProtocols.SetUnencryptedHTTP2(true)
	h2cLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	slowH2CUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(time.Second):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(slowH2CUpstream.Close)
	h2cTable := NewTable()
	h2cTable.Replace([]RouteRule{{
		ID:         "h2c-timeout",
		External:   true,
		PathPrefix: "/",
		Timeout:    60 * time.Millisecond,
		Splits:     []WeightedSplit{{ServiceHost: strings.TrimPrefix(slowH2CUpstream.URL, "http://"), Percent: 100}},
	}})
	h2cSrv := &http.Server{Handler: &WebSocketHandler{Router: bigRouter, Table: h2cTable}, Protocols: h2cProtocols}
	go func() { _ = h2cSrv.Serve(h2cLis) }()
	t.Cleanup(func() { _ = h2cSrv.Close() })

	onlyH2C := new(http.Protocols)
	onlyH2C.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{Transport: &http.Transport{Protocols: onlyH2C}, Timeout: 2 * time.Second}
	h2cReq, _ := http.NewRequest(http.MethodGet, "http://"+h2cLis.Addr().String()+"/slow-h2c", nil)
	h2cReq.Header.Set("X-Lampyr-Route-Id", "h2c-timeout")
	h2cResp, err := h2cClient.Do(h2cReq)
	if err != nil {
		t.Fatalf("H2C timeout request reset stream instead of returning 504: %v", err)
	}
	_ = h2cResp.Body.Close()
	if h2cResp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("H2C timeout status = %d, want 504", h2cResp.StatusCode)
	}
}

func TestWave5PrecedenceOverflowStreamingUploadAndFiberWSBaseCtx(t *testing.T) {
	// 1. Pathological 14 single-header rules + 1 final two-header rule (>4096 combinations if expanded)
	// must render cleanly via ordered group dispatch without failing or truncating!
	echoSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("X-Picked"))
	}))
	t.Cleanup(echoSvc.Close)
	echoHost := strings.TrimPrefix(echoSvc.URL, "http://")

	rules := make([]RouteRule, 0, 16)
	rules = append(rules, RouteRule{
		ID:         "unconditional-first",
		Group:      "default/many",
		Order:      1,
		External:   true,
		Hostnames:  []string{"many.default.localhost"},
		PathPrefix: "/",
		Append:     map[string]string{"X-Picked": "first"},
		Splits:     []WeightedSplit{{ServiceHost: echoHost, Percent: 100}},
	})
	for i := 0; i < 14; i++ {
		rules = append(rules, RouteRule{
			ID:         fmt.Sprintf("hdr-%02d", i),
			Group:      "default/many",
			Order:      i + 2,
			External:   true,
			Hostnames:  []string{"many.default.localhost"},
			PathPrefix: "/",
			Headers:    map[string]string{fmt.Sprintf("X-Hdr-%02d", i): "1"},
			Append:     map[string]string{"X-Picked": fmt.Sprintf("hdr-%02d", i)},
			Splits:     []WeightedSplit{{ServiceHost: echoHost, Percent: 100}},
		})
	}
	rules = append(rules, RouteRule{
		ID:         "two-hdr-last",
		Group:      "default/many",
		Order:      16,
		External:   true,
		Hostnames:  []string{"many.default.localhost"},
		PathPrefix: "/",
		Headers:    map[string]string{"X-Two-A": "1", "X-Two-B": "2"},
		Append:     map[string]string{"X-Picked": "two-hdr"},
		Splits:     []WeightedSplit{{ServiceHost: echoHost, Percent: 100}},
	})
	rendered, err := RenderConfig(ConfigOptions{}, rules)
	if err != nil {
		t.Fatalf("RenderConfig failed on 14 single-header + 1 two-header rules: %v", err)
	}
	if !strings.Contains(string(rendered), "ordered:unconditional-first,") {
		t.Fatalf("expected overflow group to use ordered: dispatch header:\n%s", rendered)
	}

	// 2. Streaming HTTP/1.1 POST with open upload body must be interrupted at route timeout and release Fiber lease.
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	router, fc := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			c, uErr := upgrader.Upgrade(w, r, nil)
			if uErr != nil {
				return
			}
			defer c.Close()
			for {
				if _, _, rErr := c.ReadMessage(); rErr != nil {
					return
				}
			}
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	table := NewTable()
	table.Replace([]RouteRule{
		{
			ID:         "upload-timeout",
			External:   true,
			PathPrefix: "/upload",
			Timeout:    70 * time.Millisecond,
			Splits:     []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Percent: 100}},
		},
		{
			ID:         "fiber-ws",
			External:   true,
			PathPrefix: "/ws",
			Splits:     []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Percent: 100}},
		},
	})
	wsBaseCtx, cancelWSBase := context.WithCancel(context.Background())
	defer cancelWSBase()
	wsh := &WebSocketHandler{Router: router, Table: table, BaseCtx: wsBaseCtx}
	srv := httptest.NewServer(wsh)
	t.Cleanup(srv.Close)

	// 1b. Verify ordered: dispatch evaluates rules in exact Order!
	manyTable := NewTable()
	manyTable.Replace(rules[1:]) // hdr-00 .. hdr-13 + two-hdr-last
	manySrv := httptest.NewServer(&WebSocketHandler{Router: router, Table: manyTable})
	t.Cleanup(manySrv.Close)
	var ids []string
	for _, r := range rules[1:] {
		ids = append(ids, r.ID)
	}
	ordReq, _ := http.NewRequest(http.MethodGet, manySrv.URL+"/any", nil)
	ordReq.Host = "many.default.localhost"
	ordReq.Header.Set("X-Lampyr-Route-Id", "ordered:"+strings.Join(ids, ","))
	ordReq.Header.Set("X-Hdr-13", "1")
	ordReq.Header.Set("X-Two-A", "1")
	ordReq.Header.Set("X-Two-B", "2")
	ordResp, err := http.DefaultClient.Do(ordReq)
	if err != nil {
		t.Fatal(err)
	}
	ordBody, _ := io.ReadAll(ordResp.Body)
	_ = ordResp.Body.Close()
	if string(ordBody) != "hdr-13" {
		t.Fatalf("ordered dispatch picked %q, want hdr-13 before two-hdr", ordBody)
	}
	// ClusterLocal rule in same Group must NEVER be reachable via external-https ordered dispatch!
	privOrdRule := RouteRule{
		ID:         "priv-in-group",
		Group:      "default/many",
		Order:      17,
		External:   false,
		Hostnames:  []string{"priv.default.svc.cluster.local"},
		PathPrefix: "/",
		Splits:     []WeightedSplit{{ServiceHost: echoHost, Percent: 100}},
	}
	manyTable.Replace(append([]RouteRule{privOrdRule}, rules[1:]...))
	extPrivReq, _ := http.NewRequest(http.MethodGet, manySrv.URL+"/any", nil)
	extPrivReq.Host = "priv.default.svc.cluster.local"
	extPrivReq.Header.Set("X-Lampyr-Route-Id", "ordered:priv-in-group")
	extPrivReq.Header.Set("X-Lampyr-External", "1")
	extPrivResp, err := http.DefaultClient.Do(extPrivReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = extPrivResp.Body.Close()
	if extPrivResp.StatusCode != http.StatusNotFound {
		t.Fatalf("external ordered dispatch matched ClusterLocal rule: status=%d, want 404", extPrivResp.StatusCode)
	}

	postConn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer postConn.Close()
	_, _ = io.WriteString(postConn, "POST /upload HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nTransfer-Encoding: chunked\r\nX-Lampyr-Route-Id: upload-timeout\r\n\r\n4\r\ndata\r\n")

	uploadRelDeadline := time.Now().Add(600 * time.Millisecond)
	uploadReleased := false
	for time.Now().Before(uploadRelDeadline) {
		fc.mu.Lock()
		n := len(fc.released)
		fc.mu.Unlock()
		if n == 1 {
			uploadReleased = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !uploadReleased {
		t.Fatal("open HTTP/1.1 chunked upload held Fiber lease past route timeout")
	}

	// 3. Fiber-backed WebSocket must close and release Fiber lease when wsh.BaseCtx cancels.
	wsConn, _, err := websocket.DefaultDialer.Dial("ws://"+strings.TrimPrefix(srv.URL, "http://")+"/ws", http.Header{
		"X-Lampyr-Route-Id": []string{"fiber-ws"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()

	wsh.StopAccepting()
	cancelWSBase()
	waitCtx, cancelWait := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancelWait()
	if err := wsh.Wait(waitCtx); err != nil {
		t.Fatalf("Fiber-backed WebSocket did not exit when wsh.BaseCtx canceled: %v", err)
	}
	wsRelDeadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(wsRelDeadline) {
		fc.mu.Lock()
		n := len(fc.released)
		fc.mu.Unlock()
		if n == 2 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("Fiber-backed WebSocket lease was not released after BaseCtx cancellation")
}

func TestWave7CrossVisibilityCatchAllDisjointGroupsTrailingSlashAndEscapedPath(t *testing.T) {
	// 1 & 2. External Order=1 "/" vs private Order=2 "/special" in same Group, AND Order=1 ["*"] vs Order=2 ["api.example.com"].
	rendered, err := RenderConfig(ConfigOptions{}, []RouteRule{
		{
			ID:         "ext-root",
			Group:      "default/mixed",
			Order:      1,
			External:   true,
			Hostnames:  []string{"*"},
			PathPrefix: "/",
			Splits:     []WeightedSplit{{ServiceHost: "svc-a:80", Percent: 100}},
		},
		{
			ID:         "priv-special",
			Group:      "default/mixed",
			Order:      2,
			External:   false,
			Hostnames:  []string{"api.example.com"},
			PathPrefix: "/special",
			Splits:     []WeightedSplit{{ServiceHost: "svc-b:80", Percent: 100}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfgStr := string(rendered)
	if !strings.Contains(cfgStr, `^(?s:/special.*)`) || !strings.Contains(cfgStr, "-int-exact") {
		t.Fatalf("expected cross-visibility literal-prefix synthesis (/special) and internal exact-host companion (-int-exact) on Order=1 rule:\n%s", cfgStr)
	}

	// 4. Knative literal-prefix semantics: /api matches /apiv2, while /api/ does NOT match /api.
	if !hasLiteralPrefix("/api", "/apiv2") || hasLiteralPrefix("/api/", "/api") {
		t.Fatal("unexpected hasLiteralPrefix behavior")
	}

	// 5. Ordered dispatch uses EscapedPath and literal prefix (/api/ must NOT match /api, /api matches /apiv2).
	echoSvc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("X-Hit"))
	}))
	t.Cleanup(echoSvc.Close)
	echoHost := strings.TrimPrefix(echoSvc.URL, "http://")
	router, _ := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tbl := NewTable()
	tbl.Replace([]RouteRule{
		{
			ID:         "api-slash",
			Order:      1,
			External:   true,
			PathPrefix: "/api/",
			Append:     map[string]string{"X-Hit": "api-slash"},
			Splits:     []WeightedSplit{{ServiceHost: echoHost, Percent: 100}},
		},
		{
			ID:         "fallback-root",
			Order:      2,
			External:   true,
			PathPrefix: "/",
			Append:     map[string]string{"X-Hit": "root"},
			Splits:     []WeightedSplit{{ServiceHost: echoHost, Percent: 100}},
		},
	})
	srv := httptest.NewServer(&WebSocketHandler{Router: router, Table: tbl})
	t.Cleanup(srv.Close)

	escReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api%2Fadmin", nil)
	escReq.Header.Set("X-Lampyr-Route-Id", "ordered:api-slash,fallback-root")
	escResp, err := http.DefaultClient.Do(escReq)
	if err != nil {
		t.Fatal(err)
	}
	escBody, _ := io.ReadAll(escResp.Body)
	_ = escResp.Body.Close()
	if string(escBody) != "root" {
		t.Fatalf("escaped path /api%%2Fadmin matched %q, want root", escBody)
	}

	// 6. Wildcard propagation (* before *.example.com, both external and cross-visibility),
	// per-host overflow predicate scoping, and h.BaseCtx cancellation unblocking both HTTP and WS acquisition.
	wcRendered, err := RenderConfig(ConfigOptions{}, []RouteRule{
		{
			ID:         "star-first",
			Group:      "default/wc",
			Order:      1,
			External:   true,
			Hostnames:  []string{"*"},
			PathPrefix: "/",
			Splits:     []WeightedSplit{{ServiceHost: "svc-a:80", Percent: 100}},
		},
		{
			ID:         "subwc-second",
			Group:      "default/wc",
			Order:      2,
			External:   true,
			Hostnames:  []string{"*.example.com"},
			PathPrefix: "/",
			Splits:     []WeightedSplit{{ServiceHost: "svc-b:80", Percent: 100}},
		},
		{
			ID:         "priv-subwc-third",
			Group:      "default/wc",
			Order:      3,
			External:   false,
			Hostnames:  []string{"*.corp.internal"},
			PathPrefix: "/",
			Splits:     []WeightedSplit{{ServiceHost: "svc-c:80", Percent: 100}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var wcDoc map[string]any
	if err := yaml.Unmarshal(wcRendered, &wcDoc); err != nil {
		t.Fatal(err)
	}
	foundStarExact := false
	foundStarIntExact := false
	for _, rawRoute := range wcDoc["routes"].([]any) {
		rm := rawRoute.(map[string]any)
		switch rm["name"] {
		case "o00000001-star-first-exact":
			hosts, _ := rm["hostnames"].([]any)
			if len(hosts) == 1 && hosts[0] == "*.example.com" {
				foundStarExact = true
			}
		case "o00000001-star-first-int-exact":
			hosts, _ := rm["hostnames"].([]any)
			if len(hosts) == 1 && hosts[0] == "*.corp.internal" {
				foundStarIntExact = true
			}
		}
	}
	if !foundStarExact || !foundStarIntExact {
		t.Fatalf("expected star-first -exact ([*.example.com]) and -int-exact ([*.corp.internal]):\n%s", wcRendered)
	}

	overflowRules := make([]RouteRule, 0, 37)
	overflowRules = append(overflowRules, RouteRule{
		ID:         "a-broad",
		Group:      "default/overflow",
		Order:      1,
		External:   true,
		Hostnames:  []string{"a.example"},
		PathPrefix: "/a",
		Splits:     []WeightedSplit{{ServiceHost: "svc-a-broad:80", Percent: 100}},
	})
	for i := 1; i <= 34; i++ {
		overflowRules = append(overflowRules, RouteRule{
			ID:         fmt.Sprintf("a-h%02d", i),
			Group:      "default/overflow",
			Order:      i + 1,
			External:   true,
			Hostnames:  []string{"a.example"},
			PathPrefix: "/a",
			Headers:    map[string]string{fmt.Sprintf("X-H%02d", i): "1"},
			Splits:     []WeightedSplit{{ServiceHost: "svc-a:80", Percent: 100}},
		})
	}
	overflowRules = append(overflowRules, RouteRule{
		ID:         "b-only",
		Group:      "default/overflow",
		Order:      36,
		External:   true,
		Hostnames:  []string{"b.example"},
		PathPrefix: "/b",
		Splits:     []WeightedSplit{{ServiceHost: "svc-b:80", Percent: 100}},
	})
	ovRendered, err := RenderConfig(ConfigOptions{}, overflowRules)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ovRendered), "ordered:a-broad,") {
		t.Fatalf("expected overflow group to use ordered:a-broad,... dispatch:\n%s", ovRendered)
	}
	var ovDoc map[string]any
	if err := yaml.Unmarshal(ovRendered, &ovDoc); err != nil {
		t.Fatal(err)
	}
	bBucketCount := 0
	for _, rawRoute := range ovDoc["routes"].([]any) {
		rm := rawRoute.(map[string]any)
		hosts, _ := rm["hostnames"].([]any)
		hasB := false
		for _, h := range hosts {
			if h == "b.example" {
				hasB = true
			}
		}
		if !hasB {
			continue
		}
		bBucketCount++
		setHdr, _ := rm["policies"].(map[string]any)["requestHeaderModifier"].(map[string]any)["set"].(map[string]any)["x-lampyr-route-id"].(string)
		if !strings.HasPrefix(setHdr, "ordered:a-broad,") {
			t.Fatalf("overflow route %v header x-lampyr-route-id = %q, want ordered:a-broad,...:\n%s", rm["name"], setHdr, ovRendered)
		}
		sawBPath := false
		for _, rawMatch := range rm["matches"].([]any) {
			mm := rawMatch.(map[string]any)
			pm, _ := mm["path"].(map[string]any)
			rx, _ := pm["regex"].(string)
			if strings.Contains(rx, "/a") {
				t.Fatalf("overflow route %v for b.example leaked /a predicate %q:\n%s", rm["name"], rx, ovRendered)
			}
			if strings.Contains(rx, "/b") {
				sawBPath = true
			}
		}
		if !sawBPath {
			t.Fatalf("overflow route %v for b.example missing /b predicate:\n%s", rm["name"], ovRendered)
		}
	}
	if bBucketCount < 2 {
		t.Fatalf("expected both internal and external overflow route buckets for b.example, got %d:\n%s", bBucketCount, ovRendered)
	}

	for _, upgradeCase := range []bool{false, true} {
		blockRouter, blockFC := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		blockFC.cloneNotify = make(chan struct{}, 1)
		blockFC.blockClone = make(chan struct{})
		t.Cleanup(func() { close(blockFC.blockClone) })
		blockTbl := NewTable()
		blockTbl.Replace([]RouteRule{{
			ID:       "block-clone",
			External: true,
			Splits:   []WeightedSplit{{Namespace: "default", Revision: "hello-00001", Percent: 100}},
		}})
		wshBaseCtx, cancelWshBase := context.WithCancel(context.Background())
		blockSrv := httptest.NewServer(&WebSocketHandler{
			Router:  blockRouter,
			Table:   blockTbl,
			BaseCtx: wshBaseCtx,
		})
		t.Cleanup(blockSrv.Close)

		reqDone := make(chan int, 1)
		go func(isUpgrade bool) {
			r, _ := http.NewRequest(http.MethodGet, blockSrv.URL+"/", nil)
			r.Header.Set("X-Lampyr-Route-Id", "block-clone")
			if isUpgrade {
				r.Header.Set("Connection", "Upgrade")
				r.Header.Set("Upgrade", "websocket")
			}
			resp, doErr := http.DefaultClient.Do(r)
			if doErr != nil {
				reqDone <- -1
				return
			}
			_ = resp.Body.Close()
			reqDone <- resp.StatusCode
		}(upgradeCase)
		select {
		case <-blockFC.cloneNotify:
		case <-time.After(time.Second):
			t.Fatalf("Clone was never entered (upgrade=%v)", upgradeCase)
		}
		cancelWshBase()
		select {
		case code := <-reqDone:
			if code != http.StatusServiceUnavailable {
				t.Fatalf("canceled BaseCtx during Clone (upgrade=%v) returned %d, want 503", upgradeCase, code)
			}
		case <-time.After(time.Second):
			t.Fatalf("WebSocketHandler.ServeHTTP remained blocked in Clone (upgrade=%v) after BaseCtx cancellation", upgradeCase)
		}
	}
}

func TestRequestHasHeaders(t *testing.T) {
	have := http.Header{}
	have.Add("X-Tenant", "a")
	have.Add("X-Tenant", "b")

	cases := []struct {
		name string
		want map[string]string
		ok   bool
	}{
		{"no constraints", nil, true},
		{"one of several values", map[string]string{"x-tenant": "b"}, true},
		{"wrong value", map[string]string{"x-tenant": "c"}, false},
		{"absent header", map[string]string{"x-other": "a"}, false},
		{"one constraint unmet", map[string]string{"x-tenant": "a", "x-other": "a"}, false},
	}
	for _, tc := range cases {
		if got := requestHasHeaders(have, tc.want); got != tc.ok {
			t.Errorf("%s: requestHasHeaders = %v, want %v", tc.name, got, tc.ok)
		}
	}
}
