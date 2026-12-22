// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//go:build agentgateway_e2e

package agentgateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/fiberd/pkg/handoff"
	consumer "github.com/Azure/fiberd/sdk/go/client"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/gorilla/websocket"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"google.golang.org/grpc"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func hostNonLoopbackIP(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
			return ipnet.IP.String()
		}
	}
	t.Fatal("no non-loopback IPv4 interface found")
	return ""
}

func TestAgentgatewayEndToEnd(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	router, fc := setupTestRouter(t, project.ExecutionFresh, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws":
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
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			for i := 1; i <= 3; i++ {
				_, _ = fmt.Fprintf(w, "{\"chunk\":%d}\n", i)
				flusher.Flush()
				time.Sleep(30 * time.Millisecond)
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
		}
	}))

	// Dynamic backends block 127.0.0.0/8 SSRF targets while permitting Pod/LAN
	// RFC1918 addresses; serve the mock Home Pod on the host's non-loopback IP.
	upstreamLis, err := net.Listen("tcp", hostNonLoopbackIP(t)+":0")
	if err != nil {
		t.Fatal(err)
	}
	holdStreamDone := make(chan struct{})
	grpcBodySent := make(chan struct{})
	grpcUpstreamProtocol := make(chan int, 1)
	releaseGRPCTrailers := make(chan struct{})
	upstreamSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/disconnect":
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			c, _, err := hj.Hijack()
			if err == nil {
				_ = c.Close()
			}
		case "/status503":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("fiber busy"))
		case "/stream-hold":
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			for i := 0; i < 3; i++ {
				_, _ = fmt.Fprintf(w, "{\"seq\":%d}\n", i)
				flusher.Flush()
			}
			select {
			case <-holdStreamDone:
			case <-r.Context().Done():
			}
		case "/ws":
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
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			for i := 1; i <= 3; i++ {
				_, _ = fmt.Fprintf(w, "{\"chunk\":%d}\n", i)
				flusher.Flush()
				time.Sleep(30 * time.Millisecond)
			}
		case "/pkg.Service/Trailers":
			grpcUpstreamProtocol <- r.ProtoMajor
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte{0, 0, 0, 0, 2, 'o', 'k'})
			w.(http.Flusher).Flush()
			close(grpcBodySent)
			<-releaseGRPCTrailers
			w.Header().Set("Grpc-Status", "7")
			w.Header().Set("Grpc-Message", "permission denied")
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"path":%q,"remote":%q}`, r.URL.Path, r.RemoteAddr)
		}
	})}
	upstreamSrv.Protocols = new(http.Protocols)
	upstreamSrv.Protocols.SetHTTP1(true)
	upstreamSrv.Protocols.SetUnencryptedHTTP2(true)
	go func() { _ = upstreamSrv.Serve(upstreamLis) }()
	t.Cleanup(func() { _ = upstreamSrv.Close() })
	fc.endpoint = upstreamLis.Addr().String()

	extProcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wsLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	table := NewTable()
	rules := []RouteRule{
		{
			ID:         "hello",
			External:   true,
			Hostnames:  []string{"hello.default.localhost"},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: "default",
				Revision:  "hello-00001",
				Percent:   100,
			}},
			Timeout: 30 * time.Second,
		},
		{
			ID:         "missing-rev",
			External:   true,
			Hostnames:  []string{"missing.default.localhost"},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: "default",
				Revision:  "missing-00001",
				Percent:   100,
			}},
			Timeout: 30 * time.Second,
		},
		{
			ID:         "svc-mixed",
			External:   true,
			Hostnames:  []string{"svc.default.localhost"},
			PathPrefix: "/",
			Timeout:    15 * time.Second,
			Splits: []WeightedSplit{
				{ServiceHost: "127.0.0.1:19991", H2C: true, Percent: 50, AppendHeaders: map[string]string{"x-split": "h2c"}},
				{ServiceHost: "127.0.0.1:19992", H2C: false, Percent: 50, AppendHeaders: map[string]string{"x-split": "h1"}},
			},
		},
		{
			ID:         "hello-h2c",
			External:   false,
			Hostnames:  []string{"grpc.default.svc.cluster.local"},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: "default",
				Revision:  "hello-00001",
				Percent:   100,
			}},
			Timeout: 30 * time.Second,
			H2C:     true,
		},
	}
	table.Replace(rules)

	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, &ExtProcServer{Router: router, Table: table})
	go func() { _ = grpcSrv.Serve(extProcLis) }()
	t.Cleanup(grpcSrv.Stop)

	wsSrv := &http.Server{Handler: &WebSocketHandler{Router: router, Table: table}}
	go func() { _ = wsSrv.Serve(wsLis) }()
	t.Cleanup(func() { _ = wsSrv.Close() })

	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	probeSrv := &http.Server{Handler: router.ProbeHandler()}
	go func() { _ = probeSrv.Serve(probeLis) }()
	t.Cleanup(func() { _ = probeSrv.Close() })

	httpPort := freeTCPPort(t)
	internalPort := freeTCPPort(t)
	adminPort := freeTCPPort(t)
	statsPort := freeTCPPort(t)
	readyPort := freeTCPPort(t)

	cfgBytes, err := RenderConfig(ConfigOptions{
		AdminAddr:       fmt.Sprintf("127.0.0.1:%d", adminPort),
		StatsAddr:       fmt.Sprintf("127.0.0.1:%d", statsPort),
		ReadinessAddr:   fmt.Sprintf("127.0.0.1:%d", readyPort),
		HTTPPort:        httpPort,
		InternalPort:    internalPort,
		ExtProcAddr:     extProcLis.Addr().String(),
		WebSocketAddr:   wsLis.Addr().String(),
		RouterProbeAddr: probeLis.Addr().String(),
		Generation:      "e2egen1",
	}, rules)
	if err != nil {
		t.Fatal(err)
	}

	cfgDir := t.TempDir()
	if err := os.Chmod(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	if _, err := WriteAtomic(cfgPath, cfgBytes); err != nil {
		t.Fatal(err)
	}

	const image = "cr.agentgateway.dev/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695"
	validateOut, err := exec.Command("docker", "run", "--rm", "-v", cfgDir+":/cfg:ro", image, "-f", "/cfg/config.yaml", "--validate-only").CombinedOutput()
	if err != nil {
		t.Fatalf("validate-only failed: %v\n%s\nconfig:\n%s", err, validateOut, cfgBytes)
	}

	ctx, cancel := context.WithCancel(context.Background())
	containerName := fmt.Sprintf("agw-test-%d", time.Now().UnixNano())
	var agwStderr strings.Builder
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--name", containerName, "--network=host", "-v", cfgDir+":/cfg:ro", image, "-f", "/cfg/config.yaml")
	cmd.Stderr = &agwStderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", containerName).Run()
		cancel()
		_ = cmd.Wait()
	})

	readyURL := fmt.Sprintf("http://127.0.0.1:%d/healthz/ready", readyPort)
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get(readyURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			_ = exec.Command("docker", "rm", "-f", containerName).Run()
			cancel()
			_ = cmd.Wait()
			t.Fatalf("agentgateway did not become ready at %s; stderr:\n%s", readyURL, agwStderr.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// 0. Config generation probe route (proves loaded config generation)
	genReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/__lampyr_config_gen/e2egen1/", internalPort), nil)
	genReq.Host = ConfigProbeHost
	genResp, err := http.DefaultClient.Do(genReq)
	if err != nil {
		t.Fatalf("config generation probe: %v", err)
	}
	_ = genResp.Body.Close()
	if genResp.StatusCode != http.StatusOK {
		t.Fatalf("config generation probe status = %d, want 200", genResp.StatusCode)
	}
	wrongGenReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/__lampyr_config_gen/stale/", internalPort), nil)
	wrongGenReq.Host = ConfigProbeHost
	wrongGenResp, err := http.DefaultClient.Do(wrongGenReq)
	if err != nil {
		t.Fatalf("stale generation probe: %v", err)
	}
	_ = wrongGenResp.Body.Close()
	if wrongGenResp.StatusCode != http.StatusNotFound {
		t.Fatalf("stale generation probe status = %d, want 404", wrongGenResp.StatusCode)
	}

	// 1. Direct HTTP GET + upstream TCP keep-alive across 12 sequential requests
	var prevBody string
	for i := 0; i < 12; i++ {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/hello", httpPort), nil)
		req.Host = "hello.default.localhost"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("HTTP GET through agentgateway: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"path":"/hello"`) {
			t.Fatalf("HTTP GET = %d %q", resp.StatusCode, body)
		}
		if resp.Header.Get("X-Fiberd-Clone") != "CREATE" || resp.Header.Get("X-Fiberd-Clone-Ms") == "" {
			t.Fatalf("missing X-Fiberd-Clone headers: %#v", resp.Header)
		}
		if i > 0 && string(body) != prevBody {
			t.Fatalf("upstream keep-alive not reused on req %d: prev=%s cur=%s", i, prevBody, body)
		}
		prevBody = string(body)
	}

	// 1b. Unbuffered live streaming while response remains open
	holdCtx, cancelHold := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelHold()
	holdReq, _ := http.NewRequestWithContext(holdCtx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/stream-hold", httpPort), nil)
	holdReq.Host = "hello.default.localhost"
	holdResp, err := http.DefaultClient.Do(holdReq)
	if err != nil {
		close(holdStreamDone)
		t.Fatalf("stream-hold GET: %v", err)
	}
	if holdResp.StatusCode != http.StatusOK {
		close(holdStreamDone)
		_ = holdResp.Body.Close()
		t.Fatalf("stream-hold status = %d, want 200", holdResp.StatusCode)
	}
	buf := make([]byte, 128)
	nRead, readErr := holdResp.Body.Read(buf)
	if nRead == 0 || (readErr != nil && readErr != io.EOF) || !strings.Contains(string(buf[:nRead]), `{"seq":0}`) {
		close(holdStreamDone)
		_ = holdResp.Body.Close()
		t.Fatalf("stream-hold read before close: n=%d body=%q err=%v", nRead, buf[:nRead], readErr)
	}
	close(holdStreamDone)
	_, _ = io.ReadAll(holdResp.Body)
	_ = holdResp.Body.Close()

	// 1c. Legitimate 503 from Fiber and 503 from ext_proc ImmediateResponse stay 503
	s503Req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/status503", httpPort), nil)
	s503Req.Host = "hello.default.localhost"
	s503Resp, err := http.DefaultClient.Do(s503Req)
	if err != nil {
		t.Fatal(err)
	}
	s503Body, _ := io.ReadAll(s503Resp.Body)
	_ = s503Resp.Body.Close()
	if s503Resp.StatusCode != http.StatusServiceUnavailable || string(s503Body) != "fiber busy" {
		t.Fatalf("Fiber 503 = %d %q, want 503 fiber busy", s503Resp.StatusCode, s503Body)
	}
	missReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", httpPort), nil)
	missReq.Host = "missing.default.localhost"
	missResp, err := http.DefaultClient.Do(missReq)
	if err != nil {
		t.Fatal(err)
	}
	missBody, _ := io.ReadAll(missResp.Body)
	_ = missResp.Body.Close()
	if missResp.StatusCode != http.StatusServiceUnavailable || string(missBody) != "Knative Revision is not ready\n" {
		t.Fatalf("missing revision = %d %q, want 503", missResp.StatusCode, missBody)
	}

	// 2. Streaming SSE GET
	streamReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/stream", httpPort), nil)
	streamReq.Host = "hello.default.localhost"
	streamResp, err := http.DefaultClient.Do(streamReq)
	if err != nil {
		t.Fatalf("Stream GET through agentgateway: %v", err)
	}
	streamBody, _ := io.ReadAll(streamResp.Body)
	_ = streamResp.Body.Close()
	for chunk := 1; chunk <= 3; chunk++ {
		want := fmt.Sprintf(`"chunk":%d`, chunk)
		if !strings.Contains(string(streamBody), want) {
			t.Fatalf("stream response missing %s: %q", want, streamBody)
		}
	}

	// 3. gRPC response trailers complete the lease only after a non-final body
	// frame, and agentgateway preserves grpc-status/grpc-message unchanged.
	fc.mu.Lock()
	releasedBeforeGRPC := len(fc.released)
	grpcFiberID := fmt.Sprintf("fiber-%d", fc.clones+1)
	fc.mu.Unlock()
	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{
		Transport: &http.Transport{Protocols: h2cProtocols},
		Timeout:   5 * time.Second,
	}
	grpcReq, _ := http.NewRequest(
		http.MethodPost,
		fmt.Sprintf("http://127.0.0.1:%d/pkg.Service/Trailers", internalPort),
		http.NoBody,
	)
	grpcReq.Host = "grpc.default.svc.cluster.local"
	grpcReq.Header.Set("Content-Type", "application/grpc")
	grpcResp, err := h2cClient.Do(grpcReq)
	if err != nil {
		close(releaseGRPCTrailers)
		t.Fatalf("gRPC request through agentgateway: %v", err)
	}
	frame := make([]byte, 7)
	if _, err := io.ReadFull(grpcResp.Body, frame); err != nil {
		close(releaseGRPCTrailers)
		_ = grpcResp.Body.Close()
		t.Fatalf("read streamed gRPC body frame: %v", err)
	}
	<-grpcBodySent
	if proto := <-grpcUpstreamProtocol; proto != 2 {
		close(releaseGRPCTrailers)
		_ = grpcResp.Body.Close()
		t.Fatalf("gRPC upstream protocol = HTTP/%d, want HTTP/2", proto)
	}
	noEarlyReleaseUntil := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(noEarlyReleaseUntil) {
		fc.mu.Lock()
		releasedBeforeTrailers := len(fc.released)
		fc.mu.Unlock()
		if releasedBeforeTrailers != releasedBeforeGRPC {
			close(releaseGRPCTrailers)
			_ = grpcResp.Body.Close()
			t.Fatalf("gRPC Fiber released before trailers: %v", fc.released)
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(releaseGRPCTrailers)
	_, _ = io.ReadAll(grpcResp.Body)
	_ = grpcResp.Body.Close()
	if got := grpcResp.Trailer.Get("Grpc-Status"); got != "7" {
		t.Fatalf("grpc-status trailer = %q, want 7", got)
	}
	if got := grpcResp.Trailer.Get("Grpc-Message"); got != "permission denied" {
		t.Fatalf("grpc-message trailer = %q, want permission denied", got)
	}
	grpcReleaseDeadline := time.Now().Add(time.Second)
	for {
		fc.mu.Lock()
		released := len(fc.released)
		fc.mu.Unlock()
		if released == releasedBeforeGRPC+1 {
			break
		}
		if time.Now().After(grpcReleaseDeadline) {
			t.Fatalf("gRPC Fiber release count = %d, want %d", released, releasedBeforeGRPC+1)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	fc.mu.Lock()
	if released := len(fc.released); released != releasedBeforeGRPC+1 {
		fc.mu.Unlock()
		t.Fatalf("gRPC Fiber released %d times, want exactly one new release", released-releasedBeforeGRPC)
	}
	if got := fc.released[len(fc.released)-1]; got != grpcFiberID {
		fc.mu.Unlock()
		t.Fatalf("gRPC released Fiber = %q, want %q", got, grpcFiberID)
	}
	fc.mu.Unlock()

	// 4. WebSocket upgrade
	wsHeaders := http.Header{"Host": []string{"hello.default.localhost"}}
	dialer := websocket.Dialer{}
	wsConn, wsResp, err := dialer.Dial(fmt.Sprintf("ws://127.0.0.1:%d/ws", httpPort), wsHeaders)
	if err != nil {
		t.Fatalf("WebSocket through agentgateway: %v (resp=%+v)", err, wsResp)
	}
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte("ping-agw")); err != nil {
		t.Fatal(err)
	}
	_, echoed, err := wsConn.ReadMessage()
	if err != nil || string(echoed) != "ping-agw" {
		t.Fatalf("WebSocket echo = %q, %v", echoed, err)
	}
	_ = wsConn.Close()

	// 5. Upstream premature disconnect (before response headers)
	discReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/disconnect", httpPort), nil)
	discReq.Host = "hello.default.localhost"
	discResp, err := http.DefaultClient.Do(discReq)
	if err != nil {
		t.Fatalf("Disconnect GET through agentgateway: %v", err)
	}
	discBody, _ := io.ReadAll(discResp.Body)
	_ = discResp.Body.Close()
	t.Logf("disconnect response: status=%d headers=%v body=%q", discResp.StatusCode, discResp.Header, discBody)
	if discResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("Disconnect GET status = %d body=%q, want 502", discResp.StatusCode, discBody)
	}

	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		fc.mu.Lock()
		n := len(fc.released)
		fc.mu.Unlock()
		if n == 18 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	t.Fatalf("released %d fibers, want all 18", len(fc.released))
}

func writeSelfSignedCert(t *testing.T, dir, prefix, dnsName string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, prefix+".crt")
	keyFile := filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func TestAgentgatewayInternalHTTPSE2E(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("docker is required for agentgateway_e2e: %v", err)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok:"+r.Host+":"+r.Header.Get("X-Chosen"))
	}))
	t.Cleanup(backend.Close)
	backendHost := strings.TrimPrefix(backend.URL, "http://")

	cfgDir := t.TempDir()
	if err := os.Chmod(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSelfSignedCert(t, cfgDir, "default", "*.default.example.com")
	writeSelfSignedCert(t, cfgDir, "priv", "priv.default.svc.cluster.local")

	httpPort := freeTCPPort(t)
	httpsPort := freeTCPPort(t)
	internalPort := freeTCPPort(t)
	internalHTTPSPort := freeTCPPort(t)
	adminPort := freeTCPPort(t)
	statsPort := freeTCPPort(t)
	readyPort := freeTCPPort(t)

	rules := []RouteRule{
		{
			ID:         "priv-https",
			External:   false,
			Hostnames:  []string{"priv.default.svc.cluster.local"},
			PathPrefix: "/",
			Timeout:    60 * time.Millisecond,
			Splits:     []WeightedSplit{{ServiceHost: backendHost, Percent: 100}},
		},
		{
			ID:         "zzz-priority-winner",
			Order:      1,
			External:   true,
			Hostnames:  []string{"pub.default.example.com"},
			PathPrefix: "/tie",
			Headers:    map[string]string{"X-One": "1"},
			Append:     map[string]string{"X-Chosen": "winner"},
			Splits:     []WeightedSplit{{ServiceHost: backendHost, Percent: 100}},
		},
		{
			ID:         "aaa-priority-loser",
			Order:      2,
			External:   true,
			Hostnames:  []string{"pub.default.example.com"},
			PathPrefix: "/tie",
			Headers:    map[string]string{"X-One": "1", "X-Two": "2"},
			Append:     map[string]string{"X-Chosen": "loser"},
			Splits:     []WeightedSplit{{ServiceHost: backendHost, Percent: 100}},
		},
		{
			ID:         "pub-https",
			Order:      3,
			External:   true,
			Hostnames:  []string{"pub.default.example.com"},
			PathPrefix: "/",
			Timeout:    1500 * time.Millisecond,
			Splits:     []WeightedSplit{{ServiceHost: backendHost, Percent: 100}},
		},
		{
			ID:         "root-first",
			Order:      4,
			External:   true,
			Hostnames:  []string{"firstmatch.default.example.com"},
			PathPrefix: "/",
			Append:     map[string]string{"X-Chosen": "root-first"},
			Splits:     []WeightedSplit{{ServiceHost: backendHost, Percent: 100}},
		},
		{
			ID:         "special-second",
			Order:      5,
			External:   true,
			Hostnames:  []string{"firstmatch.default.example.com"},
			PathPrefix: "/special",
			Append:     map[string]string{"X-Chosen": "special-second"},
			Splits:     []WeightedSplit{{ServiceHost: backendHost, Percent: 100}},
		},
		{
			ID:         "catchall-omitted-hosts",
			Order:      6,
			External:   true,
			Hostnames:  []string{"*", "listed.default.example.com"},
			PathPrefix: "/catchall",
			Append:     map[string]string{"X-Chosen": "catchall-first"},
			Splits:     []WeightedSplit{{ServiceHost: backendHost, Percent: 100}},
		},
		{
			ID:         "listed-later",
			Order:      7,
			External:   true,
			Hostnames:  []string{"listed.default.example.com"},
			PathPrefix: "/catchall",
			Append:     map[string]string{"X-Chosen": "listed-later"},
			Splits:     []WeightedSplit{{ServiceHost: backendHost, Percent: 100}},
		},
	}

	cfgBytes, err := RenderConfig(ConfigOptions{
		AdminAddr:         fmt.Sprintf("127.0.0.1:%d", adminPort),
		StatsAddr:         fmt.Sprintf("127.0.0.1:%d", statsPort),
		ReadinessAddr:     fmt.Sprintf("127.0.0.1:%d", readyPort),
		HTTPPort:          httpPort,
		HTTPSPort:         httpsPort,
		InternalPort:      internalPort,
		InternalHTTPSPort: internalHTTPSPort,
		DefaultCert:       "/cfg/default.crt",
		DefaultKey:        "/cfg/default.key",
		ExtraTLS: []SNITLS{{
			Name:         "sni-priv",
			Hostname:     "priv.default.svc.cluster.local",
			CertFile:     "/cfg/priv.crt",
			KeyFile:      "/cfg/priv.key",
			InternalOnly: true,
		}},
	}, rules)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	if _, err := WriteAtomic(cfgPath, cfgBytes); err != nil {
		t.Fatal(err)
	}

	const image = "cr.agentgateway.dev/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695"
	if out, err := exec.Command("docker", "run", "--rm", "-v", cfgDir+":/cfg:ro", image, "-f", "/cfg/config.yaml", "--validate-only").CombinedOutput(); err != nil {
		t.Fatalf("validate-only failed: %v\n%s\nconfig:\n%s", err, out, cfgBytes)
	}

	ctx, cancel := context.WithCancel(context.Background())
	containerName := fmt.Sprintf("agw-tls-test-%d", time.Now().UnixNano())
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--name", containerName, "--network=host", "-v", cfgDir+":/cfg:ro", image, "-f", "/cfg/config.yaml")
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", containerName).Run()
		cancel()
		_ = cmd.Wait()
	})

	readyURL := fmt.Sprintf("http://127.0.0.1:%d/healthz/ready", readyPort)
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get(readyURL)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("agentgateway did not become ready at %s", readyURL)
		}
		time.Sleep(50 * time.Millisecond)
	}

	newTLSClient := func(serverName string) *http.Client {
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true,
					ServerName:         serverName,
				},
			},
		}
	}

	// Internal HTTPS serves private ClusterLocal route with private SNI certificate.
	privClient := newTLSClient("priv.default.svc.cluster.local")
	privReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/check", internalHTTPSPort), nil)
	privReq.Host = "priv.default.svc.cluster.local"
	privResp, err := privClient.Do(privReq)
	if err != nil {
		t.Fatalf("internal HTTPS GET failed: %v", err)
	}
	privBody, _ := io.ReadAll(privResp.Body)
	_ = privResp.Body.Close()
	if privResp.StatusCode != http.StatusOK || string(privBody) != "ok:priv.default.svc.cluster.local:" {
		t.Fatalf("internal HTTPS private = %d %q", privResp.StatusCode, privBody)
	}
	if privResp.TLS == nil || len(privResp.TLS.PeerCertificates) == 0 || privResp.TLS.PeerCertificates[0].Subject.CommonName != "priv.default.svc.cluster.local" {
		t.Fatalf("internal HTTPS did not present private SNI cert: %+v", privResp.TLS)
	}

	// Equal-specificity route tie-break must pick Order=2 ("zzz-priority-winner") over Order=3 ("aaa-priority-loser").
	pubClient := newTLSClient("pub.default.example.com")
	tieReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/tie", httpsPort), nil)
	tieReq.Host = "pub.default.example.com"
	tieReq.Header.Set("X-One", "1")
	tieReq.Header.Set("X-Two", "2")
	tieResp, err := pubClient.Do(tieReq)
	if err != nil {
		t.Fatalf("tie-break HTTPS GET failed: %v", err)
	}
	tieBody, _ := io.ReadAll(tieResp.Body)
	_ = tieResp.Body.Close()
	if tieResp.StatusCode != http.StatusOK || string(tieBody) != "ok:pub.default.example.com:winner" {
		t.Fatalf("equal-specificity tie-break picked wrong route: %d %q", tieResp.StatusCode, tieBody)
	}

	// First-match precedence: Order=4 ("/") declared before Order=5 ("/special") must win on GET /special!
	fmClient := newTLSClient("firstmatch.default.example.com")
	fmReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/special", httpsPort), nil)
	fmReq.Host = "firstmatch.default.example.com"
	fmResp, err := fmClient.Do(fmReq)
	if err != nil {
		t.Fatalf("first-match HTTPS GET failed: %v", err)
	}
	fmBody, _ := io.ReadAll(fmResp.Body)
	_ = fmResp.Body.Close()
	if fmResp.StatusCode != http.StatusOK || string(fmBody) != "ok:firstmatch.default.example.com:root-first" {
		t.Fatalf("first-match / before /special picked wrong route: %d %q", fmResp.StatusCode, fmBody)
	}

	// Omitted-Hosts catch-all ("*") must match BOTH unlisted hosts AND beat later exact-host rules!
	for _, host := range []string{"unlisted.default.example.com", "listed.default.example.com"} {
		hc := newTLSClient(host)
		hReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/catchall", httpsPort), nil)
		hReq.Host = host
		hResp, hErr := hc.Do(hReq)
		if hErr != nil {
			t.Fatalf("catchall HTTPS GET (%s) failed: %v", host, hErr)
		}
		hBody, _ := io.ReadAll(hResp.Body)
		_ = hResp.Body.Close()
		want := "ok:" + host + ":catchall-first"
		if hResp.StatusCode != http.StatusOK || string(hBody) != want {
			t.Fatalf("catchall (%s) = %d %q, want 200 %q", host, hResp.StatusCode, hBody, want)
		}
	}

	// External HTTPS must NOT route private ClusterLocal host OR present private SNI cert.
	extPrivReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/check", httpsPort), nil)
	extPrivReq.Host = "priv.default.svc.cluster.local"
	extPrivResp, err := privClient.Do(extPrivReq)
	if err != nil {
		t.Fatalf("external HTTPS GET failed: %v", err)
	}
	_ = extPrivResp.Body.Close()
	if extPrivResp.StatusCode != http.StatusNotFound {
		t.Fatalf("external HTTPS routed private host: status=%d, want 404", extPrivResp.StatusCode)
	}
	if extPrivResp.TLS != nil && len(extPrivResp.TLS.PeerCertificates) > 0 && extPrivResp.TLS.PeerCertificates[0].Subject.CommonName == "priv.default.svc.cluster.local" {
		t.Fatal("external HTTPS leaked private SNI certificate")
	}
}

type e2eHandoffHome struct {
	mu            sync.Mutex
	grantUID      string
	endpoint      string
	id            handoff.Identity
	callerCert    *tls.Certificate
	expectedDER   []byte
	byRoutingKey  map[string]string // routingKey -> fiberID
	sessions      map[string]string
	parkedSession string
	staleDials    atomic.Int32
	failedReads   atomic.Int32
	failedWrites  atomic.Int32
	clones        int
	attaches      int
	running       int
	seq           uint64
	sawTLS13      atomic.Int32
	sawEmptyALPN  atomic.Int32
	rejectedConns atomic.Int32
}

func startE2EHandoffHome(t *testing.T, hostIP string, seedByte byte, grantUID string, callerPair tls.Certificate) *e2eHandoffHome {
	t.Helper()
	srvID, _ := newTestGrantServerIdentity(t, seedByte, grantUID)
	srvCert, err := tls.X509KeyPair(srvID.CertPEM, srvID.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	h := &e2eHandoffHome{
		grantUID:     grantUID,
		id:           srvID,
		callerCert:   &callerPair,
		expectedDER:  append([]byte(nil), callerPair.Certificate[0]...),
		byRoutingKey: make(map[string]string),
		sessions:     make(map[string]string),
	}
	rawLis, err := net.Listen("tcp", hostIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	h.endpoint = rawLis.Addr().String()

	// Emulate fiberd's SNI-peeking :8485 handoff router + lampyr-hluk-helper's
	// host-terminated TLS 1.3 raw TCP splice (no ALPN negotiation, pinned leaf
	// client certificate, per-Fiber HTTP/1.1 + cleartext HTTP/2 server).
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAnyClientCert,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			h.mu.Lock()
			_, known := h.byRoutingKey[strings.TrimSuffix(hello.ServerName, handoff.Suffix)]
			h.mu.Unlock()
			if !known {
				h.staleDials.Add(1)
				_ = hello.Conn.Close() // fiberd rejects an unknown SNI before TLS
				return nil, errors.New("unknown handoff key")
			}
			return nil, nil
		},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || !bytes.Equal(rawCerts[0], h.expectedDER) {
				h.rejectedConns.Add(1)
				return errors.New("client leaf DER mismatch")
			}
			return nil
		},
	}

	go func() {
		for {
			rawConn, err := rawLis.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				tlsConn := tls.Server(c, tlsCfg)
				if err := tlsConn.Handshake(); err != nil {
					_ = c.Close()
					return
				}
				cs := tlsConn.ConnectionState()
				if cs.Version == tls.VersionTLS13 {
					h.sawTLS13.Add(1)
				}
				if cs.NegotiatedProtocol == "" {
					h.sawEmptyALPN.Add(1)
				}
				sni := strings.ToLower(cs.ServerName)
				if !strings.HasSuffix(sni, handoff.Suffix) {
					h.rejectedConns.Add(1)
					_ = tlsConn.Close()
					return
				}
				rkey := strings.TrimSuffix(sni, handoff.Suffix)
				h.mu.Lock()
				fiberID, ok := h.byRoutingKey[rkey]
				h.mu.Unlock()
				if !ok {
					h.rejectedConns.Add(1)
					_ = tlsConn.Close()
					return
				}
				var connReqs atomic.Int32
				srv := &http.Server{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						n := connReqs.Add(1)
						if r.Header.Get("X-Retry-Attempt") != "" {
							w.WriteHeader(http.StatusBadRequest)
							return
						}
						switch r.URL.Path {
						case "/reuse":
							if n == 5 {
								w.Header().Set("Connection", "close")
							}
						case "/abort-read":
							h.failedReads.Add(1)
							panic(http.ErrAbortHandler)
						case "/abort-write":
							h.failedWrites.Add(1)
							panic(http.ErrAbortHandler)
						}
						if r.URL.Path == "/pkg.Handoff/Echo" {
							w.Header().Set("Content-Type", "application/grpc")
							w.Header().Set("Trailer", "Grpc-Status")
							w.WriteHeader(http.StatusOK)
							_, _ = fmt.Fprintf(w, "h2c:%s:%s:proto=%d", h.grantUID, fiberID, r.ProtoMajor)
							w.(http.Flusher).Flush()
							w.Header().Set("Grpc-Status", "0")
							return
						}
						w.Header().Set("Content-Type", "application/json")
						_, _ = fmt.Fprintf(w, `{"grant":%q,"fiber":%q,"sni":%q,"host":%q,"connReq":%d}`, h.grantUID, fiberID, sni, r.Host, n)
					}),
				}
				srv.Protocols = new(http.Protocols)
				srv.Protocols.SetHTTP1(true)
				srv.Protocols.SetUnencryptedHTTP2(true)
				_ = srv.Serve(&singleConnListener{conn: struct{ net.Conn }{Conn: tlsConn}})
			}(rawConn)
		}
	}()
	t.Cleanup(func() { _ = rawLis.Close() })
	return h
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type singleConnListener struct {
	once sync.Once
	conn net.Conn
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.conn })
	if c != nil {
		return c, nil
	}
	return nil, io.EOF
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

func (h *e2eHandoffHome) WatchSnapshot(grantUID string) (consumer.Status, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return consumer.Status{
		GrantUID: grantUID,
		Running:  uint32(h.running),
		Latest:   consumer.Fence{GrantUID: grantUID, Epoch: 1, Seq: h.seq},
	}, true
}

func (h *e2eHandoffHome) Clone(ctx context.Context, _, session string, _ time.Duration, _ []byte) (consumer.Fiber, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fiberdintegration.RecordCloneServerPubCertPEM(ctx, string(h.id.CertPEM))
	fiberdintegration.RecordCloneCallerCert(ctx, h.callerCert)
	if session != "" {
		if existingID, ok := h.sessions[session]; ok {
			h.attaches++
			var idx int
			_, _ = fmt.Sscanf(existingID, "fiber-%d", &idx)
			rkey := fmt.Sprintf("rk%s%016d", strings.ReplaceAll(h.grantUID, "-", ""), idx)
			return consumer.Fiber{
				ID:              existingID,
				Endpoint:        "tcp://" + h.endpoint,
				Kind:            consumer.Attach,
				RoutingKey:      rkey,
				ServerKeySHA256: h.id.KeySHA256,
				Fence:           consumer.Fence{GrantUID: h.grantUID, Epoch: 1, Seq: h.seq},
			}, nil
		}
	}
	h.clones++
	h.running++
	h.seq++
	fiberID := fmt.Sprintf("fiber-%d", h.clones)
	rkey := fmt.Sprintf("rk%s%016d", strings.ReplaceAll(h.grantUID, "-", ""), h.clones)
	h.byRoutingKey[rkey] = fiberID
	h.sessions[fiberID] = fiberID
	kind := consumer.Create
	if session != "" {
		h.sessions[session] = fiberID
		if session == h.parkedSession {
			h.parkedSession = ""
			kind = consumer.Resume
		}
	}
	return consumer.Fiber{
		ID:              fiberID,
		Endpoint:        "tcp://" + h.endpoint,
		Kind:            kind,
		RoutingKey:      rkey,
		ServerKeySHA256: h.id.KeySHA256,
		Fence:           consumer.Fence{GrantUID: h.grantUID, Epoch: 1, Seq: h.seq},
	}, nil
}

func (h *e2eHandoffHome) Release(_ context.Context, id string, forget bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if forget {
		if h.running > 0 {
			h.running--
		}
		h.seq++
		delete(h.sessions, id)
	}
	return nil
}

type multiGrantResolver struct {
	homes map[string]*e2eHandoffHome
}

func (m multiGrantResolver) Resolve(_ context.Context, _, name string) (fiberdintegration.HomeGrant, error) {
	h, ok := m.homes[name]
	if !ok {
		return fiberdintegration.HomeGrant{}, fmt.Errorf("unknown revision %s", name)
	}
	return fiberdintegration.HomeGrant{
		UID:       h.grantUID,
		Token:     "tok-" + h.grantUID,
		MaxFibers: 8,
		Client:    h,
	}, nil
}

func (m multiGrantResolver) Forget(string, string, string) {}
func (m multiGrantResolver) Retain(map[string]bool)        {}
func (m multiGrantResolver) Close() error                  { return nil }

func buildStaticDNSRelayBinary(t *testing.T, outPath string) {
	t.Helper()
	srcDir := t.TempDir()
	src := `package main
import (
	"io"
	"net"
	"os"
	"time"
)
func main() {
	target := os.Args[1]
	tcpLis, err := net.Listen("tcp", "127.0.0.1:53")
	if err != nil { panic(err) }
	udpLis, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil { panic(err) }
	go func() {
		for {
			c, err := tcpLis.Accept()
			if err != nil { return }
			go func(in net.Conn) {
				defer in.Close()
				up, err := net.DialTimeout("tcp", target, 2*time.Second)
				if err != nil { return }
				defer up.Close()
				go io.Copy(up, in)
				io.Copy(in, up)
			}(c)
		}
	}()
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := udpLis.ReadFrom(buf)
		if err != nil { return }
		pkt := append([]byte(nil), buf[:n]...)
		go func(q []byte, addr net.Addr) {
			up, err := net.DialTimeout("udp", target, 2*time.Second)
			if err != nil { return }
			defer up.Close()
			_ = up.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := up.Write(q); err != nil { return }
			rbuf := make([]byte, 4096)
			rn, err := up.Read(rbuf)
			if err != nil { return }
			_, _ = udpLis.WriteTo(rbuf[:rn], addr)
		}(pkt, clientAddr)
	}
}
`
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module dnsrelay\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build dns-relay: %v\n%s", err, out)
	}
	if err := os.Chmod(outPath, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestAgentgatewayHandoffEndToEnd(t *testing.T) {
	hostIP := hostNonLoopbackIP(t)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientCertPEM, clientKeyPEM, callerPair := generateTestClientKeyPair(t, priv, "system:serviceaccount:lampyr-system:fiber-router", 1)

	cfgDir := t.TempDir()
	if err := os.Chmod(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcCert := filepath.Join(cfgDir, "src-client.crt")
	srcKey := filepath.Join(cfgDir, "src-client.key")
	if err := os.WriteFile(srcCert, clientCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcKey, clientKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	home1 := startE2EHandoffHome(t, hostIP, 11, "g1", callerPair)
	home2 := startE2EHandoffHome(t, hostIP, 77, "g2", callerPair)

	routesDir := t.TempDir()
	for _, rev := range []fiberdintegration.RevisionRoute{
		{
			Kind:      "revision",
			Namespace: "default",
			Revision:  "fresh-handoff",
			Execution: project.ExecutionPolicy{Mode: project.ExecutionFresh},
			Handoff:   true,
			Timeout:   "30s",
			Routed:    true,
		},
		{
			Kind:                 "revision",
			Namespace:            "default",
			Revision:             "reuse-handoff",
			Execution:            project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "30s"},
			ContainerConcurrency: new(int64),
			Handoff:              true,
			Timeout:              "30s",
			Routed:               true,
		},
		{
			Kind:      "revision",
			Namespace: "default",
			Revision:  "h2c-handoff",
			Execution: project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "30s"},
			H2C:       true,
			Handoff:   true,
			Timeout:   "30s",
			Routed:    true,
		},
	} {
		raw, _ := json.Marshal(rev)
		if err := os.WriteFile(filepath.Join(routesDir, rev.Revision+".json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	router, err := fiberdintegration.NewRouter(multiGrantResolver{
		homes: map[string]*e2eHandoffHome{
			"fresh-handoff": home1,
			"reuse-handoff": home1,
			"h2c-handoff":   home2, // distinct Home Pod identity discovered dynamically on first request!
		},
	}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	router.CacheReuseEndpoints = true
	t.Cleanup(func() { _ = router.Close() })

	dns := NewHandoffDNS(nil)
	if err := dns.Start(hostIP + ":0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dns.Close() })

	tlsStore, err := NewHandoffTLSStore(filepath.Join(cfgDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsStore.Close() })
	tlsStore.AttachRouter(router)

	extProcLis, err := net.Listen("tcp", hostIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	wsLis, err := net.Listen("tcp", hostIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	probeLis, err := net.Listen("tcp", hostIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	probeSrv := &http.Server{Handler: router.ProbeHandler()}
	go func() { _ = probeSrv.Serve(probeLis) }()
	t.Cleanup(func() { _ = probeSrv.Close() })

	rules := []RouteRule{
		{
			ID:         "fresh-ho",
			External:   true,
			Hostnames:  []string{"fresh-ho.default.localhost"},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: "default",
				Revision:  "fresh-handoff",
				Handoff:   true,
				Percent:   100,
			}},
			Timeout: 30 * time.Second,
		},
		{
			ID:         "reuse-ho",
			External:   true,
			Hostnames:  []string{"reuse-ho.default.localhost"},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: "default",
				Revision:  "reuse-handoff",
				Reuse:     true,
				Handoff:   true,
				Percent:   100,
			}},
			Timeout: 30 * time.Second,
		},
		{
			ID:         "h2c-ho",
			External:   false,
			Hostnames:  []string{"h2c-ho.default.svc.cluster.local"},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: "default",
				Revision:  "h2c-handoff",
				H2C:       true,
				Reuse:     true,
				Handoff:   true,
				Percent:   100,
			}},
			Timeout: 30 * time.Second,
			H2C:     true,
		},
	}
	table := NewTable()
	table.Replace(rules)

	httpPort := freeTCPPort(t)
	internalPort := freeTCPPort(t)
	adminPort := freeTCPPort(t)
	statsPort := freeTCPPort(t)
	readyPort := freeTCPPort(t)
	cfgPath := filepath.Join(cfgDir, "config.yaml")

	writeAndProbe := func(ctx context.Context, waitReady bool) error {
		hcfg := tlsStore.Config()
		hcfg.DNSEnabled = true
		baseOpts := ConfigOptions{
			AdminAddr:       fmt.Sprintf("127.0.0.1:%d", adminPort),
			StatsAddr:       fmt.Sprintf("0.0.0.0:%d", statsPort),
			ReadinessAddr:   fmt.Sprintf("0.0.0.0:%d", readyPort),
			HTTPPort:        httpPort,
			InternalPort:    internalPort,
			ExtProcAddr:     extProcLis.Addr().String(),
			WebSocketAddr:   wsLis.Addr().String(),
			RouterProbeAddr: probeLis.Addr().String(),
			Handoff:         &hcfg,
		}
		seed, err := RenderConfig(baseOpts, rules)
		if err != nil {
			return err
		}
		gen := ConfigGeneration(seed)
		baseOpts.Generation = gen
		rendered, err := RenderConfig(baseOpts, rules)
		if err != nil {
			return err
		}
		if _, err := WriteAtomic(cfgPath, rendered); err != nil {
			return err
		}
		if !waitReady {
			return nil
		}
		ctrl := &Controller{
			ReadinessURL:       fmt.Sprintf("http://127.0.0.1:%d/healthz/ready", readyPort),
			GenerationProbeURL: fmt.Sprintf("http://127.0.0.1:%d", internalPort),
			ProbeWaitTimeout:   10 * time.Second,
		}
		if err := ctrl.waitAgentgatewayReady(ctx, gen); err != nil {
			return err
		}
		tlsStore.MarkGenerationConfirmed(hcfg)
		return nil
	}
	if err := writeAndProbe(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	var writeMu sync.Mutex
	tlsStore.OnReload = func(ctx context.Context) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeAndProbe(ctx, true)
	}

	grpcSrv := grpc.NewServer()
	processor := &ExtProcServer{
		Router:     router,
		Table:      table,
		HandoffDNS: dns,
		HandoffTLS: tlsStore,
	}
	processor.Register(grpcSrv)
	go func() { _ = grpcSrv.Serve(extProcLis) }()
	t.Cleanup(grpcSrv.Stop)

	var localProxyHits atomic.Int64
	wsProtocols := new(http.Protocols)
	wsProtocols.SetHTTP1(true)
	wsProtocols.SetUnencryptedHTTP2(true)
	baseWSHandler := &WebSocketHandler{Router: router, Table: table}
	wsSrv := &http.Server{
		Protocols: wsProtocols,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			localProxyHits.Add(1)
			baseWSHandler.ServeHTTP(w, r)
		}),
	}
	go func() { _ = wsSrv.Serve(wsLis) }()
	t.Cleanup(func() { _ = wsSrv.Close() })

	srcResolvPath := filepath.Join(cfgDir, "src-resolv.conf")
	if err := os.WriteFile(srcResolvPath, []byte("search lampyr-system.svc.cluster.local svc.cluster.local cluster.local\noptions ndots:5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resolvPath := filepath.Join(cfgDir, "resolv.conf")
	if err := WriteAgentgatewayResolvConf(srcResolvPath, resolvPath, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	relayBin := filepath.Join(cfgDir, "dns-relay")
	buildStaticDNSRelayBinary(t, relayBin)

	const image = "cr.agentgateway.dev/agentgateway:v1.8.1@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695"
	userSpec := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	if out, err := exec.Command("docker", "run", "--rm", "-u", userSpec, "-v", cfgDir+":"+cfgDir+":ro", image, "-f", cfgPath, "--validate-only").CombinedOutput(); err != nil {
		rawCfg, _ := os.ReadFile(cfgPath)
		t.Fatalf("validate-only failed: %v\n%s\nconfig:\n%s", err, out, rawCfg)
	}

	ctx, cancel := context.WithCancel(context.Background())
	dnsName := fmt.Sprintf("agw-dns-%d", time.Now().UnixNano())
	agwName := fmt.Sprintf("agw-ho-%d", time.Now().UnixNano())

	var agwLogs syncLogBuffer
	var dnsStderr syncLogBuffer

	// Container 1 reproduces the Pod network namespace: safe sysctl
	// net.ipv4.ip_unprivileged_port_start=0 + non-root listener on 127.0.0.1:53.
	dnsCmd := exec.CommandContext(
		ctx, "docker", "run", "--rm", "--name", dnsName,
		"--sysctl", "net.ipv4.ip_unprivileged_port_start=0",
		"-u", userSpec,
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", httpPort, httpPort),
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", internalPort, internalPort),
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", readyPort, readyPort),
		"-v", cfgDir+":"+cfgDir+":ro",
		"--entrypoint", relayBin,
		image, dns.Addr(),
	)
	dnsCmd.Stderr = &dnsStderr
	if err := dnsCmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}

	t.Cleanup(func() {
		cancel()
		_ = exec.Command("docker", "rm", "-f", agwName).Run()
		_ = exec.Command("docker", "rm", "-f", dnsName).Run()
	})

	// Wait briefly for dnsName container to exist before joining its network ns.
	time.Sleep(300 * time.Millisecond)
	agwCmd := exec.CommandContext(
		ctx, "docker", "run", "--rm", "--name", agwName,
		"--network=container:"+dnsName,
		"-u", userSpec,
		"-e", "RUST_LOG=debug",
		"-v", cfgDir+":"+cfgDir+":ro",
		"-v", resolvPath+":/etc/resolv.conf:ro",
		image, "-f", cfgPath,
	)
	agwCmd.Stdout = &agwLogs
	agwCmd.Stderr = &agwLogs
	if err := agwCmd.Start(); err != nil {
		t.Fatalf("start agentgateway: %v (dns stderr: %s)", err, dnsStderr.String())
	}

	if err := writeAndProbe(context.Background(), true); err != nil {
		t.Fatalf("agentgateway did not become ready: %v\nagw logs:\n%s\ndns stderr:\n%s", err, agwLogs.String(), dnsStderr.String())
	}

	// 1. Cold Request #1 on unseeded home1 succeeds immediately via bootstrap TLS
	// bridge while roots-<hash>.pem reloads in background; wait for confirmation
	// and verify subsequent requests bypass the bridge completely (zero-loopback)
	// while preserving the downstream Host header!
	for i := 1; i <= 3; i++ {
		localBefore := localProxyHits.Load()
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/hello", httpPort), nil)
		req.Host = "fresh-ho.default.localhost"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("fresh HANDOFF GET #%d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		want := fmt.Sprintf(`"fiber":"fiber-%d"`, i)
		if resp.StatusCode != http.StatusOK ||
			!strings.Contains(string(body), want) ||
			!strings.Contains(string(body), `"host":"fresh-ho.default.localhost"`) {
			t.Fatalf("fresh HANDOFF #%d = %d %s, want %s and preserved Host\nagw logs:\n%s", i, resp.StatusCode, body, want, agwLogs.String())
		}
		if i == 1 {
			confirmDeadline := time.Now().Add(5 * time.Second)
			for !tlsStore.IsRevisionTrustedConfirmed("default/fresh-handoff", string(home1.id.CertPEM)) {
				if time.Now().After(confirmDeadline) {
					t.Fatal("timed out waiting for async fresh-handoff trust confirmation")
				}
				time.Sleep(25 * time.Millisecond)
			}
		} else if gotLocalDelta := localProxyHits.Load() - localBefore; gotLocalDelta != 0 {
			t.Fatalf("warm fresh HANDOFF #%d hit local proxy %d times, want 0 (zero-loopback)", i, gotLocalDelta)
		}
	}

	// 2. Cold bootstrap + warm zero-loopback reuse HANDOFF: Request #0 warms
	// `default/reuse-handoff` via local proxy and confirms its grant-<tag>.pem,
	// then 5 sequential requests reuse the SAME direct agentgateway -> Home Pod
	// TLS 1.3 splice (`connReq` increments 1..5 on the same fiber) with ZERO
	// local-proxy hops and ZERO Clone(ATTACH) RPCs!
	warmReuseReq, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/reuse-bootstrap", httpPort), nil)
	warmReuseReq.Host = "reuse-ho.default.localhost"
	warmReuseResp, err := http.DefaultClient.Do(warmReuseReq)
	if err != nil {
		t.Fatalf("reuse HANDOFF bootstrap GET: %v", err)
	}
	_, _ = io.ReadAll(warmReuseResp.Body)
	_ = warmReuseResp.Body.Close()
	if warmReuseResp.StatusCode != http.StatusOK {
		t.Fatalf("reuse HANDOFF bootstrap status = %d, want 200", warmReuseResp.StatusCode)
	}
	reuseConfirmDeadline := time.Now().Add(5 * time.Second)
	for !tlsStore.IsRevisionTrustedConfirmed("default/reuse-handoff", string(home1.id.CertPEM)) {
		if time.Now().After(reuseConfirmDeadline) {
			t.Fatal("timed out waiting for async reuse-handoff trust confirmation")
		}
		time.Sleep(25 * time.Millisecond)
	}

	localBeforeReuse := localProxyHits.Load()
	home1.mu.Lock()
	clonesBeforeReuse := home1.clones
	attachesBeforeReuse := home1.attaches
	home1.mu.Unlock()
	for i := 1; i <= 5; i++ {
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/reuse", httpPort), nil)
		req.Host = "reuse-ho.default.localhost"
		req.Header.Set("X-Retry-Attempt", "1") // not a gateway retry
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("reuse HANDOFF GET #%d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		wantConnReq := fmt.Sprintf(`"connReq":%d`, i)
		if resp.StatusCode != http.StatusOK ||
			!strings.Contains(string(body), wantConnReq) ||
			!strings.Contains(string(body), `"host":"reuse-ho.default.localhost"`) {
			t.Fatalf("reuse HANDOFF #%d = %d %s, want %s and preserved Host", i, resp.StatusCode, body, wantConnReq)
		}
	}
	if gotLocalDelta := localProxyHits.Load() - localBeforeReuse; gotLocalDelta != 0 {
		t.Fatalf("warm reuse HANDOFF used %d local-proxy requests, want 0 (direct zero-loopback)", gotLocalDelta)
	}
	home1.mu.Lock()
	clonesDelta := home1.clones - clonesBeforeReuse
	attachesDelta := home1.attaches - attachesBeforeReuse
	home1.mu.Unlock()
	if clonesDelta != 0 || attachesDelta != 0 {
		t.Fatalf("warm reuse HANDOFF clonesDelta=%d attachesDelta=%d, want 0 and 0", clonesDelta, attachesDelta)
	}

	// The last response closed the pooled connection. Simulate a park
	// before Watch has reported the departure, forcing a stale SNI dial.
	home1.mu.Lock()
	for session, fiber := range home1.sessions {
		if session != fiber {
			home1.parkedSession = session
			delete(home1.sessions, session)
		}
	}
	clear(home1.byRoutingKey)
	home1.mu.Unlock()
	request := func(method, path, accept string, want int) http.Header {
		t.Helper()
		req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", httpPort, path), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "reuse-ho.default.localhost"
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s: %d %s (%v), want %d", method, path, resp.StatusCode, body, err, want)
		}
		return resp.Header
	}
	headers := request("GET", "/recover", "", 200)
	if got := headers.Get("X-Fiberd-Clone"); got != "RESUME" || home1.staleDials.Load() != 1 {
		t.Fatalf("recovery kind=%q stale dials=%d, want RESUME after one stale dial", got, home1.staleDials.Load())
	}
	request("HEAD", "/warm", "", 200)
	home1.mu.Lock()
	attachesDelta = home1.attaches - attachesBeforeReuse
	home1.mu.Unlock()
	if attachesDelta != 0 || localProxyHits.Load() != localBeforeReuse {
		t.Fatal("warm HEAD or recovery used an extra attach or the local proxy")
	}
	request("GET", "/events", "text/event-stream", 200)
	request("POST", "/abort-write", "", 502)
	home1.mu.Lock()
	attachesDelta = home1.attaches - attachesBeforeReuse
	home1.mu.Unlock()
	if attachesDelta != 2 || home1.failedWrites.Load() != 1 {
		t.Fatalf("SSE and POST: %d attaches, %d POST deliveries, want 2 and 1", attachesDelta, home1.failedWrites.Load())
	}
	request("GET", "/warm", "", 200)
	request("GET", "/abort-read", "", 502)
	if got := home1.failedReads.Load(); got != 2 {
		t.Fatalf("GET delivered %d times, want the original and one retry", got)
	}
	home1.mu.Lock()
	afterFailure := home1.attaches
	home1.mu.Unlock()
	request("GET", "/after-failure", "", 200)
	home1.mu.Lock()
	rechecks := home1.attaches - afterFailure
	home1.mu.Unlock()
	if rechecks != 1 {
		t.Fatalf("after retry failed, got %d attaches, want one check of the original session", rechecks)
	}

	// 3. Cold + warm zero-loopback h2c HANDOFF to a SECOND Home Pod (`home2` with
	// distinct `*.fiberd` Ed25519 identity): Request #1 succeeds over local proxy
	// while triggering async reload, and Request #2 runs zero-loopback direct
	// HTTP/2 prior-knowledge + trailers inside raw TLS 1.3 splice (empty ALPN)!
	h2cProtocols := new(http.Protocols)
	h2cProtocols.SetUnencryptedHTTP2(true)
	h2cClient := &http.Client{
		Transport: &http.Transport{Protocols: h2cProtocols},
		Timeout:   5 * time.Second,
	}
	for attempt := 1; attempt <= 2; attempt++ {
		localBeforeH2C := localProxyHits.Load()
		grpcReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/pkg.Handoff/Echo", internalPort), http.NoBody)
		grpcReq.Host = "h2c-ho.default.svc.cluster.local"
		grpcReq.Header.Set("Content-Type", "application/grpc")
		grpcResp, err := h2cClient.Do(grpcReq)
		if err != nil {
			t.Fatalf("h2c HANDOFF POST #%d: %v\nagw logs:\n%s", attempt, err, agwLogs.String())
		}
		grpcBody, _ := io.ReadAll(grpcResp.Body)
		_ = grpcResp.Body.Close()
		if grpcResp.StatusCode != http.StatusOK || string(grpcBody) != "h2c:g2:fiber-1:proto=2" {
			t.Fatalf("h2c HANDOFF #%d = %d %q, want 200 h2c:g2:fiber-1:proto=2\nagw logs:\n%s", attempt, grpcResp.StatusCode, grpcBody, agwLogs.String())
		}
		if gotTrailer := grpcResp.Trailer.Get("Grpc-Status"); gotTrailer != "0" {
			t.Fatalf("h2c HANDOFF #%d Grpc-Status trailer = %q, want 0", attempt, gotTrailer)
		}
		if attempt == 1 {
			confirmDeadline := time.Now().Add(5 * time.Second)
			for !tlsStore.IsRevisionTrustedConfirmed("default/h2c-handoff", string(home2.id.CertPEM)) {
				if time.Now().After(confirmDeadline) {
					t.Fatal("timed out waiting for async h2c-handoff trust confirmation")
				}
				time.Sleep(25 * time.Millisecond)
			}
		} else if gotLocalDelta := localProxyHits.Load() - localBeforeH2C; gotLocalDelta != 0 {
			t.Fatalf("warm h2c HANDOFF used %d local-proxy requests, want 0 (direct zero-loopback)", gotLocalDelta)
		}
	}

	if home1.rejectedConns.Load() != 0 || home2.rejectedConns.Load() != 0 {
		t.Fatalf("rejected handoff connections: home1=%d home2=%d", home1.rejectedConns.Load(), home2.rejectedConns.Load())
	}
	if home1.sawTLS13.Load() == 0 || home2.sawTLS13.Load() == 0 {
		t.Fatalf("expected TLS 1.3 handshakes on both homes: home1=%d home2=%d", home1.sawTLS13.Load(), home2.sawTLS13.Load())
	}
	if home2.sawEmptyALPN.Load() == 0 {
		t.Fatalf("expected empty ALPN on h2c HANDOFF TLS 1.3 splice, got 0")
	}
}
