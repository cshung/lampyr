// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

//go:build agentgateway_e2e

package agentgateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/gorilla/websocket"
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
