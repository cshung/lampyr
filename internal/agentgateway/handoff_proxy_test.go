// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Azure/fiberd/pkg/handoff"
	consumer "github.com/Azure/fiberd/sdk/go/client"
	"github.com/gorilla/websocket"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"github.com/hyperlight-dev/lampyr/internal/project"
)

type localHandoffHome struct {
	endpoint   string
	id         handoff.Identity
	callerCert *tls.Certificate
}

func (h *localHandoffHome) Clone(ctx context.Context, _, _ string, _ time.Duration, _ []byte) (consumer.Fiber, error) {
	fiberdintegration.RecordCloneServerPubCertPEM(ctx, string(h.id.CertPEM))
	fiberdintegration.RecordCloneCallerCert(ctx, h.callerCert)
	return consumer.Fiber{
		ID:              "fiber-ho-1",
		Endpoint:        "tcp://" + h.endpoint,
		Kind:            consumer.Create,
		RoutingKey:      "localproxyrkey000000000001",
		ServerKeySHA256: h.id.KeySHA256,
	}, nil
}

func (h *localHandoffHome) Release(context.Context, string, bool) error { return nil }

type localHandoffResolver struct{ home *localHandoffHome }

func (r localHandoffResolver) Resolve(context.Context, string, string) (fiberdintegration.HomeGrant, error) {
	return fiberdintegration.HomeGrant{UID: "grant-ho", Token: "tok", MaxFibers: 4, Client: r.home}, nil
}
func (r localHandoffResolver) Forget(string, string, string) {}
func (r localHandoffResolver) Retain(map[string]bool)        {}
func (r localHandoffResolver) Close() error                  { return nil }

func TestWebSocketHandlerRoutesHandoffHTTPAndWebSocketOverMTLS(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fiber-router"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	callerDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	callerCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: callerDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}

	srvID, err := handoff.Derive(bytes.Repeat([]byte{7}, 32), "grant-ho")
	if err != nil {
		t.Fatal(err)
	}
	srvPair, err := tls.X509KeyPair(srvID.CertPEM, srvID.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	rawLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLis := tls.NewListener(rawLis, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvPair},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || !bytes.Equal(raw[0], callerDER) {
				return errors.New("caller leaf mismatch")
			}
			return nil
		},
	})
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	upSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws" {
			c, uerr := upgrader.Upgrade(w, r, nil)
			if uerr != nil {
				return
			}
			defer c.Close()
			mt, msg, rerr := c.ReadMessage()
			if rerr == nil {
				_ = c.WriteMessage(mt, append([]byte("ws:"), msg...))
			}
			return
		}
		_, _ = fmt.Fprintf(w, "sni=%s", r.TLS.ServerName)
	})}
	go func() { _ = upSrv.Serve(tlsLis) }()
	t.Cleanup(func() { _ = upSrv.Close() })

	routesDir := t.TempDir()
	rev := fiberdintegration.RevisionRoute{
		Kind:      "revision",
		Namespace: "default",
		Revision:  "ho-00001",
		Execution: project.ExecutionPolicy{Mode: project.ExecutionFresh},
		Handoff:   true,
		Timeout:   "30s",
		Routed:    true,
	}
	raw, _ := json.Marshal(rev)
	_ = os.WriteFile(filepath.Join(routesDir, "rev.json"), raw, 0o644)

	router, err := fiberdintegration.NewRouter(localHandoffResolver{
		home: &localHandoffHome{endpoint: rawLis.Addr().String(), id: srvID, callerCert: &callerCert},
	}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	rule := RouteRule{
		ID:         "ho-route",
		External:   true,
		Hostnames:  []string{"ho.default.localhost"},
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "ho-00001",
			Handoff:   true,
			Percent:   100,
		}},
		Timeout: 30 * time.Second,
	}
	rendered, err := RenderConfig(ConfigOptions{WebSocketAddr: "127.0.0.1:18081"}, []RouteRule{rule})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rendered), "extproc.fiberTarget") {
		t.Fatalf("without zero-loopback backendTLS config, handoff route must use WebSocketHandler proxy:\n%s", rendered)
	}

	tbl := NewTable()
	tbl.Replace([]RouteRule{rule})
	gwSrv := httptest.NewServer(&WebSocketHandler{Router: router, Table: tbl})
	t.Cleanup(gwSrv.Close)

	// 1. HTTP over gateway local proxy -> TLS 1.3 HANDOFF mTLS
	req, _ := http.NewRequest(http.MethodGet, gwSrv.URL+"/check", nil)
	req.Host = "ho.default.localhost"
	req.Header.Set("X-Lampyr-Route-Id", "ho-route")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "sni=localproxyrkey000000000001.fiberd" {
		t.Fatalf("HTTP handoff = %d %q", resp.StatusCode, body)
	}

	// 2. WebSocket over gateway local proxy -> TLS 1.3 HANDOFF mTLS
	wsURL := "ws" + strings.TrimPrefix(gwSrv.URL, "http") + "/ws"
	wsHdr := http.Header{"Host": []string{"ho.default.localhost"}, "X-Lampyr-Route-Id": []string{"ho-route"}}
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, wsHdr)
	if err != nil {
		t.Fatalf("WebSocket handoff dial failed: %v", err)
	}
	defer wsConn.Close()
	if err := wsConn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_, wsReply, err := wsConn.ReadMessage()
	if err != nil || string(wsReply) != "ws:hello" {
		t.Fatalf("WebSocket handoff reply = %q, %v", wsReply, err)
	}
}
