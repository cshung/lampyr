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
	"encoding/binary"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/fiberd/pkg/handoff"
	consumer "github.com/Azure/fiberd/sdk/go/client"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	netv1alpha1 "knative.dev/networking/pkg/apis/networking/v1alpha1"
	servingv1 "knative.dev/serving/pkg/apis/serving/v1"
)

func buildTestDNSQuery(t *testing.T, id uint16, qname string, qtype uint16) []byte {
	t.Helper()
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, dnsClassIN)
	return msg
}

func generateTestClientKeyPair(t *testing.T, priv *ecdsa.PrivateKey, cn string, serial int64) ([]byte, []byte, tls.Certificate) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certPEM, keyPEM, pair
}

func newTestGrantServerIdentity(t *testing.T, seedByte byte, grantUID string) (handoff.Identity, string) {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = seedByte + byte(i)
	}
	id, err := handoff.Derive(key, grantUID)
	if err != nil {
		t.Fatal(err)
	}
	return id, id.KeySHA256
}

func TestHandoffDNSUDPAndTCPAndUpstreamForward(t *testing.T) {
	// Mock upstream CoreDNS returning TC=1 on UDP and a full answer on TCP.
	upTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upTCP.Close()
	upUDP, err := net.ListenPacket("udp", upTCP.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer upUDP.Close()

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := upUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			if n >= 12 {
				resp := append([]byte(nil), buf[:n]...)
				binary.BigEndian.PutUint16(resp[2:4], 0x8380^0x0300|0x0200) // QR=1, TC=1, RCODE=0
				_, _ = upUDP.WriteTo(resp, addr)
			}
		}
	}()
	go func() {
		for {
			c, err := upTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				if _, err := conn.Read(lenBuf[:]); err != nil {
					return
				}
				qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
				q := make([]byte, qlen)
				if _, err := conn.Read(q); err != nil {
					return
				}
				resp := append([]byte(nil), q...)
				binary.BigEndian.PutUint16(resp[2:4], 0x8180)
				binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
				resp = append(resp, 0xc0, 0x0c)
				resp = binary.BigEndian.AppendUint16(resp, dnsTypeA)
				resp = binary.BigEndian.AppendUint16(resp, dnsClassIN)
				resp = binary.BigEndian.AppendUint32(resp, 30)
				resp = binary.BigEndian.AppendUint16(resp, 4)
				resp = append(resp, 10, 96, 0, 10)
				var outLen [2]byte
				binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
				_, _ = conn.Write(append(outLen[:], resp...))
			}(c)
		}
	}()

	dns := NewHandoffDNS([]string{upTCP.Addr().String()})
	if err := dns.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer dns.Close()

	rkey := "k7m2p9x4v8n1q5w3r6t0y2u4i"
	if err := dns.Register(rkey, "10.244.1.42", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	udpClient, err := net.Dial("udp", dns.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer udpClient.Close()

	// 1. A lookup for registered .fiberd returns NOERROR with 10.244.1.42
	if _, err := udpClient.Write(buildTestDNSQuery(t, 0x1111, strings.ToUpper(rkey)+".FIBERD", dnsTypeA)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := udpClient.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if gotRcode := binary.BigEndian.Uint16(buf[2:4]) & 0x000f; gotRcode != dnsRcodeNoError {
		t.Fatalf("A rcode = %d, want 0", gotRcode)
	}
	if gotAn := binary.BigEndian.Uint16(buf[6:8]); gotAn != 1 {
		t.Fatalf("A ancount = %d, want 1", gotAn)
	}
	if gotIP := net.IP(buf[n-4 : n]).String(); gotIP != "10.244.1.42" {
		t.Fatalf("A IP = %s, want 10.244.1.42", gotIP)
	}

	// 2. AAAA lookup for IPv4-registered .fiberd returns RFC 2308 NODATA (NOERROR, ancount=0)
	if _, err := udpClient.Write(buildTestDNSQuery(t, 0x2222, rkey+".fiberd", dnsTypeAAAA)); err != nil {
		t.Fatal(err)
	}
	n, err = udpClient.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if gotRcode := binary.BigEndian.Uint16(buf[2:4]) & 0x000f; gotRcode != dnsRcodeNoError {
		t.Fatalf("AAAA rcode = %d, want NOERROR NODATA", gotRcode)
	}
	if gotAn := binary.BigEndian.Uint16(buf[6:8]); gotAn != 0 || n == 0 {
		t.Fatalf("AAAA ancount = %d, want 0", gotAn)
	}

	// 3. Unknown .fiberd returns NXDOMAIN locally without upstream forwarding
	if _, err := udpClient.Write(buildTestDNSQuery(t, 0x3333, "missing.fiberd", dnsTypeA)); err != nil {
		t.Fatal(err)
	}
	if _, err := udpClient.Read(buf); err != nil {
		t.Fatal(err)
	}
	if gotRcode := binary.BigEndian.Uint16(buf[2:4]) & 0x000f; gotRcode != dnsRcodeNXDomain {
		t.Fatalf("missing .fiberd rcode = %d, want NXDOMAIN", gotRcode)
	}

	// 4. Ordinary Kubernetes Service in namespace `fiberd` (`api.fiberd.svc.cluster.local`)
	// MUST forward upstream to CoreDNS rather than receiving local NXDOMAIN!
	if _, err := udpClient.Write(buildTestDNSQuery(t, 0x4440, "api.fiberd.svc.cluster.local", dnsTypeA)); err != nil {
		t.Fatal(err)
	}
	if _, err := udpClient.Read(buf); err != nil {
		t.Fatal(err)
	}
	if gotRcode := binary.BigEndian.Uint16(buf[2:4]) & 0x000f; gotRcode != dnsRcodeNoError {
		t.Fatalf("api.fiberd.svc.cluster.local rcode = %d, want upstream NOERROR (got local NXDOMAIN)", gotRcode)
	}

	// 5. Non-.fiberd forwards to upstream UDP preserving TC=1, and TCP query forwards over TCP
	if _, err := udpClient.Write(buildTestDNSQuery(t, 0x4444, "kubernetes.default.svc.cluster.local", dnsTypeA)); err != nil {
		t.Fatal(err)
	}
	n, err = udpClient.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(buf[2:4])&0x0200 == 0 || n < 12 {
		t.Fatalf("expected TC=1 preserved on UDP reply, flags=0x%04x", binary.BigEndian.Uint16(buf[2:4]))
	}
	tcpClient, err := net.Dial("tcp", dns.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer tcpClient.Close()
	tcpQ := buildTestDNSQuery(t, 0x4445, "kubernetes.default.svc.cluster.local", dnsTypeA)
	var qLen [2]byte
	binary.BigEndian.PutUint16(qLen[:], uint16(len(tcpQ)))
	if _, err := tcpClient.Write(append(qLen[:], tcpQ...)); err != nil {
		t.Fatal(err)
	}
	var rLen [2]byte
	if _, err := tcpClient.Read(rLen[:]); err != nil {
		t.Fatal(err)
	}
	tcpResp := make([]byte, binary.BigEndian.Uint16(rLen[:]))
	if _, err := tcpClient.Read(tcpResp); err != nil {
		t.Fatal(err)
	}
	if gotAn := binary.BigEndian.Uint16(tcpResp[6:8]); gotAn != 1 {
		t.Fatalf("forwarded TCP ancount = %d, want 1", gotAn)
	}
	if gotIP := net.IP(tcpResp[len(tcpResp)-4:]).String(); gotIP != "10.96.0.10" {
		t.Fatalf("forwarded TCP IP = %s, want 10.96.0.10", gotIP)
	}

	// 6. ParseResolvConfServers & WriteAgentgatewayResolvConf (rewrites ndots:5 -> ndots:1)
	tmp := t.TempDir()
	srcResolv := filepath.Join(tmp, "src-resolv.conf")
	dstResolv := filepath.Join(tmp, "dst-resolv.conf")
	if err := os.WriteFile(srcResolv, []byte("nameserver 127.0.0.1\nnameserver 10.96.0.10\nsearch lampyr-system.svc.cluster.local svc.cluster.local\noptions ndots:5 timeout:2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	servers, err := ParseResolvConfServers(srcResolv)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0] != "10.96.0.10:53" {
		t.Fatalf("ParseResolvConfServers = %v, want [10.96.0.10:53]", servers)
	}
	if err := WriteAgentgatewayResolvConf(srcResolv, dstResolv, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	rewritten, err := os.ReadFile(dstResolv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rewritten), "nameserver 127.0.0.1\n") ||
		strings.Contains(string(rewritten), "10.96.0.10") ||
		!strings.Contains(string(rewritten), "search lampyr-system.svc.cluster.local") ||
		!strings.Contains(string(rewritten), "options ndots:1 timeout:2\n") {
		t.Fatalf("unexpected rewritten resolv.conf (must omit upstream nameserver so Hickory does not race NXDOMAIN):\n%s", rewritten)
	}
}

func TestHandoffTLSStoreMaterializeReloadAndBoundedEviction(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "handoff-tls")
	cert1, key1, _ := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(srcDir, "tls.crt")
	srcKey := filepath.Join(srcDir, "tls.key")
	if err := os.WriteFile(srcCert, cert1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcKey, key1, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := NewHandoffTLSStore(outDir, srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	initCfg := store.Config()
	for _, p := range []string{initCfg.CertFile, initCfg.KeyFile} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", p, st.Mode().Perm())
		}
	}

	var reloadCalls atomic.Int32
	var failNextReload atomic.Bool
	store.OnReload = func(context.Context) error {
		reloadCalls.Add(1)
		if failNextReload.Load() {
			return errors.New("gateway busy")
		}
		return nil
	}

	srv1, _ := newTestGrantServerIdentity(t, 1, "grant-1")
	failNextReload.Store(true)
	if err := store.EnsureTrusted(context.Background(), string(srv1.CertPEM)); err == nil {
		t.Fatal("expected EnsureTrusted error when OnReload fails")
	}
	// Failed reload must NOT mark srv1 confirmed; retry must invoke OnReload again.
	failNextReload.Store(false)
	if err := store.EnsureTrusted(context.Background(), string(srv1.CertPEM)); err != nil {
		t.Fatalf("retry EnsureTrusted: %v", err)
	}
	if got := reloadCalls.Load(); got != 2 {
		t.Fatalf("reloadCalls = %d, want 2", got)
	}
	// Cached hit must not invoke OnReload.
	if err := store.EnsureTrusted(context.Background(), string(srv1.CertPEM)); err != nil {
		t.Fatal(err)
	}
	if got := reloadCalls.Load(); got != 2 {
		t.Fatalf("cached EnsureTrusted invoked OnReload: got %d", got)
	}

	// Concurrent MarkGenerationConfirmed vs EnsureRevisionTrusted must never
	// delete an active per-Revision grant-*.pem file, and must keep 0600 mode.
	var cwg sync.WaitGroup
	for g := 0; g < 16; g++ {
		idx := g
		cwg.Go(func() {
			srvC, _ := newTestGrantServerIdentity(t, byte(50+idx), fmt.Sprintf("conc-grant-%d", idx))
			_ = store.EnsureRevisionTrusted(context.Background(), "default/conc-rev", string(srvC.CertPEM))
			store.MarkGenerationConfirmed(store.Config())
		})
	}
	cwg.Wait()
	activeCfg := store.Config()
	revRoot := activeCfg.RevisionRoots["default/conc-rev"]
	st, err := os.Stat(revRoot)
	if err != nil {
		t.Fatalf("active RevisionRoot %s deleted during concurrent prune: %v", revRoot, err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("active RevisionRoot %s mode = %o, want 0600", revRoot, st.Mode().Perm())
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	grantFiles := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "grant-") {
			grantFiles++
		}
	}
	if grantFiles != 1 {
		t.Fatalf("retained grant-*.pem files = %d, want 1 after confirmation", grantFiles)
	}
}

func TestRenderConfigHandoffBackendTLSAndMixedSplitFallback(t *testing.T) {
	opts := ConfigOptions{
		ExtProcAddr:   "127.0.0.1:18080",
		WebSocketAddr: "127.0.0.1:18081",
		Handoff: &HandoffTLSConfig{
			CertFile:   "/var/run/lampyr-gateway/handoff-tls/tls-aaa.crt",
			KeyFile:    "/var/run/lampyr-gateway/handoff-tls/tls-aaa.key",
			RootFile:   "/var/run/lampyr-gateway/handoff-tls/roots-bbb.pem",
			DNSEnabled: true,
		},
	}
	rules := []RouteRule{
		{
			ID:         "handoff-reuse",
			External:   true,
			Hostnames:  []string{"reuse-handoff.default.localhost"},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: "default",
				Revision:  "app-00002",
				Reuse:     true,
				Handoff:   true,
				Percent:   100,
			}},
		},
		{
			ID:         "direct-reuse",
			External:   true,
			Hostnames:  []string{"reuse-direct.default.localhost"},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: "default",
				Revision:  "app-00001",
				Reuse:     true,
				Handoff:   false,
				Percent:   100,
			}},
		},
		{
			ID:         "canary-mixed",
			External:   true,
			Hostnames:  []string{"canary.default.localhost"},
			PathPrefix: "/",
			Splits: []WeightedSplit{
				{Namespace: "default", Revision: "app-00001", Handoff: false, Percent: 50},
				{Namespace: "default", Revision: "app-00002", Handoff: true, Percent: 50},
			},
		},
	}
	rendered, err := RenderConfig(opts, rules)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(rendered, &doc); err != nil {
		t.Fatal(err)
	}
	rawJSON, _ := json.Marshal(doc)
	text := string(rawJSON)

	// 1. handoff-reuse uses zero-loopback dynamic extproc.fiberTarget + backendTLS
	if !strings.Contains(text, `"insecureHost":true`) || !strings.Contains(text, `roots-bbb.pem"`) {
		t.Fatalf("expected backendTLS policy in rendered config:\n%s", rendered)
	}
	routes := doc["routes"].([]any)
	foundHandoffDynamic := false
	foundCanaryLocal := false
	foundDirectReuseLocal := false
	for _, rawRoute := range routes {
		rm := rawRoute.(map[string]any)
		name, _ := rm["name"].(string)
		backends, _ := rm["backends"].([]any)
		if len(backends) == 0 {
			continue
		}
		bm := backends[0].(map[string]any)
		switch name {
		case "handoff-reuse":
			if _, ok := bm["dynamic"]; !ok {
				t.Fatalf("handoff-reuse should use dynamic extproc.fiberTarget, got %#v", bm)
			}
			pol := bm["policies"].(map[string]any)
			btls := pol["backendTLS"].(map[string]any)
			if btls["cert"] != opts.Handoff.CertFile || btls["root"] != opts.Handoff.RootFile || btls["insecureHost"] != true {
				t.Fatalf("unexpected backendTLS policy: %#v", btls)
			}
			foundHandoffDynamic = true
		case "direct-reuse":
			if bm["host"] != opts.WebSocketAddr {
				t.Fatalf("direct-reuse should use WebSocketAddr local proxy, got %#v", bm)
			}
			foundDirectReuseLocal = true
		case "canary-mixed":
			if bm["host"] != opts.WebSocketAddr {
				t.Fatalf("canary-mixed (direct+handoff) should fall back to WebSocketAddr local proxy, got %#v", bm)
			}
			foundCanaryLocal = true
		}
	}
	if !foundHandoffDynamic || !foundDirectReuseLocal || !foundCanaryLocal {
		t.Fatalf("missing expected routes: handoff=%v directReuse=%v canary=%v", foundHandoffDynamic, foundDirectReuseLocal, foundCanaryLocal)
	}

	// When DNSEnabled is false (-handoff-dns-listen=""), handoff routes must
	// fall back to WebSocketAddr rather than emitting unresolvable .fiberd targets.
	noDNSOpts := opts
	noDNSCfg := *opts.Handoff
	noDNSCfg.DNSEnabled = false
	noDNSOpts.Handoff = &noDNSCfg
	noDNSRendered, err := RenderConfig(noDNSOpts, rules[:1])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(noDNSRendered), "extproc.fiberTarget") {
		t.Fatalf("DNSEnabled=false still rendered dynamic extproc.fiberTarget:\n%s", noDNSRendered)
	}
}

type handoffFakeFiberClient struct {
	mu               sync.Mutex
	endpoint         string
	serverPubCertPEM string
	serverPin        string
	callerCert       *tls.Certificate
	sessions         map[string]string
	fiberSession     map[string]string
	clones           int
	attaches         int
	forgets          int
	running          int
	seq              uint64
	beforeClone      func()
}

func (c *handoffFakeFiberClient) WatchSnapshot(grantUID string) (consumer.Status, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return consumer.Status{
		GrantUID: grantUID,
		Running:  uint32(c.running),
		Latest:   consumer.Fence{GrantUID: grantUID, Epoch: 1, Seq: c.seq},
	}, true
}

func (c *handoffFakeFiberClient) Clone(ctx context.Context, _, session string, _ time.Duration, _ []byte) (consumer.Fiber, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.beforeClone != nil {
		c.beforeClone()
	}
	fiberdintegration.RecordCloneServerPubCertPEM(ctx, c.serverPubCertPEM)
	fiberdintegration.RecordCloneCallerCert(ctx, c.callerCert)
	if c.sessions == nil {
		c.sessions = make(map[string]string)
		c.fiberSession = make(map[string]string)
	}
	if session != "" {
		if existingID, ok := c.sessions[session]; ok {
			c.attaches++
			var idx int
			_, _ = fmt.Sscanf(existingID, "fiber-%d", &idx)
			return consumer.Fiber{
				ID:              existingID,
				Endpoint:        "tcp://" + c.endpoint,
				Kind:            consumer.Attach,
				RoutingKey:      fmt.Sprintf("rkey%022d", idx),
				ServerKeySHA256: c.serverPin,
				Fence:           consumer.Fence{GrantUID: "grant-handoff-1", Epoch: 1, Seq: c.seq},
			}, nil
		}
	}
	c.clones++
	c.running++
	c.seq++
	id := fmt.Sprintf("fiber-%d", c.clones)
	c.sessions[id] = id
	if session != "" {
		c.sessions[session] = id
		c.fiberSession[id] = session
	}
	return consumer.Fiber{
		ID:              id,
		Endpoint:        "tcp://" + c.endpoint,
		Kind:            consumer.Create,
		RoutingKey:      fmt.Sprintf("rkey%022d", c.clones),
		ServerKeySHA256: c.serverPin,
		Fence:           consumer.Fence{GrantUID: "grant-handoff-1", Epoch: 1, Seq: c.seq},
	}, nil
}

func (c *handoffFakeFiberClient) Release(_ context.Context, id string, forget bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if forget {
		if c.running > 0 {
			c.running--
		}
		c.seq++
		c.forgets++
		delete(c.sessions, id)
		if sess, ok := c.fiberSession[id]; ok {
			delete(c.sessions, sess)
			delete(c.fiberSession, id)
		}
	}
	return nil
}

type handoffFakeResolver struct {
	mu     sync.Mutex
	client *handoffFakeFiberClient
}

func (r *handoffFakeResolver) Resolve(context.Context, string, string) (fiberdintegration.HomeGrant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fiberdintegration.HomeGrant{
		UID:       "grant-handoff-1",
		Token:     "tok-1",
		MaxFibers: 4,
		Client:    r.client,
	}, nil
}

func (r *handoffFakeResolver) Forget(string, string, string) {}
func (r *handoffFakeResolver) Retain(map[string]bool)        {}
func (r *handoffFakeResolver) Close() error                  { return nil }

func TestExtProcHandoffRegistersDNSAndVerifiesWithoutRetryPolicy(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	if err := os.WriteFile(srcCert, cert1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcKey, key1, 0o600); err != nil {
		t.Fatal(err)
	}
	tlsStore, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	var reloads atomic.Int32
	tlsStore.OnReload = func(context.Context) error {
		reloads.Add(1)
		return nil
	}

	dns := NewHandoffDNS(nil)
	if err := dns.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer dns.Close()

	srvID, srvPin := newTestGrantServerIdentity(t, 42, "grant-handoff-1")
	fc := &handoffFakeFiberClient{
		endpoint:         "10.244.2.19:8485",
		serverPubCertPEM: string(srvID.CertPEM),
		serverPin:        srvPin,
		callerCert:       &pair1,
	}

	routesDir := t.TempDir()
	rev := fiberdintegration.RevisionRoute{
		Kind:      "revision",
		Namespace: "default",
		Revision:  "hello-handoff",
		Execution: project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "30s"},
		Handoff:   true,
		Timeout:   "30s",
		Routed:    true,
	}
	raw, _ := json.Marshal(rev)
	if err := os.WriteFile(filepath.Join(routesDir, "revision.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	router, err := fiberdintegration.NewRouter(&handoffFakeResolver{client: fc}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	router.CacheReuseEndpoints = true
	defer router.Close()

	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "handoff-r1",
		External:   true,
		Hostnames:  []string{"hello.default.localhost"},
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "hello-handoff",
			Reuse:     true,
			Handoff:   true,
			Percent:   100,
		}},
	}})

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, &ExtProcServer{
		Router:     router,
		Table:      table,
		HandoffDNS: dns,
		HandoffTLS: tlsStore,
	})
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	epClient := extprocv3.NewExternalProcessorClient(conn)

	sendOneRequest := func(gen string) string {
		t.Helper()
		stream, err := epClient.Process(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		routeMeta, _ := structpb.NewStruct(map[string]any{"id": "handoff-r1", "tlsGen": gen})
		if err := stream.Send(&extprocv3.ProcessingRequest{
			MetadataContext: &corev3.Metadata{
				FilterMetadata: map[string]*structpb.Struct{
					"lampyr.route": routeMeta,
				},
			},
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					EndOfStream: true,
					Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
						{Key: ":method", RawValue: []byte("GET")},
						{Key: ":path", RawValue: []byte("/hi")},
						{Key: ":authority", RawValue: []byte("hello.default.localhost")},
					}},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		resp, err := stream.Recv()
		if err != nil {
			t.Fatal(err)
		}
		if immediate := resp.GetImmediateResponse(); immediate != nil {
			t.Fatalf("ext_proc returned %v: %s", immediate.GetStatus().GetCode(), immediate.GetBody())
		}
		target := resp.GetDynamicMetadata().GetFields()["fiberTarget"].GetStringValue()
		if err := stream.Send(&extprocv3.ProcessingRequest{
			Request: &extprocv3.ProcessingRequest_ResponseHeaders{
				ResponseHeaders: &extprocv3.HttpHeaders{
					EndOfStream: true,
					Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
						{Key: ":status", RawValue: []byte("200")},
					}},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Recv(); err != nil {
			t.Fatal(err)
		}
		_ = stream.CloseSend()
		_, _ = stream.Recv() // wait for server handler return & defer lease.Finish
		return target
	}

	target1 := sendOneRequest("")
	wantTarget := "rkey0000000000000000000001.fiberd:8485"
	if target1 != wantTarget {
		t.Fatalf("first fiberTarget = %q, want %q", target1, wantTarget)
	}
	if got := reloads.Load(); got != 1 {
		t.Fatalf("reloads after first request = %d, want 1", got)
	}

	// Verify DNS entry resolves to 10.244.2.19
	udpClient, err := net.Dial("udp", dns.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer udpClient.Close()
	_, _ = udpClient.Write(buildTestDNSQuery(t, 0x5555, "rkey0000000000000000000001.fiberd", dnsTypeA))
	buf := make([]byte, 512)
	n, err := udpClient.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if gotIP := net.IP(buf[n-4 : n]).String(); gotIP != "10.244.2.19" {
		t.Fatalf("DNS resolved IP = %s, want 10.244.2.19", gotIP)
	}

	// Without retry metadata, verify even a cached endpoint before dialing.
	target2 := sendOneRequest("")
	if target2 != wantTarget {
		t.Fatalf("second fiberTarget = %q, want %q", target2, wantTarget)
	}
	fc.mu.Lock()
	clones, attaches := fc.clones, fc.attaches
	fc.mu.Unlock()
	if clones != 1 || attaches != 1 {
		t.Fatalf("warm handoff reuse clones=%d attaches=%d, want 1 and 1", clones, attaches)
	}
	if got := reloads.Load(); got != 1 {
		t.Fatalf("reloads after warm request = %d, want 1", got)
	}

	// Rotate client leaf on disk (same private key, new serial=2):
	// tlsStore syncs cert2, while fiber-1 in Router's warm slot still pins cert1.
	// Next request must evict fiber-1 (forget=1) and clone fiber-2 pinned to cert2!
	cert2, key2, pair2 := generateTestClientKeyPair(t, priv, "fiber-router", 2)
	if err := os.WriteFile(srcCert, cert2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcKey, key2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tlsStore.SyncClientCert(context.Background()); err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	fc.callerCert = &pair2
	fc.mu.Unlock()

	target3 := sendOneRequest("")
	wantTarget3 := "rkey0000000000000000000002.fiberd:8485"
	if target3 != wantTarget3 {
		t.Fatalf("post-rotation fiberTarget = %q, want %q", target3, wantTarget3)
	}
	fc.mu.Lock()
	clonesAfterRot, forgetsAfterRot := fc.clones, fc.forgets
	fc.mu.Unlock()
	if clonesAfterRot != 2 || forgetsAfterRot != 1 {
		t.Fatalf("post-rotation clones=%d forgets=%d, want 2 and 1", clonesAfterRot, forgetsAfterRot)
	}

	const revKey = "default/hello-handoff"
	if err := tlsStore.EnsureRevisionTrusted(context.Background(), revKey, string(srvID.CertPEM)); err != nil {
		t.Fatal(err)
	}
	cfg := tlsStore.Config()
	gen := filepath.Base(cfg.CertFile) + "|" + filepath.Base(cfg.RevisionRoots[revKey])
	nextID, _ := newTestGrantServerIdentity(t, 43, "other-home")
	reloadErr := make(chan error, 1)
	fc.mu.Lock()
	fc.beforeClone = func() {
		fc.beforeClone = nil
		reloadErr <- tlsStore.EnsureRevisionTrusted(context.Background(), revKey, string(nextID.CertPEM))
	}
	fc.mu.Unlock()
	if target := sendOneRequest(gen); target != wantTarget3 {
		t.Fatalf("request matched before bundle reload got target %q, want %q", target, wantTarget3)
	}
	if err := <-reloadErr; err != nil {
		t.Fatal(err)
	}
	cfg = tlsStore.Config()
	gen = filepath.Base(cfg.CertFile) + "|" + filepath.Base(cfg.RevisionRoots[revKey])
	cert3, key3, _ := generateTestClientKeyPair(t, priv, "fiber-router", 3)
	fc.mu.Lock()
	fc.beforeClone = func() {
		fc.beforeClone = nil
		if err := os.WriteFile(srcCert, cert3, 0o600); err != nil {
			reloadErr <- err
			return
		}
		if err := os.WriteFile(srcKey, key3, 0o600); err != nil {
			reloadErr <- err
			return
		}
		reloadErr <- tlsStore.SyncClientCert(context.Background())
	}
	fc.mu.Unlock()
	if target := sendOneRequest(gen); target != wantTarget3 {
		t.Fatalf("request matched before client leaf rotation got target %q, want %q", target, wantTarget3)
	}
	if err := <-reloadErr; err != nil {
		t.Fatal(err)
	}
}

func TestControllerDetectsHandoffFromCapacityGrant(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, _ := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)
	tlsStore, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}

	scheme := runtime.NewScheme()
	_ = servingv1.AddToScheme(scheme)
	_ = netv1alpha1.AddToScheme(scheme)

	rev := &servingv1.Revision{
		TypeMeta: metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "app-handoff-00001",
			UID:       "uid-handoff-1",
			Annotations: map[string]string{
				"lampyr.dev/fiberd-template":       "sha256:1111111111111111111111111111111111111111111111111111111111111111",
				"lampyr.dev/execution-mode":        "reuse",
				"serving.knative.dev/routingState": "active",
			},
			Labels: map[string]string{
				"serving.knative.dev/routingState": "active",
			},
		},
	}
	rev.Status.InitializeConditions()
	rev.Status.MarkResourcesAvailableTrue()
	rev.Status.MarkContainerHealthyTrue()
	rev.Status.MarkActiveTrue()

	grant := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fiberd.io/v1alpha1",
			"kind":       "CapacityGrant",
			"metadata": map[string]any{
				"namespace": "default",
				"name":      "app-handoff-00001",
			},
			"spec": map[string]any{
				"endpointMode": "handoff",
			},
		},
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		kingressGVR:      "IngressList",
		revisionGVR:      "RevisionList",
		secretGVR:        "SecretList",
		serviceGVR:       "ServiceList",
		configMapGVR:     "ConfigMapList",
		capacityGrantGVR: "CapacityGrantList",
	}, rev, grant)

	router, err := fiberdintegration.NewRouter(&handoffFakeResolver{client: &handoffFakeFiberClient{endpoint: "10.0.0.1:8485"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()

	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probeLis.Close()
	go func() {
		_ = (&http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})}).Serve(probeLis)
	}()

	now := time.Now()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	ctrl := &Controller{
		API:                dyn,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      true,
		ConfigPath:         cfgPath,
		CertsDir:           filepath.Join(certDir, "certs"),
		HandoffTLS:         tlsStore,
		HandoffDNSEnabled:  true,
		GenerationProbeURL: "http://" + probeLis.Addr().String(),
		Now:                func() time.Time { return now },
	}
	tlsStore.OnReload = ctrl.ReloadHandoffTLS
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	revs := router.Revisions()
	gotRev, ok := revs["default/app-handoff-00001"]
	if !ok || !gotRev.Handoff {
		t.Fatalf("reconciled RevisionRoute = %#v, want Handoff=true", gotRev)
	}
	// Before the first Clone reveals ServerPubCertPEM, the cold Revision routes
	// via the 127.0.0.1 local proxy without any synthetic bootstrap certificate;
	// once EnsureRevisionTrusted confirms ServerPubCertPEM, RenderConfig promotes
	// the route to zero-loopback backendTLS.
	coldRendered, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(coldRendered), "backendTLS:") {
		t.Fatalf("cold Revision without confirmed ServerPubCertPEM rendered backendTLS prematurely:\n%s", coldRendered)
	}
	grantSrvID, _ := newTestGrantServerIdentity(t, 77, "grant-app-handoff")
	if err := tlsStore.EnsureRevisionTrusted(context.Background(), "default/app-handoff-00001", string(grantSrvID.CertPEM)); err != nil {
		t.Fatal(err)
	}
	rendered, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rendered), "backendTLS:") || !strings.Contains(string(rendered), "insecureHost: true") {
		t.Fatalf("expected backendTLS in rendered config after ServerPubCertPEM confirmed:\n%s", rendered)
	}

	// Flipping CapacityGrant spec.endpointMode in place (without changing Revision UID)
	// must be picked up once grantModeCacheTTL expires rather than pinned forever by UID.
	grant.Object["spec"] = map[string]any{"endpointMode": "direct"}
	if _, err := dyn.Resource(capacityGrantGVR).Namespace("default").Update(context.Background(), grant, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(grantModeCacheTTL + time.Second)
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotAfter := router.Revisions()["default/app-handoff-00001"]; gotAfter.Handoff {
		t.Fatalf("RevisionRoute.Handoff stayed true after CapacityGrant switched to direct: %#v", gotAfter)
	}
}

func TestHandoffDNSPeriodicExpirySweepAbove4096Routes(t *testing.T) {
	now := time.Now()
	dns := NewHandoffDNS(nil)
	dns.now = func() time.Time { return now }

	for i := 0; i < 4100; i++ {
		if err := dns.Register(fmt.Sprintf("rk%024d", i), "10.0.0.1", now.Add(5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	// Seed one already-expired sentinel right after initial population; 1ms later
	// (< periodic sweep interval), subsequent Register calls above 4,096 entries
	// must NOT scan the whole map on every write.
	dns.mu.Lock()
	dns.routes["expiredsentinel"] = handoffDNSEntry{expiresAt: now.Add(-time.Second)}
	dns.mu.Unlock()

	now = now.Add(time.Millisecond)
	if err := dns.Register("rknew000000000000000000001", "10.0.0.2", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	dns.mu.RLock()
	_, scannedEveryWrite := dns.routes["expiredsentinel"]
	dns.mu.RUnlock()
	if !scannedEveryWrite {
		t.Fatal("Register performed an O(N) full-map scan above 4096 routes before the periodic sweep interval")
	}

	// Advance past the periodic sweep interval; next Register must sweep expired entries.
	now = now.Add(10 * time.Second)
	if err := dns.Register("rknew000000000000000000002", "10.0.0.3", now.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	dns.mu.RLock()
	_, stillPresent := dns.routes["expiredsentinel"]
	dns.mu.RUnlock()
	if stillPresent {
		t.Fatal("expired DNS route was not swept after periodic sweep interval elapsed")
	}
}

func TestExtProcValidatesMatchedRouteTLSGenInsteadOfWallClock(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	tlsStore, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsStore.Close() })
	tlsStore.OnReload = func(context.Context) error { return nil }

	srvOld, _ := newTestGrantServerIdentity(t, 98, "grant-old")
	if err := tlsStore.EnsureRevisionTrusted(context.Background(), "default/other-rev", string(srvOld.CertPEM)); err != nil {
		t.Fatal(err)
	}
	_, oldTLSGen := tlsStore.Config().RouteRootAndID([]WeightedSplit{{Namespace: "default", Revision: "other-rev", Handoff: true}})

	srvID, srvPin := newTestGrantServerIdentity(t, 99, "grant-stale-gen")
	if err := tlsStore.EnsureRevisionTrusted(context.Background(), "default/stale-gen-rev", string(srvID.CertPEM)); err != nil {
		t.Fatal(err)
	}

	dns := NewHandoffDNS(nil)
	fc := &handoffFakeFiberClient{
		endpoint:         "10.244.3.10:8485",
		serverPubCertPEM: string(srvID.CertPEM),
		serverPin:        srvPin,
		callerCert:       &pair1,
	}
	routesDir := t.TempDir()
	rev := fiberdintegration.RevisionRoute{
		Kind:      "revision",
		Namespace: "default",
		Revision:  "stale-gen-rev",
		Execution: project.ExecutionPolicy{Mode: project.ExecutionFresh},
		Handoff:   true,
		Timeout:   "30s",
		Routed:    true,
	}
	raw, _ := json.Marshal(rev)
	_ = os.WriteFile(filepath.Join(routesDir, "rev.json"), raw, 0o644)
	router, err := fiberdintegration.NewRouter(&handoffFakeResolver{client: fc}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = router.Close() })

	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "stale-gen-route",
		External:   true,
		Hostnames:  []string{"stale.default.localhost"},
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "stale-gen-rev",
			Handoff:   true,
			Percent:   100,
		}},
	}})

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, &ExtProcServer{
		Router:     router,
		Table:      table,
		HandoffDNS: dns,
		HandoffTLS: tlsStore,
	})
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	epClient := extprocv3.NewExternalProcessorClient(conn)

	stream, err := epClient.Process(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a request matched to a route whose tlsGen does NOT cover srvID.CertPEM:
	// ExtProc must refuse direct dial (503 Retry-After: 1) rather than letting
	// agentgateway dial against a mismatched RootCertStore.
	routeMeta, _ := structpb.NewStruct(map[string]any{"id": "stale-gen-route", "tlsGen": oldTLSGen})
	if err := stream.Send(&extprocv3.ProcessingRequest{
		MetadataContext: &corev3.Metadata{
			FilterMetadata: map[string]*structpb.Struct{"lampyr.route": routeMeta},
		},
		Request: &extprocv3.ProcessingRequest_RequestHeaders{
			RequestHeaders: &extprocv3.HttpHeaders{
				EndOfStream: true,
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					{Key: ":method", RawValue: []byte("GET")},
					{Key: ":path", RawValue: []byte("/")},
				}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.CloseSend()
	imm := resp.GetImmediateResponse()
	if imm == nil || imm.GetStatus().GetCode() != 503 {
		t.Fatalf("request on mismatched route tlsGen=%q did not return 503 reload response: %+v", oldTLSGen, resp)
	}
}

func TestHandoffPerRevisionPubCertIsolationAndConfirmedCertSequencing(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	cert2, key2, pair2 := generateTestClientKeyPair(t, priv, "fiber-router", 2)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	store, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	// 1. ConfirmedClientCertificate must keep returning leaf v1 even after v2 is
	// written to disk until SyncClientCert confirms reload in agentgateway!
	_ = os.WriteFile(srcCert, cert2, 0o600)
	_ = os.WriteFile(srcKey, key2, 0o600)
	loadedBefore, err := store.ConfirmedClientCertificate()
	if err != nil || !bytes.Equal(loadedBefore.Certificate[0], pair1.Certificate[0]) {
		t.Fatalf("ConfirmedClientCertificate switched to v2 before agentgateway confirmation")
	}
	// RefreshForSync updates clientLeafDER on disk while keeping confirmedLeafDER
	// on v1 so warm reuse slots are NOT evicted while v2 awaits confirmation!
	if _, err := store.RefreshForSync(); err != nil {
		t.Fatal(err)
	}
	if !store.MatchesConfirmedClientLeaf(&pair1) || store.MatchesDiskClientLeaf(&pair1) {
		t.Fatal("expected pair1 to match confirmed leaf (no eviction) while differing from unconfirmed disk leaf")
	}

	var reloads atomic.Int32
	store.OnReload = func(context.Context) error {
		reloads.Add(1)
		return nil
	}
	if err := store.SyncClientCert(context.Background()); err != nil {
		t.Fatal(err)
	}
	loadedAfter, err := store.ConfirmedClientCertificate()
	if err != nil || !bytes.Equal(loadedAfter.Certificate[0], pair2.Certificate[0]) {
		t.Fatalf("ConfirmedClientCertificate did not advance to v2 after SyncClientCert confirmation")
	}

	// 2. Multi-Home-Pod stability + strict cross-Revision public cert isolation
	// (no generated bridge anchor in grant-<tag>.pem!).
	srvA, _ := newTestGrantServerIdentity(t, 11, "grant-a")
	srvA2, _ := newTestGrantServerIdentity(t, 12, "grant-a")
	srvB, _ := newTestGrantServerIdentity(t, 22, "grant-b")
	if err := store.EnsureRevisionTrusted(context.Background(), "default/rev-a", string(srvA.CertPEM)); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureRevisionTrusted(context.Background(), "default/rev-a", string(srvA2.CertPEM)); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureRevisionTrusted(context.Background(), "default/rev-b", string(srvB.CertPEM)); err != nil {
		t.Fatal(err)
	}
	reloadsAfterSetup := reloads.Load()
	for range 4 {
		if err := store.EnsureRevisionTrusted(context.Background(), "default/rev-a", string(srvA.CertPEM)); err != nil {
			t.Fatal(err)
		}
		if err := store.EnsureRevisionTrusted(context.Background(), "default/rev-a", string(srvA2.CertPEM)); err != nil {
			t.Fatal(err)
		}
	}
	if got := reloads.Load(); got != reloadsAfterSetup {
		t.Fatalf("multi-Home-Pod Revision triggered %d extra reloads, want 0", got-reloadsAfterSetup)
	}

	hcfg := store.Config()
	hcfg.DNSEnabled = true
	renderedBytes, err := RenderConfig(ConfigOptions{
		AdminAddr:       "127.0.0.1:15000",
		StatsAddr:       "0.0.0.0:15020",
		ReadinessAddr:   "0.0.0.0:15021",
		HTTPPort:        8080,
		InternalPort:    8081,
		ExtProcAddr:     "127.0.0.1:18080",
		WebSocketAddr:   "127.0.0.1:18081",
		RouterProbeAddr: "127.0.0.1:18090",
		Handoff:         &hcfg,
	}, []RouteRule{{
		ID:         "route-rev-a",
		External:   true,
		Hostnames:  []string{"a.default.localhost"},
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "rev-a",
			Handoff:   true,
			Percent:   100,
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(renderedBytes, &doc); err != nil {
		t.Fatal(err)
	}
	var revARootPath string
	for _, rawRoute := range doc["routes"].([]any) {
		rm := rawRoute.(map[string]any)
		if rm["name"] == "route-rev-a" {
			bm := rm["backends"].([]any)[0].(map[string]any)
			btls := bm["policies"].(map[string]any)["backendTLS"].(map[string]any)
			revARootPath = btls["root"].(string)
		}
	}
	if revARootPath == "" {
		t.Fatalf("missing backendTLS.root on route-rev-a:\n%s", renderedBytes)
	}
	revARootPEM, err := os.ReadFile(revARootPath)
	if err != nil {
		t.Fatal(err)
	}
	// Verify grant-<tag>.pem contains ONLY srvA and srvA2 (2 certificates, no synthetic bridge CA!).
	rest := revARootPEM
	certCount := 0
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		certCount++
	}
	if certCount != 2 {
		t.Fatalf("route-rev-a grant root contained %d certificates, want exactly 2 (no synthetic anchor)", certCount)
	}
	revAPool := x509.NewCertPool()
	revAPool.AppendCertsFromPEM(revARootPEM)
	certB, err := x509.ParseCertificate(srvB.Cert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := certB.Verify(x509.VerifyOptions{
		DNSName: "rogue" + handoff.Suffix,
		Roots:   revAPool,
	}); err == nil {
		t.Fatal("route-rev-a backendTLS.root trusted Grant B's certificate (cross-grant impersonation)")
	}
}

func TestReadRetryRejectsRotatedIdentityAndKeepsSession(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, pair := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	dir := t.TempDir()
	srcCert, srcKey := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	writePair := func(cert, key []byte) {
		t.Helper()
		if err := os.WriteFile(srcCert, cert, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(srcKey, key, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePair(cert, key)
	store, err := NewHandoffTLSStore(filepath.Join(dir, "tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	id, pin := newTestGrantServerIdentity(t, 55, "grant-handoff-1")
	fc := &handoffFakeFiberClient{
		endpoint: "10.244.4.12:8485", serverPubCertPEM: string(id.CertPEM), serverPin: pin, callerCert: &pair,
	}
	router, err := fiberdintegration.NewRouter(&handoffFakeResolver{client: fc}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	router.CacheReuseEndpoints = true
	router.SetRevisions(map[string]fiberdintegration.RevisionRoute{
		"default/demo": {
			Namespace: "default", Revision: "demo", Kind: "revision", Handoff: true, Routed: true,
			Execution: project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "30s"}, Timeout: "30s",
		},
	})
	acquire := func() *fiberdintegration.Lease {
		t.Helper()
		lease, failure := router.BeginAcquisition(t.Context(), "default", "demo", "GET", "/")
		if failure != nil {
			t.Fatal(failure)
		}
		return lease
	}
	acquire().Finish(200, fiberdintegration.LeaseOK)
	lease := acquire()
	if !lease.Cached() {
		t.Fatal("expected a warm lease")
	}
	server := ExtProcServer{HandoffTLS: store, HandoffDNS: NewHandoffDNS(nil)}
	entry, err := store.resolvePubCertEntry(fc.serverPubCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	server.reads.Store("read", pendingRead{
		lease: lease, revision: "default/demo", deadline: lease.Deadline,
		tls: matchedHandoffTLS{roots: map[string]bool{entry.hash: true}, leaf: pair.Certificate[0]},
	})
	cert, key, rotated := generateTestClientKeyPair(t, priv, "fiber-router", 2)
	writePair(cert, key)
	fc.mu.Lock()
	clear(fc.sessions)
	fc.callerCert = &rotated
	fc.mu.Unlock()
	check := func(attempt string, want int) {
		t.Helper()
		meta, _ := structpb.NewStruct(map[string]any{"lease": "read", "attempt": attempt})
		resp, err := server.Check(t.Context(), &authv3.CheckRequest{
			Attributes: &authv3.AttributeContext{MetadataContext: &corev3.Metadata{
				FilterMetadata: map[string]*structpb.Struct{"lampyr": meta},
			}},
		})
		if err != nil || int(resp.GetDeniedResponse().GetStatus().GetCode()) != want || resp.DynamicMetadata != nil {
			t.Fatalf("attempt %s: got %v, %v, want denial %d without a target", attempt, resp, err, want)
		}
	}
	check("2", 502)
	check("1", 503)
	check("1", 502)                                       // the first retry consumed the reference
	lease.Finish(502, fiberdintegration.LeaseDestroySlot) // gateway closed ext_proc without a response
	store.bgWG.Wait()
	if !store.MatchesConfirmedClientLeaf(&rotated) {
		t.Fatal("retry denial did not refresh the rotated caller certificate")
	}
	next := acquire()
	if next.FiberID != "fiber-2" || next.CallerCert == nil || !bytes.Equal(next.CallerCert.Certificate[0], rotated.Certificate[0]) {
		next.Finish(500, fiberdintegration.LeaseDestroySlot)
		t.Fatalf("lost the reverified Fiber or its caller identity: %s", next.FiberID)
	}
	next.Finish(200, fiberdintegration.LeaseOK)

	// An ambiguous disconnect on the same single-seat Fiber must not
	// let a second request run alongside a possibly live handler.
	single := acquire()
	server.reads.Store("read", pendingRead{
		lease: single, revision: "default/demo", deadline: single.Deadline,
		tls: matchedHandoffTLS{roots: map[string]bool{entry.hash: true}, leaf: rotated.Certificate[0]},
	})
	check("1", 502)
	single.Finish(502, fiberdintegration.LeaseDestroySlot)
	replacement := acquire()
	replacement.Finish(200, fiberdintegration.LeaseOK)
	if replacement.FiberID == single.FiberID {
		t.Fatal("ambiguous disconnect left a single-seat Fiber in service")
	}

	// Reverify can also finish the lease itself, before Check has a
	// replacement target to compare against the old one.
	router.AcquireTimeout = 10 * time.Millisecond
	expired := acquire()
	if !expired.Cached() {
		t.Fatal("expected the replacement to be cached")
	}
	time.Sleep(20 * time.Millisecond)
	if _, failure := expired.ReverifyAfterFailure(t.Context()); failure == nil {
		t.Fatal("expected recheck past its acquisition deadline to fail")
	}
	router.AcquireTimeout = fiberdintegration.DefaultAcquireTimeout
	afterTimeout := acquire()
	defer afterTimeout.Finish(200, fiberdintegration.LeaseOK)
	if afterTimeout.FiberID == expired.FiberID {
		t.Fatal("failed recheck returned a possibly busy single-seat Fiber to service")
	}
}

func TestExtProcHandoffResumesParkedReuseFiberAndDefersBusyRotationEviction(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	cert2, key2, pair2 := generateTestClientKeyPair(t, priv, "fiber-router", 2)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	tlsStore, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsStore.Close() })
	tlsStore.OnReload = func(context.Context) error {
		tlsStore.MarkGenerationConfirmed(tlsStore.Config())
		return nil
	}

	dns := NewHandoffDNS(nil)
	srvID, srvPin := newTestGrantServerIdentity(t, 55, "grant-reuse-1")
	fc := &handoffFakeFiberClient{
		endpoint:         "10.244.4.12:8485",
		serverPubCertPEM: string(srvID.CertPEM),
		serverPin:        srvPin,
		callerCert:       &pair1,
	}

	routesDir := t.TempDir()
	ccFour := int64(4)
	rev := fiberdintegration.RevisionRoute{
		Kind:                 "revision",
		Namespace:            "default",
		Revision:             "reuse-parked",
		Execution:            project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "30s"},
		ContainerConcurrency: &ccFour,
		Handoff:              true,
		Timeout:              "30s",
		Routed:               true,
	}
	raw, _ := json.Marshal(rev)
	_ = os.WriteFile(filepath.Join(routesDir, "rev.json"), raw, 0o644)

	maxOneResolver := &maxOneHandoffResolver{client: fc}
	router, err := fiberdintegration.NewRouter(maxOneResolver, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	router.AcquireTimeout = 150 * time.Millisecond
	router.CacheReuseEndpoints = true
	tlsStore.AttachRouter(router)
	t.Cleanup(func() { _ = router.Close() })

	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "reuse-parked-route",
		External:   true,
		Hostnames:  []string{"rp.default.localhost"},
		PathPrefix: "/",
		Splits: []WeightedSplit{{
			Namespace: "default",
			Revision:  "reuse-parked",
			Reuse:     true,
			Handoff:   true,
			Percent:   100,
		}},
	}})

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcSrv, &ExtProcServer{
		Router:     router,
		Table:      table,
		HandoffDNS: dns,
		HandoffTLS: tlsStore,
	})
	go func() { _ = grpcSrv.Serve(lis) }()
	t.Cleanup(grpcSrv.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	epClient := extprocv3.NewExternalProcessorClient(conn)

	sendExtProc := func(tlsGen string) *extprocv3.ProcessingResponse {
		t.Helper()
		stream, sErr := epClient.Process(context.Background())
		if sErr != nil {
			t.Fatal(sErr)
		}
		metaMap := map[string]any{"id": "reuse-parked-route"}
		if tlsGen != "" {
			metaMap["tlsGen"] = tlsGen
		}
		routeMeta, _ := structpb.NewStruct(metaMap)
		if sErr := stream.Send(&extprocv3.ProcessingRequest{
			MetadataContext: &corev3.Metadata{
				FilterMetadata: map[string]*structpb.Struct{"lampyr.route": routeMeta},
			},
			Request: &extprocv3.ProcessingRequest_RequestHeaders{
				RequestHeaders: &extprocv3.HttpHeaders{
					EndOfStream: true,
					Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
						{Key: ":method", RawValue: []byte("GET")},
						{Key: ":path", RawValue: []byte("/test")},
					}},
				},
			},
		}); sErr != nil {
			t.Fatal(sErr)
		}
		resp, rErr := stream.Recv()
		if rErr != nil {
			t.Fatal(rErr)
		}
		if resp.GetImmediateResponse() == nil {
			_ = stream.Send(&extprocv3.ProcessingRequest{
				Request: &extprocv3.ProcessingRequest_ResponseHeaders{
					ResponseHeaders: &extprocv3.HttpHeaders{
						EndOfStream: true,
						Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
							{Key: ":status", RawValue: []byte("200")},
						}},
					},
				},
			})
			_, _ = stream.Recv()
		}
		_ = stream.CloseSend()
		_, _ = stream.Recv()
		return resp
	}

	// 1. Warm the reuse slot (rkey...1), then simulate fiberd parking it before
	// WatchSnapshot reports Parked > 0: ExtProc MUST verify/resume via Clone
	// (returning rkey...2) rather than returning the obsolete cached rkey...1!
	firstTarget := sendExtProc("").GetDynamicMetadata().GetFields()["fiberTarget"].GetStringValue()
	if firstTarget != "rkey0000000000000000000001.fiberd:8485" {
		t.Fatalf("initial target = %q, want rkey...1", firstTarget)
	}
	fc.mu.Lock()
	clear(fc.sessions)
	clear(fc.fiberSession)
	fc.mu.Unlock()

	resumedTarget := sendExtProc("").GetDynamicMetadata().GetFields()["fiberTarget"].GetStringValue()
	if resumedTarget != "rkey0000000000000000000002.fiberd:8485" {
		t.Fatalf("parked reuse Fiber returned obsolete cached target %q instead of resuming to rkey...2", resumedTarget)
	}

	// 2. Hold seat 1 on the single MaxFibers=1 slot while client cert rotates to
	// v2: ExtProc must NOT mark the shared slot dead while seat 1 is active, so
	// concurrent acquisitions on the local proxy continue sharing spare concurrency!
	heldLease, fail := router.BeginAcquisition(context.Background(), "default", "reuse-parked", http.MethodGet, "/stream")
	if fail != nil {
		t.Fatalf("heldLease failed: %+v", fail)
	}
	_ = os.WriteFile(srcCert, cert2, 0o600)
	_ = os.WriteFile(srcKey, key2, 0o600)
	if err := tlsStore.SyncClientCert(context.Background()); err != nil {
		heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatal(err)
	}
	fc.mu.Lock()
	fc.callerCert = &pair2
	fc.mu.Unlock()

	_, activeTLSGen := tlsStore.Config().RouteRootAndID([]WeightedSplit{{Namespace: "default", Revision: "reuse-parked", Handoff: true}})
	_ = sendExtProc(activeTLSGen)
	demoteDeadline := time.Now().Add(time.Second)
	for tlsStore.IsRevisionTrustedConfirmed("default/reuse-parked", string(srvID.CertPEM)) {
		if time.Now().After(demoteDeadline) {
			heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
			t.Fatal("timed out waiting for DeferRevisionDirectTLS demotion confirmation")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Because heldLease is still active on MaxFibers=1 (ContainerConcurrency=4),
	// the shared slot must NOT have been marked dead—AND attaching to that old-cert
	// slot (e.g. via BeginUpgradeAcquisition on WebSocketHandler) must NOT
	// re-promote `default/reuse-parked` back to direct backendTLS before `heldLease` drains!
	fc.mu.Lock()
	fc.callerCert = &pair1
	fc.mu.Unlock()
	concurrentSeat, seatFail := router.BeginUpgradeAcquisition(context.Background(), "default", "reuse-parked", http.MethodGet, "/seat2")
	if seatFail != nil {
		heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatalf("rotation marked shared MaxFibers=1 slot dead while seat 1 was active: %+v", seatFail)
	}
	time.Sleep(30 * time.Millisecond)
	if gotRoot := tlsStore.Config().RevisionRoots["default/reuse-parked"]; gotRoot != "" {
		concurrentSeat.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatalf("attaching to still-draining pre-rotation Fiber prematurely re-promoted direct RevisionRoot %q", gotRoot)
	}
	fc.mu.Lock()
	fc.callerCert = &pair2
	fc.mu.Unlock()
	concurrentSeat.Finish(http.StatusOK, fiberdintegration.LeaseOK)
	heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	// Once seat 1 finishes, the next request evicts the idle v1 slot cleanly,
	// clones fiber-3 pinned to v2, and re-promotes direct RevisionRoot!
	rotatedTarget := sendExtProc("").GetDynamicMetadata().GetFields()["fiberTarget"].GetStringValue()
	if rotatedTarget != "rkey0000000000000000000003.fiberd:8485" {
		t.Fatalf("after stream drained, expected fresh rotated target rkey...3, got %q", rotatedTarget)
	}
	repromoteDeadline := time.Now().Add(time.Second)
	for tlsStore.Config().RevisionRoots["default/reuse-parked"] == "" {
		if time.Now().After(repromoteDeadline) {
			t.Fatal("RevisionRoot was not re-promoted after post-drain v2 Clone")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type maxOneHandoffResolver struct {
	client *handoffFakeFiberClient
}

func (r *maxOneHandoffResolver) Resolve(context.Context, string, string) (fiberdintegration.HomeGrant, error) {
	return fiberdintegration.HomeGrant{
		UID:       "grant-reuse-1",
		Token:     "tok-reuse-1",
		MaxFibers: 1,
		Client:    r.client,
	}, nil
}
func (*maxOneHandoffResolver) Forget(string, string, string) {}
func (*maxOneHandoffResolver) Retain(map[string]bool)        {}
func (*maxOneHandoffResolver) Close() error                  { return nil }

func TestConfirmedClientCertificateConcurrentPruneRaceFree(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, _ := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	store, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.OnReload = func(context.Context) error { return nil }

	var stopReaders atomic.Bool
	var loadErr atomic.Value
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for !stopReaders.Load() {
				if _, rErr := store.ConfirmedClientCertificate(); rErr != nil {
					loadErr.CompareAndSwap(nil, rErr)
					return
				}
			}
		})
	}
	for s := int64(2); s <= 60; s++ {
		cBytes, kBytes, _ := generateTestClientKeyPair(t, priv, "fiber-router", s)
		_ = os.WriteFile(srcCert, cBytes, 0o600)
		_ = os.WriteFile(srcKey, kBytes, 0o600)
		if err := store.SyncClientCert(context.Background()); err != nil {
			stopReaders.Store(true)
			wg.Wait()
			t.Fatal(err)
		}
	}
	stopReaders.Store(true)
	wg.Wait()
	if gotErr := loadErr.Load(); gotErr != nil {
		t.Fatalf("concurrent certificate load raced file pruning: %v", gotErr)
	}
}

func TestDemotedRouteRetiresBusySlotOnceDrainedAndRepromotesViaWebSocketHandler(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	cert2, key2, pair2 := generateTestClientKeyPair(t, priv, "fiber-router", 2)

	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	tlsStore, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsStore.Close() })
	tlsStore.OnReload = func(context.Context) error {
		tlsStore.MarkGenerationConfirmed(tlsStore.Config())
		return nil
	}

	// Stand up a real TLS 1.3 mTLS handoff backend echoing its routing key.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
	// Re-sign client leaves under caCert so mutual TLS verifies cleanly, or accept any client cert on listener:
	srvID, srvPin := newTestGrantServerIdentity(t, 121, "grant-demoted-ws")
	srvTLS, err := tls.X509KeyPair(srvID.CertPEM, srvID.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	_ = caCert
	handoffLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvTLS},
		ClientAuth:   tls.RequireAnyClientCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer handoffLn.Close()
	go func() {
		_ = http.Serve(handoffLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sni := ""
			if r.TLS != nil {
				sni = r.TLS.ServerName
			}
			_, _ = w.Write([]byte(sni))
		}))
	}()

	if err := tlsStore.EnsureRevisionTrusted(context.Background(), "default/demoted-ws", string(srvID.CertPEM)); err != nil {
		t.Fatal(err)
	}

	fc := &handoffFakeFiberClient{
		endpoint:         handoffLn.Addr().String(),
		serverPubCertPEM: string(srvID.CertPEM),
		serverPin:        srvPin,
		callerCert:       &pair1,
	}
	routesDir := t.TempDir()
	cc := int64(4)
	target := 4.0
	rev := fiberdintegration.RevisionRoute{
		Kind:                 "revision",
		Namespace:            "default",
		Revision:             "demoted-ws",
		Execution:            project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "5m"},
		ContainerConcurrency: &cc,
		TargetConcurrency:    &target,
		Handoff:              true,
		Timeout:              "30s",
		Routed:               true,
	}
	raw, _ := json.Marshal(rev)
	_ = os.WriteFile(filepath.Join(routesDir, "rev.json"), raw, 0o644)
	router, err := fiberdintegration.NewRouter(&maxOneHandoffResolver{client: fc}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	router.CacheReuseEndpoints = true
	router.ClientCert = tlsStore.ConfirmedClientCertificate
	tlsStore.AttachRouter(router)

	table := NewTable()
	table.Replace([]RouteRule{{
		ID:         "demoted-ws-route",
		PathPrefix: "/",
		Timeout:    30 * time.Second,
		Splits:     []WeightedSplit{{Namespace: "default", Revision: "demoted-ws", Percent: 100, Handoff: true, Reuse: true}},
	}})

	wsSrv := httptest.NewServer(&WebSocketHandler{Table: table, Router: router})
	defer wsSrv.Close()

	// 1. Acquire long-lived stream 1 under cert v1.
	heldLease, fail := router.BeginAcquisition(context.Background(), "default", "demoted-ws", http.MethodGet, "/stream")
	if fail != nil {
		t.Fatalf("heldLease failed: %+v", fail)
	}

	// 2. Rotate client cert to v2 and trigger busy EvictForRotation + DeferRevisionDirectTLS.
	_ = os.WriteFile(srcCert, cert2, 0o600)
	_ = os.WriteFile(srcKey, key2, 0o600)
	if err := tlsStore.SyncClientCert(context.Background()); err != nil {
		heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatal(err)
	}
	secondLease, fail2 := router.BeginUpgradeAcquisition(context.Background(), "default", "demoted-ws", http.MethodGet, "/trigger-rot")
	if fail2 != nil {
		heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatalf("secondLease failed: %+v", fail2)
	}
	if secondLease.EvictForRotation() {
		heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatal("EvictForRotation unexpectedly evicted busy shared slot")
	}
	tlsStore.DeferRevisionDirectTLS("default/demoted-ws")

	// Wait for demotion reload to confirm.
	deadline := time.Now().Add(time.Second)
	for tlsStore.Config().RevisionRoots["default/demoted-ws"] != "" {
		if time.Now().After(deadline) {
			heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
			t.Fatal("timed out waiting for demotion")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 3. Request through the demoted WebSocketHandler while heldLease is still active succeeds on v1 Fiber!
	callDemoted := func() string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, wsSrv.URL+"/check", nil)
		req.Header.Set("X-Lampyr-Route-Id", "demoted-ws-route")
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("demoted WebSocketHandler status = %d, body = %q", resp.StatusCode, body)
		}
		return string(body)
	}
	if sni := callDemoted(); sni != "rkey0000000000000000000001.fiberd" {
		heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatalf("in-flight demoted SNI = %q, want rkey...1", sni)
	}

	// 4. Finish heldLease so active seats hit 0; subsequent requests through the
	// demoted WebSocketHandler (NOT ext_proc!) MUST see the v1 slot retired,
	// clone a fresh v2 Fiber, and re-promote RevisionRoots!
	fc.mu.Lock()
	fc.callerCert = &pair2
	fc.mu.Unlock()
	heldLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	if sni := callDemoted(); sni == "rkey0000000000000000000001.fiberd" {
		t.Fatalf("demoted WebSocketHandler kept reusing stale v1 slot %q after active stream drained", sni)
	}
	repromoteDeadline := time.Now().Add(time.Second)
	for tlsStore.Config().RevisionRoots["default/demoted-ws"] == "" {
		if time.Now().After(repromoteDeadline) {
			t.Fatal("RevisionRoot was not re-promoted after traffic recovered through demoted WebSocketHandler")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestMultiSlotRotationWaitsForAllOldLeafSlotsBeforeRepromoting(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	cert2, key2, pair2 := generateTestClientKeyPair(t, priv, "fiber-router", 2)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	tlsStore, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsStore.Close() })
	tlsStore.OnReload = func(context.Context) error {
		tlsStore.MarkGenerationConfirmed(tlsStore.Config())
		return nil
	}

	srvID, srvPin := newTestGrantServerIdentity(t, 122, "grant-multi-slot")
	if err := tlsStore.EnsureRevisionTrusted(context.Background(), "default/multi-slot", string(srvID.CertPEM)); err != nil {
		t.Fatal(err)
	}

	fc := &handoffFakeFiberClient{
		endpoint:         "10.244.9.1:8485",
		serverPubCertPEM: string(srvID.CertPEM),
		serverPin:        srvPin,
		callerCert:       &pair1,
	}
	routesDir := t.TempDir()
	cc := int64(2)
	target := 1.0
	rev := fiberdintegration.RevisionRoute{
		Kind:                 "revision",
		Namespace:            "default",
		Revision:             "multi-slot",
		Execution:            project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "5m"},
		ContainerConcurrency: &cc,
		TargetConcurrency:    &target,
		Handoff:              true,
		Timeout:              "30s",
		Routed:               true,
	}
	raw, _ := json.Marshal(rev)
	_ = os.WriteFile(filepath.Join(routesDir, "rev.json"), raw, 0o644)
	router, err := fiberdintegration.NewRouter(&handoffFakeResolver{client: fc}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	router.CacheReuseEndpoints = true
	tlsStore.AttachRouter(router)

	// Hold Slot 1 and Slot 2 simultaneously under v1 (MaxFibers=4 in handoffFakeResolver).
	slot1Lease, f1 := router.BeginAcquisition(context.Background(), "default", "multi-slot", http.MethodGet, "/s1")
	if f1 != nil {
		t.Fatalf("slot1Lease: %+v", f1)
	}
	slot2Lease, f2 := router.BeginAcquisition(context.Background(), "default", "multi-slot", http.MethodGet, "/s2")
	if f2 != nil {
		slot1Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatalf("slot2Lease: %+v", f2)
	}

	// Rotate to v2 and defer direct TLS while Slot 1 and Slot 2 are busy.
	_ = os.WriteFile(srcCert, cert2, 0o600)
	_ = os.WriteFile(srcKey, key2, 0o600)
	if err := tlsStore.SyncClientCert(context.Background()); err != nil {
		slot1Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		slot2Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatal(err)
	}
	tlsStore.DeferRevisionDirectTLS("default/multi-slot")
	deadline := time.Now().Add(time.Second)
	for tlsStore.Config().RevisionRoots["default/multi-slot"] != "" {
		if time.Now().After(deadline) {
			slot1Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
			slot2Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
			t.Fatal("timed out waiting for demotion")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Drain Slot 2, then clone a fresh v2 slot while Slot 1 (v1) is STILL active!
	slot2Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
	fc.mu.Lock()
	fc.callerCert = &pair2
	fc.mu.Unlock()
	v2Lease, f3 := router.BeginAcquisition(context.Background(), "default", "multi-slot", http.MethodGet, "/s3-v2")
	if f3 != nil {
		slot1Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatalf("v2Lease: %+v", f3)
	}
	v2Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	time.Sleep(40 * time.Millisecond)
	if got := tlsStore.Config().RevisionRoots["default/multi-slot"]; got != "" {
		slot1Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatalf("prematurely re-promoted RevisionRoot %q while Slot 1 (v1) was still active", got)
	}

	// Rotate again while the v1 slot is still draining. The idle v2 slot
	// must be retired on confirmation, before another Clone observes v3.
	cert3, key3, pair3 := generateTestClientKeyPair(t, priv, "fiber-router", 3)
	_ = os.WriteFile(srcCert, cert3, 0o600)
	_ = os.WriteFile(srcKey, key3, 0o600)
	if err := tlsStore.SyncClientCert(context.Background()); err != nil {
		t.Fatal(err)
	}
	slot1Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
	if router.HasUnrotatedReuseSlot("default", "multi-slot", pair3.Certificate[0]) {
		t.Fatal("v2 slot still blocks direct TLS after v1 drained")
	}
	fc.mu.Lock()
	fc.callerCert = &pair3
	fc.mu.Unlock()
	v3Lease, failure := router.BeginAcquisition(context.Background(), "default", "multi-slot", http.MethodGet, "/s3-v3")
	if failure != nil {
		t.Fatalf("v3Lease: %+v", failure)
	}
	v3Lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
	repromoteDeadline := time.Now().Add(time.Second)
	for tlsStore.Config().RevisionRoots["default/multi-slot"] == "" {
		if time.Now().After(repromoteDeadline) {
			t.Fatal("RevisionRoot did not re-promote after last v1 slot drained")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Also verify the reverse ordering: a v2 slot is ALREADY warm BEFORE DeferRevisionDirectTLS
	// runs for another busy old-leaf slot; when that old-leaf slot drains with no new Clone,
	// NotifyRevisionSlotDrained still finds the warm v2 slot's cert and re-promotes!
	fc.mu.Lock()
	fc.callerCert = &pair1
	fc.mu.Unlock()
	cert3, key3, pair3 = generateTestClientKeyPair(t, priv, "fiber-router", 4)
	oldBusy, f4 := router.BeginUpgradeAcquisition(context.Background(), "default", "multi-slot", http.MethodGet, "/s4-old")
	if f4 != nil {
		t.Fatalf("oldBusy: %+v", f4)
	}
	_ = os.WriteFile(srcCert, cert3, 0o600)
	_ = os.WriteFile(srcKey, key3, 0o600)
	if err := tlsStore.SyncClientCert(context.Background()); err != nil {
		oldBusy.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatal(err)
	}
	// Evict any idle v2 slot first, clone a warm v3 slot BEFORE DeferRevisionDirectTLS!
	router.RetireUnmatchedReuseSlots("default", "multi-slot", pair3.Certificate[0])
	fc.mu.Lock()
	fc.callerCert = &pair3
	fc.mu.Unlock()
	preWarmV3, f5 := router.BeginAcquisition(context.Background(), "default", "multi-slot", http.MethodGet, "/s5-v3")
	if f5 != nil {
		oldBusy.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		t.Fatalf("preWarmV3: %+v", f5)
	}
	preWarmV3.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	tlsStore.DeferRevisionDirectTLS("default/multi-slot")
	demote2Deadline := time.Now().Add(time.Second)
	for tlsStore.Config().RevisionRoots["default/multi-slot"] != "" {
		if time.Now().After(demote2Deadline) {
			oldBusy.Finish(http.StatusOK, fiberdintegration.LeaseOK)
			t.Fatal("timed out waiting for second demotion")
		}
		time.Sleep(5 * time.Millisecond)
	}
	oldBusy.Finish(http.StatusOK, fiberdintegration.LeaseOK)
	repromote2Deadline := time.Now().Add(time.Second)
	for tlsStore.Config().RevisionRoots["default/multi-slot"] == "" {
		if time.Now().After(repromote2Deadline) {
			t.Fatal("RevisionRoot did not re-promote when warm v3 slot predated DeferRevisionDirectTLS")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCloneBeforeDemotionReloadConfirmsRestoresDirectTLS(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	store, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	demoteEntered := make(chan struct{})
	releaseDemote := make(chan struct{})
	var blockNext atomic.Bool
	store.OnReload = func(context.Context) error {
		if blockNext.CompareAndSwap(true, false) {
			close(demoteEntered)
			<-releaseDemote
		}
		store.MarkGenerationConfirmed(store.Config())
		return nil
	}

	srvID, _ := newTestGrantServerIdentity(t, 123, "grant-demote-race")
	if err := store.EnsureRevisionTrusted(context.Background(), "default/demote-race", string(srvID.CertPEM)); err != nil {
		t.Fatal(err)
	}

	// Start DeferRevisionDirectTLS and pause inside OnReload BEFORE MarkGenerationConfirmed
	// clears confirmedRevisionRoots!
	blockNext.Store(true)
	store.DeferRevisionDirectTLS("default/demote-race")
	<-demoteEntered

	// While demotion reload is still in flight, a confirmed-leaf Clone arrives!
	store.ObserveClonedHandoffFiber("default/demote-race", string(srvID.CertPEM), &pair1)
	close(releaseDemote)

	deadline := time.Now().Add(time.Second)
	for !store.IsRevisionTrustedConfirmed("default/demote-race", string(srvID.CertPEM)) ||
		store.Config().RevisionRoots["default/demote-race"] == "" {
		if time.Now().After(deadline) {
			t.Fatalf("RevisionRoot stayed unpromoted after demotion reload race: Config=%+v, Confirmed=%v",
				store.Config().RevisionRoots, store.IsRevisionTrustedConfirmed("default/demote-race", string(srvID.CertPEM)))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPerRevisionBundleRetainsLiveFibersAndDemotesOnActiveOverflow(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, _ := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	store, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.OnReload = func(context.Context) error {
		store.MarkGenerationConfirmed(store.Config())
		return nil
	}

	var certs [10]string
	for i := range certs {
		id, _ := newTestGrantServerIdentity(t, byte(130+i), fmt.Sprintf("grant-cap-%d", i))
		certs[i] = string(id.CertPEM)
	}

	// Simulate live Fiber holding certs[0] while certs[1..7] are inactive; adding
	// certs[8] must evict an inactive cert (certs[1]) and KEEP certs[0] trusted!
	var liveMu sync.Mutex
	liveSet := map[string]bool{certs[0]: true}
	store.LiveRevisionPubCerts = func(revKey string) []string {
		liveMu.Lock()
		defer liveMu.Unlock()
		var out []string
		for pemStr := range liveSet {
			out = append(out, pemStr)
		}
		return out
	}

	for i := range 8 {
		if err := store.EnsureRevisionTrusted(context.Background(), "default/cap-rev", certs[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.EnsureRevisionTrusted(context.Background(), "default/cap-rev", certs[8]); err != nil {
		t.Fatal(err)
	}
	_, genAfter9 := store.Config().RouteRootAndID([]WeightedSplit{{Namespace: "default", Revision: "cap-rev", Handoff: true}})
	if !store.GenerationCoversPubCert(genAfter9, "default/cap-rev", certs[0]) {
		t.Fatal("adding 9th cert evicted certs[0] while a live Fiber was still using it")
	}
	if !store.GenerationCoversPubCert(genAfter9, "default/cap-rev", certs[8]) {
		t.Fatal("9th cert was not included in bundle after evicting inactive cert")
	}

	// Now mark ALL 8 currently bundled certs live and introduce certs[9]: instead
	// of evicting an active live Fiber's trust and thrashing reloads, the Revision
	// must fall back cleanly to the local proxy (RevisionRoots["default/cap-rev"] == "").
	liveMu.Lock()
	liveSet = map[string]bool{certs[0]: true, certs[2]: true, certs[3]: true, certs[4]: true, certs[5]: true, certs[6]: true, certs[7]: true, certs[8]: true}
	liveMu.Unlock()
	if err := store.EnsureRevisionTrusted(context.Background(), "default/cap-rev", certs[9]); err != nil {
		t.Fatal(err)
	}
	if got := store.Config().RevisionRoots["default/cap-rev"]; got != "" {
		t.Fatalf("expected RevisionRoots fallback to local proxy when all %d bundle slots are held by live Fibers, got %q", maxPerRevisionHandoffRoots, got)
	}

	// Drain from 9 distinct live Homes down to exact cap 8 (certs[2..9]):
	// NotifyRevisionSlotDrained must restore direct TLS in ONE reload covering
	// ALL 8 remaining live Homes!
	liveMu.Lock()
	liveSet = map[string]bool{certs[2]: true, certs[3]: true, certs[4]: true, certs[5]: true, certs[6]: true, certs[7]: true, certs[8]: true, certs[9]: true}
	liveMu.Unlock()
	store.NotifyRevisionSlotDrained("default/cap-rev")

	restoreDeadline := time.Now().Add(time.Second)
	for store.Config().RevisionRoots["default/cap-rev"] == "" {
		if time.Now().After(restoreDeadline) {
			t.Fatal("RevisionRoots did not restore after active Homes drained to bundle cap")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, restoredGen := store.Config().RouteRootAndID([]WeightedSplit{{Namespace: "default", Revision: "cap-rev", Handoff: true}})
	for idx := 2; idx <= 9; idx++ {
		if !store.GenerationCoversPubCert(restoredGen, "default/cap-rev", certs[idx]) {
			t.Fatalf("restored bundle after overflow omitted live Home certs[%d]", idx)
		}
	}
}

func TestDeferRevisionDirectTLSCoalescesReloadsAndRetriesAfterError(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	store, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.OnReload = func(context.Context) error { return nil }

	srvID, _ := newTestGrantServerIdentity(t, 141, "grant-coalesce")
	if err := store.EnsureRevisionTrusted(context.Background(), "default/coalesce-rev", string(srvID.CertPEM)); err != nil {
		t.Fatal(err)
	}

	// 1. Burst of 20 DeferRevisionDirectTLS calls while reload is slow must
	// coalesce into a single OnReload invocation instead of 20 serialized syncs.
	var reloadCalls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	store.OnReload = func(context.Context) error {
		reloadCalls.Add(1)
		once.Do(func() {
			close(entered)
			<-release
		})
		return nil
	}

	store.DeferRevisionDirectTLS("default/coalesce-rev")
	<-entered
	for range 19 {
		store.DeferRevisionDirectTLS("default/coalesce-rev")
	}
	close(release)

	hasConfirmedRoot := func() bool {
		store.mu.RLock()
		defer store.mu.RUnlock()
		return store.confirmedRevisionRoots["default/coalesce-rev"] != ""
	}
	isDemoteInflight := func() bool {
		store.mu.RLock()
		defer store.mu.RUnlock()
		return store.inflight["demote|default/coalesce-rev"]
	}

	deadline := time.Now().Add(time.Second)
	for hasConfirmedRoot() || isDemoteInflight() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for coalesced demotion confirmation")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := reloadCalls.Load(); got != 1 {
		t.Fatalf("20 concurrent DeferRevisionDirectTLS calls ran OnReload %d times, want 1", got)
	}

	// 2. If OnReload fails, a subsequent DeferRevisionDirectTLS call must still
	// retry and complete demotion once OnReload recovers.
	store.OnReload = func(context.Context) error { return nil }
	store.ObserveClonedHandoffFiber("default/coalesce-rev", string(srvID.CertPEM), &pair1)
	repromDeadline := time.Now().Add(time.Second)
	for !store.IsRevisionTrustedConfirmed("default/coalesce-rev", string(srvID.CertPEM)) {
		if time.Now().After(repromDeadline) {
			t.Fatal("timed out re-promoting before error retry check")
		}
		time.Sleep(5 * time.Millisecond)
	}

	var failNext atomic.Bool
	failNext.Store(true)
	var retryCalls atomic.Int32
	failedDone := make(chan struct{})
	store.OnReload = func(context.Context) error {
		retryCalls.Add(1)
		if failNext.CompareAndSwap(true, false) {
			defer close(failedDone)
			return errors.New("simulated reload failure")
		}
		return nil
	}
	store.DeferRevisionDirectTLS("default/coalesce-rev")
	<-failedDone
	waitClear := time.Now().Add(time.Second)
	for isDemoteInflight() {
		if time.Now().After(waitClear) {
			t.Fatal("failed demotion worker did not clear inflight marker")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !hasConfirmedRoot() {
		t.Fatal("failed OnReload prematurely cleared confirmedRevisionRoots")
	}

	// Retry after transient failure must run OnReload again and confirm demotion!
	store.DeferRevisionDirectTLS("default/coalesce-rev")
	retryDeadline := time.Now().Add(time.Second)
	for retryCalls.Load() < 2 || hasConfirmedRoot() {
		if time.Now().After(retryDeadline) {
			t.Fatalf("DeferRevisionDirectTLS did not retry and confirm demotion after failure (retryCalls=%d, hasConfirmed=%v)", retryCalls.Load(), hasConfirmedRoot())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRetiringMaxOneSlotWakesQueuedWaiterWhenSeatFreesAndEvictsOnFinalDrain(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, _, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	_, _, pair2 := generateTestClientKeyPair(t, priv, "fiber-router", 2)
	srvID, srvPin := newTestGrantServerIdentity(t, 142, "grant-retire-waiter")

	fc := &handoffFakeFiberClient{
		endpoint:         "10.244.10.1:8485",
		serverPubCertPEM: string(srvID.CertPEM),
		serverPin:        srvPin,
		callerCert:       &pair1,
	}
	routesDir := t.TempDir()
	cc := int64(2)
	target := 2.0
	rev := fiberdintegration.RevisionRoute{
		Kind:                 "revision",
		Namespace:            "default",
		Revision:             "retire-waiter",
		Execution:            project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "5m"},
		ContainerConcurrency: &cc,
		TargetConcurrency:    &target,
		Handoff:              true,
		Timeout:              "30s",
		Routed:               true,
	}
	raw, _ := json.Marshal(rev)
	_ = os.WriteFile(filepath.Join(routesDir, "rev.json"), raw, 0o644)
	router, err := fiberdintegration.NewRouter(&maxOneHandoffResolver{client: fc}, routesDir)
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	router.AcquireTimeout = 250 * time.Millisecond
	router.CacheReuseEndpoints = true

	// Seat 1 (long-lived stream) + triggerLease mark the MaxFibers=1 slot retiring.
	seat1, f1 := router.BeginAcquisition(context.Background(), "default", "retire-waiter", http.MethodGet, "/s1")
	if f1 != nil {
		t.Fatalf("seat1: %+v", f1)
	}
	defer seat1.Finish(http.StatusOK, fiberdintegration.LeaseOK)
	initialRK := seat1.RoutingKey

	trigger, fTrig := router.BeginUpgradeAcquisition(context.Background(), "default", "retire-waiter", http.MethodGet, "/trig")
	if fTrig != nil {
		t.Fatalf("trigger: %+v", fTrig)
	}
	if trigger.EvictForRotation() {
		t.Fatal("EvictForRotation unexpectedly evicted busy slot")
	}

	// Occupy seat 2 on the retiring slot so concurrency=2 is full, then queue a 3rd waiter.
	seat2, f2 := router.BeginAcquisition(context.Background(), "default", "retire-waiter", http.MethodGet, "/s2")
	if f2 != nil {
		t.Fatalf("seat2: %+v", f2)
	}

	waiterRes := make(chan struct {
		lease *fiberdintegration.Lease
		fail  *fiberdintegration.AcquireFailure
	}, 1)
	go func() {
		l, af := router.BeginAcquisition(context.Background(), "default", "retire-waiter", http.MethodGet, "/waiter")
		waiterRes <- struct {
			lease *fiberdintegration.Lease
			fail  *fiberdintegration.AcquireFailure
		}{l, af}
	}()
	// Give waiter goroutine a moment to enqueue in pool.waiters while both seats are occupied.
	time.Sleep(25 * time.Millisecond)

	// Finish seat 2 while seat 1 stays active: queued waiter MUST inherit the freed seat
	// instead of sleeping until AcquireTimeout!
	seat2.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	gotWaiter := <-waiterRes
	if gotWaiter.fail != nil {
		t.Fatalf("queued waiter timed out instead of inheriting freed seat on retiring slot: %+v", gotWaiter.fail)
	}
	gotWaiter.lease.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	// Now finish the final active stream (seat 1); the retiring slot MUST evict so the
	// next request clones a fresh v2 Fiber!
	fc.mu.Lock()
	fc.callerCert = &pair2
	fc.mu.Unlock()
	seat1.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	freshLease, fFresh := router.BeginAcquisition(context.Background(), "default", "retire-waiter", http.MethodGet, "/fresh")
	if fFresh != nil {
		t.Fatalf("freshLease: %+v", fFresh)
	}
	defer freshLease.Finish(http.StatusOK, fiberdintegration.LeaseOK)
	if freshLease.RoutingKey == initialRK {
		t.Fatalf("slot was not evicted on final seat drain: still got %q", freshLease.RoutingKey)
	}
}

func TestControllerSyncInvalidatesHandoffTLSOnRevisionUIDChange(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	cert1, key1, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
	srcCert := filepath.Join(certDir, "tls.crt")
	srcKey := filepath.Join(certDir, "tls.key")
	_ = os.WriteFile(srcCert, cert1, 0o600)
	_ = os.WriteFile(srcKey, key1, 0o600)

	tlsStore, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tlsStore.Close() })

	srvV1, pinV1 := newTestGrantServerIdentity(t, 151, "grant-uid-v1")
	srvV2, pinV2 := newTestGrantServerIdentity(t, 152, "grant-uid-v2")

	fc := &handoffFakeFiberClient{
		endpoint:         "10.244.11.1:8485",
		serverPubCertPEM: string(srvV1.CertPEM),
		serverPin:        pinV1,
		callerCert:       &pair1,
	}
	router, err := fiberdintegration.NewRouter(&handoffFakeResolver{client: fc}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	tlsStore.AttachRouter(router)

	makeRev := func(uid string) *servingv1.Revision {
		r := &servingv1.Revision{
			TypeMeta: metav1.TypeMeta{APIVersion: "serving.knative.dev/v1", Kind: "Revision"},
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default",
				Name:      "app-uid-recreate",
				UID:       types.UID(uid),
				Annotations: map[string]string{
					"lampyr.dev/fiberd-template":       "sha256:1111111111111111111111111111111111111111111111111111111111111111",
					"lampyr.dev/execution-mode":        "reuse",
					"serving.knative.dev/routingState": "active",
				},
				Labels: map[string]string{
					"serving.knative.dev/routingState": "active",
				},
			},
		}
		r.Status.InitializeConditions()
		r.Status.MarkResourcesAvailableTrue()
		r.Status.MarkContainerHealthyTrue()
		r.Status.MarkActiveTrue()
		return r
	}

	scheme := runtime.NewScheme()
	_ = servingv1.AddToScheme(scheme)
	_ = netv1alpha1.AddToScheme(scheme)

	grant := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fiberd.io/v1alpha1",
			"kind":       "CapacityGrant",
			"metadata":   map[string]any{"namespace": "default", "name": "app-uid-recreate"},
			"spec":       map[string]any{"endpointMode": "handoff"},
		},
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		kingressGVR:      "IngressList",
		revisionGVR:      "RevisionList",
		secretGVR:        "SecretList",
		serviceGVR:       "ServiceList",
		configMapGVR:     "ConfigMapList",
		capacityGrantGVR: "CapacityGrantList",
	}, makeRev("uid-v1"), grant)

	probeLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probeLis.Close()
	go func() {
		_ = (&http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})}).Serve(probeLis)
	}()

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	ctrl := &Controller{
		API:                dyn,
		Router:             router,
		Table:              NewTable(),
		SyncRevisions:      true,
		ConfigPath:         cfgPath,
		CertsDir:           filepath.Join(certDir, "certs"),
		HandoffTLS:         tlsStore,
		HandoffDNSEnabled:  true,
		GenerationProbeURL: "http://" + probeLis.Addr().String(),
	}
	tlsStore.OnReload = ctrl.ReloadHandoffTLS
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	// 1. Clone under uid-v1 -> promotes srvV1.CertPEM onto default/app-uid-recreate.
	l1, f1 := router.BeginAcquisition(context.Background(), "default", "app-uid-recreate", http.MethodGet, "/v1")
	if f1 != nil {
		t.Fatalf("uid-v1 BeginAcquisition: %+v", f1)
	}
	l1.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	waitV1 := time.Now().Add(time.Second)
	for !tlsStore.IsRevisionTrustedConfirmed("default/app-uid-recreate", string(srvV1.CertPEM)) {
		if time.Now().After(waitV1) {
			t.Fatal("timed out waiting for uid-v1 certificate confirmation")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 2. Recreate default/app-uid-recreate in place with new UID "uid-v2" without
	// an intermediate Sync observing deletion!
	if err := dyn.Tracker().Delete(revisionGVR, "default", "app-uid-recreate"); err != nil {
		t.Fatal(err)
	}
	if err := dyn.Tracker().Add(makeRev("uid-v2")); err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}

	if gotRoot := tlsStore.Config().RevisionRoots["default/app-uid-recreate"]; gotRoot != "" {
		t.Fatalf("Sync after Revision UID change kept previous UID's RevisionRoot %q", gotRoot)
	}

	// Late certificate observations or trust ensures from superseded uid-v1 MUST be rejected!
	tlsStore.ObserveClonedHandoffFiberWithUID("default/app-uid-recreate", "uid-v1", string(srvV1.CertPEM), &pair1)
	if err := tlsStore.EnsureRevisionUIDTrusted(context.Background(), "default/app-uid-recreate", "uid-v1", string(srvV1.CertPEM)); err == nil {
		t.Fatal("expected EnsureRevisionUIDTrusted to reject superseded uid-v1")
	}
	if gotRoot := tlsStore.Config().RevisionRoots["default/app-uid-recreate"]; gotRoot != "" {
		t.Fatalf("superseded uid-v1 observation restored stale RevisionRoot %q", gotRoot)
	}

	// 3. Clone under uid-v2 with srvV2: srvV2 must be trusted and srvV1 must NOT remain trusted!
	fc.mu.Lock()
	fc.serverPubCertPEM = string(srvV2.CertPEM)
	fc.serverPin = pinV2
	fc.mu.Unlock()

	l2, f2 := router.BeginAcquisition(context.Background(), "default", "app-uid-recreate", http.MethodGet, "/v2")
	if f2 != nil {
		t.Fatalf("uid-v2 BeginAcquisition: %+v", f2)
	}
	l2.Finish(http.StatusOK, fiberdintegration.LeaseOK)

	waitV2 := time.Now().Add(time.Second)
	for !tlsStore.IsRevisionTrustedConfirmed("default/app-uid-recreate", string(srvV2.CertPEM)) {
		if time.Now().After(waitV2) {
			t.Fatal("timed out waiting for uid-v2 certificate confirmation")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, genV2 := tlsStore.Config().RouteRootAndID([]WeightedSplit{{Namespace: "default", Revision: "app-uid-recreate", Handoff: true}})
	if tlsStore.GenerationCoversPubCert(genV2, "default/app-uid-recreate", string(srvV1.CertPEM)) {
		t.Fatal("recreated Revision uid-v2 still trusts deleted uid-v1's server certificate")
	}

	// 4. Verify NotifyRevisionSlotDrained racing with a UID switch to uid-v3
	// cannot write uid-v2's pending cert into uid-v3, AND temporarily dropping
	// uid-v3 from activeUIDs and returning with the SAME uid-v3 works cleanly.
	tlsStore.mu.Lock()
	tlsStore.deferredRotations["default/app-uid-recreate"] = append([]byte(nil), pair1.Certificate[0]...)
	tlsStore.deferredPendingCert["default/app-uid-recreate"] = string(srvV2.CertPEM)
	origHas := tlsStore.HasUnrotatedSlots
	var switchedOnce sync.Once
	tlsStore.HasUnrotatedSlots = func(rk string, leaf []byte) bool {
		switchedOnce.Do(func() {
			tlsStore.BindRevisionUID("default/app-uid-recreate", "uid-v3")
		})
		return false
	}
	tlsStore.mu.Unlock()

	tlsStore.NotifyRevisionSlotDrained("default/app-uid-recreate")
	time.Sleep(40 * time.Millisecond)
	tlsStore.mu.Lock()
	tlsStore.HasUnrotatedSlots = origHas
	tlsStore.mu.Unlock()
	if got := tlsStore.Config().RevisionRoots["default/app-uid-recreate"]; got != "" {
		t.Fatalf("NotifyRevisionSlotDrained leaked uid-v2 certificate into uid-v3: %q", got)
	}

	// Temporarily drop default/app-uid-recreate and re-retain the SAME uid-v3.
	tlsStore.RetainRevisionUIDs(map[string]string{})
	tlsStore.RetainRevisionUIDs(map[string]string{"default/app-uid-recreate": "uid-v3"})
	if !tlsStore.MatchesRevisionUID("default/app-uid-recreate", "uid-v3") {
		t.Fatal("same Revision UID returning after temporary validation drop stayed retired")
	}
}

func TestHandoffTLSNearExpiryColdMismatchAndOverflowInflightRestore(t *testing.T) {
	t.Run("near_expiry_refreshes_disk_cert_without_reconcile", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		certDir := t.TempDir()
		// Issue initial client cert expiring in 2 minutes (< confirmedCertExpiryMargin = 10m).
		shortTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "fiber-router"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(2 * time.Minute),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		shortDER, err := x509.CreateCertificate(rand.Reader, shortTmpl, shortTmpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		keyPKCS8, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		srcCert := filepath.Join(certDir, "tls.crt")
		srcKey := filepath.Join(certDir, "tls.key")
		_ = os.WriteFile(srcCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: shortDER}), 0o600)
		_ = os.WriteFile(srcKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyPKCS8}), 0o600)

		store, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		// Simulate Controller.Sync / OnReload failing continuously until flipped!
		var reloadShouldFail atomic.Bool
		reloadShouldFail.Store(true)
		store.OnReload = func(context.Context) error {
			if reloadShouldFail.Load() {
				return errors.New("simulated ingress list failure")
			}
			return nil
		}

		// Cert-manager writes a renewed 24h leaf onto disk while reconciliation is failing.
		renewedCert, renewedKey, renewedPair := generateTestClientKeyPair(t, priv, "fiber-router", 2)
		_ = os.WriteFile(srcCert, renewedCert, 0o600)
		_ = os.WriteFile(srcKey, renewedKey, 0o600)

		got, err := store.ConfirmedClientCertificate()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Certificate[0], renewedPair.Certificate[0]) {
			t.Fatal("ConfirmedClientCertificate returned near-expiry initial cert instead of refreshing renewed cert from disk")
		}

		// Also verify that Reuse Clones using that renewed near-expiry fallback
		// leaf are NOT treated as stale/retired while OnReload is still failing!
		srvNear, pinNear := newTestGrantServerIdentity(t, 160, "grant-near-expiry")
		fcNear := &handoffFakeFiberClient{
			endpoint:         "10.244.12.9:8485",
			serverPubCertPEM: string(srvNear.CertPEM),
			serverPin:        pinNear,
			callerCert:       &renewedPair,
		}
		routesDir := t.TempDir()
		rev := fiberdintegration.RevisionRoute{
			Kind:      "revision",
			Namespace: "default",
			Revision:  "near-reuse",
			UID:       "uid-near-1",
			Execution: project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "5m"},
			Handoff:   true,
			Timeout:   "30s",
			Routed:    true,
		}
		raw, _ := json.Marshal(rev)
		_ = os.WriteFile(filepath.Join(routesDir, "rev.json"), raw, 0o644)
		routerNear, err := fiberdintegration.NewRouter(&maxOneHandoffResolver{client: fcNear}, routesDir)
		if err != nil {
			t.Fatal(err)
		}
		defer routerNear.Close()
		routerNear.CacheReuseEndpoints = true
		store.AttachRouter(routerNear)

		ln1, fn1 := routerNear.BeginAcquisition(context.Background(), "default", "near-reuse", http.MethodGet, "/1")
		if fn1 != nil {
			t.Fatalf("ln1: %+v", fn1)
		}
		firstRK := ln1.RoutingKey
		ln1.Finish(http.StatusOK, fiberdintegration.LeaseOK)

		ln2, fn2 := routerNear.BeginAcquisition(context.Background(), "default", "near-reuse", http.MethodGet, "/2")
		if fn2 != nil {
			t.Fatalf("ln2: %+v", fn2)
		}
		secondRK := ln2.RoutingKey
		ln2.Finish(http.StatusOK, fiberdintegration.LeaseOK)
		if secondRK != firstRK {
			t.Fatalf("near-expiry fallback leaf retired healthy reuse slot (%q -> %q)", firstRK, secondRK)
		}

		// Once client-certificate synchronization recovers without any new Clone,
		// the retained UID-bound observation MUST promote default/near-reuse!
		reloadShouldFail.Store(false)
		if err := store.SyncClientCert(context.Background()); err != nil {
			t.Fatal(err)
		}
		promDeadline := time.Now().Add(time.Second)
		for !store.IsRevisionTrustedConfirmed("default/near-reuse", string(srvNear.CertPEM)) {
			if time.Now().After(promDeadline) {
				t.Fatal("near-reuse stayed unpromoted on loopback after renewed client leaf confirmed")
			}
			time.Sleep(5 * time.Millisecond)
		}
	})

	t.Run("cold_reuse_clone_with_stale_leaf_retires_slot_without_prior_deferral", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		certDir := t.TempDir()
		_, _, pair1 := generateTestClientKeyPair(t, priv, "fiber-router", 1)
		cert2, key2, pair2 := generateTestClientKeyPair(t, priv, "fiber-router", 2)
		srcCert := filepath.Join(certDir, "tls.crt")
		srcKey := filepath.Join(certDir, "tls.key")
		_ = os.WriteFile(srcCert, cert2, 0o600)
		_ = os.WriteFile(srcKey, key2, 0o600)

		store, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		store.OnReload = func(context.Context) error { return nil }

		srvID, srvPin := newTestGrantServerIdentity(t, 161, "grant-cold-stale")
		// Simulate first Clone on a cold reuse Revision completing with stale leaf pair1
		// after pair2 is already confirmed in store (no prior deferral exists!).
		fc := &handoffFakeFiberClient{
			endpoint:         "10.244.12.1:8485",
			serverPubCertPEM: string(srvID.CertPEM),
			serverPin:        srvPin,
			callerCert:       &pair1,
		}
		routesDir := t.TempDir()
		rev := fiberdintegration.RevisionRoute{
			Kind:      "revision",
			Namespace: "default",
			Revision:  "cold-stale",
			UID:       "uid-cold-1",
			Execution: project.ExecutionPolicy{Mode: project.ExecutionReuse, IdleTimeout: "5m"},
			Handoff:   true,
			Timeout:   "30s",
			Routed:    true,
		}
		raw, _ := json.Marshal(rev)
		_ = os.WriteFile(filepath.Join(routesDir, "rev.json"), raw, 0o644)
		router, err := fiberdintegration.NewRouter(&maxOneHandoffResolver{client: fc}, routesDir)
		if err != nil {
			t.Fatal(err)
		}
		defer router.Close()
		router.CacheReuseEndpoints = true
		store.AttachRouter(router)

		l1, f1 := router.BeginAcquisition(context.Background(), "default", "cold-stale", http.MethodGet, "/cold1")
		if f1 != nil {
			t.Fatalf("l1: %+v", f1)
		}
		l1.Finish(http.StatusOK, fiberdintegration.LeaseOK)

		// Subsequent local-proxy BeginAcquisition (with fc now returning pair2) MUST
		// find the stale pair1 slot retired, clone a fresh pair2 Fiber, and promote!
		fc.mu.Lock()
		fc.callerCert = &pair2
		fc.mu.Unlock()
		l2, f2 := router.BeginAcquisition(context.Background(), "default", "cold-stale", http.MethodGet, "/cold2")
		if f2 != nil {
			t.Fatalf("l2: %+v", f2)
		}
		l2.Finish(http.StatusOK, fiberdintegration.LeaseOK)

		deadline := time.Now().Add(time.Second)
		for !store.IsRevisionTrustedConfirmed("default/cold-stale", string(srvID.CertPEM)) {
			if time.Now().After(deadline) {
				t.Fatal("cold reuse Revision stayed stuck on local proxy with unretired stale-leaf slot")
			}
			time.Sleep(5 * time.Millisecond)
		}
	})

	t.Run("overflow_drain_during_inflight_demote_reload_retries_restore", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		certDir := t.TempDir()
		cert1, key1, _ := generateTestClientKeyPair(t, priv, "fiber-router", 1)
		srcCert := filepath.Join(certDir, "tls.crt")
		srcKey := filepath.Join(certDir, "tls.key")
		_ = os.WriteFile(srcCert, cert1, 0o600)
		_ = os.WriteFile(srcKey, key1, 0o600)

		store, err := NewHandoffTLSStore(filepath.Join(certDir, "handoff-tls"), srcCert, srcKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })

		var certs [9]string
		for i := range certs {
			id, _ := newTestGrantServerIdentity(t, byte(170+i), fmt.Sprintf("grant-ovf-race-%d", i))
			certs[i] = string(id.CertPEM)
		}

		var liveMu sync.Mutex
		liveSet := make(map[string]bool)
		store.LiveRevisionPubCerts = func(string) []string {
			liveMu.Lock()
			defer liveMu.Unlock()
			var out []string
			for c := range liveSet {
				out = append(out, c)
			}
			return out
		}
		store.OnReload = func(context.Context) error { return nil }

		// Seed 8 live Homes first so Revision is promoted on direct TLS.
		for i := range 8 {
			liveMu.Lock()
			liveSet[certs[i]] = true
			liveMu.Unlock()
			if err := store.EnsureRevisionUIDTrusted(context.Background(), "default/ovf-race", "uid-ovf-1", certs[i]); err != nil {
				t.Fatal(err)
			}
		}

		// Block the 9th-Home overflow demotion reload inside OnReload while
		// TriggerEnsureRevisionUIDTrustedAsync still holds `inflight[flightKey]`!
		ovfEntered := make(chan struct{})
		releaseOvf := make(chan struct{})
		var blockOnce sync.Once
		store.OnReload = func(context.Context) error {
			blockOnce.Do(func() {
				close(ovfEntered)
				<-releaseOvf
			})
			return nil
		}

		liveMu.Lock()
		liveSet[certs[8]] = true
		liveMu.Unlock()
		store.TriggerEnsureRevisionUIDTrustedAsync("default/ovf-race", "uid-ovf-1", certs[8])
		<-ovfEntered

		// While the overflow worker STILL holds `inflight` for certs[8], drain 2 Homes
		// (9 -> 7, keeping certs[8] live) and fire NotifyRevisionSlotDrained!
		liveMu.Lock()
		delete(liveSet, certs[0])
		delete(liveSet, certs[1])
		liveMu.Unlock()
		store.NotifyRevisionSlotDrained("default/ovf-race")

		// Release the overflow demotion reload; pending restoration MUST retry after
		// the active worker finishes rather than leaving default/ovf-race unpromoted!
		close(releaseOvf)

		deadline := time.Now().Add(time.Second)
		for !store.IsRevisionTrustedConfirmed("default/ovf-race", certs[8]) ||
			store.Config().RevisionRoots["default/ovf-race"] == "" {
			if time.Now().After(deadline) {
				t.Fatalf("overflow drain during inflight worker failed to restore direct TLS (RevisionRoots=%+v)", store.Config().RevisionRoots)
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}
