// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Azure/fiberd/pkg/handoff"
)

const (
	maxRetainedHandoffRoots = 512
	maxParsedCertCache      = 2048
	maxBridgeTickets        = 1024
	minBridgeTicketHold     = 30 * time.Second
	trustConfirmGrace       = 500 * time.Millisecond
)

type parsedCertEntry struct {
	canonical string
	hash      string
}

type handoffBridgeTicket struct {
	endpointHostPort string
	routingKey       string
	serverKeySHA256  string
	callerCert       *tls.Certificate
	expiresAt        time.Time
}

// HandoffBridgeDialFunc dials a verified HANDOFF Fiber over TLS 1.3 mTLS.
type HandoffBridgeDialFunc func(
	ctx context.Context,
	endpointHostPort, routingKey, serverKeySHA256 string,
	callerCert *tls.Certificate,
) (net.Conn, error)

// HandoffTLSConfig names the client mTLS keypair and server root bundle files
// rendered onto agentgateway's `backendTLS` policy for HANDOFF routes.
type HandoffTLSConfig struct {
	CertFile   string
	KeyFile    string
	RootFile   string
	DNSEnabled bool
}

// ID returns the compact content-addressed identifier (`<certBase>|<rootBase>`)
// embedded in a route's `lampyr.route` metadataContext so ExtProcServer can
// verify the exact backendTLS bundle compiled into the matched route.
func (c HandoffTLSConfig) ID() string {
	if c.CertFile == "" || c.RootFile == "" {
		return ""
	}
	return filepath.Base(c.CertFile) + "|" + filepath.Base(c.RootFile)
}

// HandoffTLSStore materializes the gateway's client mTLS keypair (`0600`) and
// active grant `*.fiberd` server certificates into content-addressed files in a
// directory shared with agentgateway, invoking OnReload when a newly discovered
// server certificate or rotated client leaf must be loaded before upstream dial.
type HandoffTLSStore struct {
	dir        string
	srcCert    string
	srcKey     string
	anchorPEM  string
	bridgeCert tls.Certificate
	bgCtx      context.Context
	bgCancel   context.CancelFunc
	OnReload   func(context.Context) error

	mu               sync.RWMutex
	reloadMu         sync.Mutex
	closed           bool
	clientSyncFlight bool
	certPath         string
	keyPath          string
	rootPath         string
	confirmedCert    string
	confirmedKey     string
	confirmedRoot    string
	clientLeafDER    []byte
	confirmedLeafDER []byte
	confirmedLeafAt  time.Time
	order            []string                   // LRU hash order (oldest -> most recent)
	pems             map[string]string          // content hash -> trimmed PEM
	confirmedAt      map[string]time.Time       // content hash -> time confirmed in agentgateway
	rootBundles      map[string]map[string]bool // root file basename -> included cert hashes
	certLeaves       map[string][]byte          // cert file basename -> client leaf DER
	inflight         map[string]bool            // content hash -> async EnsureTrusted running
	pemCache         map[string]parsedCertEntry // raw PEM -> parsed canonical + hash

	bridgeMu    sync.Mutex
	bridgeLis   net.Listener
	bridgeHost  string
	bridgePort  string
	bridgeDial  HandoffBridgeDialFunc
	tickets     map[string]handoffBridgeTicket
	BridgeConns atomic.Int64
	bgWG        sync.WaitGroup
}

// NewHandoffTLSStore initializes `dir` with content-addressed client keypair
// (`0600`) and server roots bundle files from `srcCertFile` and `srcKeyFile`.
func NewHandoffTLSStore(dir, srcCertFile, srcKeyFile string) (*HandoffTLSStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("handoff TLS directory is required")
	}
	anchorPEM, bridgeCert, err := generateBridgeIdentity()
	if err != nil {
		return nil, err
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	s := &HandoffTLSStore{
		dir:         dir,
		srcCert:     srcCertFile,
		srcKey:      srcKeyFile,
		anchorPEM:   anchorPEM,
		bridgeCert:  bridgeCert,
		bgCtx:       bgCtx,
		bgCancel:    bgCancel,
		pems:        make(map[string]string),
		confirmedAt: make(map[string]time.Time),
		rootBundles: make(map[string]map[string]bool),
		certLeaves:  make(map[string][]byte),
		inflight:    make(map[string]bool),
		pemCache:    make(map[string]parsedCertEntry),
		tickets:     make(map[string]handoffBridgeTicket),
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		bgCancel()
		return nil, fmt.Errorf("create handoff TLS dir: %w", err)
	}
	if _, err := s.refreshClientPairLocked(); err != nil {
		bgCancel()
		return nil, err
	}
	if err := s.writeRootsBundleLocked(); err != nil {
		bgCancel()
		return nil, err
	}
	s.confirmedCert = s.certPath
	s.confirmedKey = s.keyPath
	s.confirmedRoot = s.rootPath
	s.confirmedLeafDER = append([]byte(nil), s.clientLeafDER...)
	s.confirmedLeafAt = time.Now().Add(-time.Hour)
	return s, nil
}

// Config returns the current content-addressed file paths to pass to
// ConfigOptions.Handoff.
func (s *HandoffTLSStore) Config() HandoffTLSConfig {
	if s == nil {
		return HandoffTLSConfig{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return HandoffTLSConfig{
		CertFile: s.certPath,
		KeyFile:  s.keyPath,
		RootFile: s.rootPath,
	}
}

// RefreshForSync refreshes the materialized client certificate from disk during
// Controller.Sync without invoking OnReload (avoiding lock recursion) and
// returns the active HandoffTLSConfig.
func (s *HandoffTLSStore) RefreshForSync() (HandoffTLSConfig, error) {
	if s == nil {
		return HandoffTLSConfig{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.refreshClientPairLocked()
	cfg := HandoffTLSConfig{
		CertFile: s.certPath,
		KeyFile:  s.keyPath,
		RootFile: s.rootPath,
	}
	return cfg, err
}

// MarkGenerationConfirmed records `cfg` as active in agentgateway and atomically
// prunes retired content-addressed files from `dir` under `s.mu` so concurrent
// EnsureTrusted/RefreshForSync writes are never removed.
func (s *HandoffTLSStore) MarkGenerationConfirmed(cfg HandoffTLSConfig) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.CertFile != "" {
		prevCert := s.confirmedCert
		s.confirmedCert = cfg.CertFile
		if cfg.CertFile == s.certPath && !bytes.Equal(s.confirmedLeafDER, s.clientLeafDER) {
			s.confirmedLeafDER = append([]byte(nil), s.clientLeafDER...)
			if prevCert == "" {
				s.confirmedLeafAt = time.Now().Add(-time.Hour)
			} else {
				s.confirmedLeafAt = time.Now()
			}
		}
	}
	if cfg.KeyFile != "" {
		s.confirmedKey = cfg.KeyFile
	}
	if cfg.RootFile != "" {
		s.confirmedRoot = cfg.RootFile
	}
	keep := map[string]bool{
		filepath.Base(s.certPath):      true,
		filepath.Base(s.keyPath):       true,
		filepath.Base(s.rootPath):      true,
		filepath.Base(s.confirmedCert): true,
		filepath.Base(s.confirmedKey):  true,
		filepath.Base(s.confirmedRoot): true,
	}
	for rb := range s.rootBundles {
		if !keep[rb] {
			delete(s.rootBundles, rb)
		}
	}
	for cb := range s.certLeaves {
		if !keep[cb] {
			delete(s.certLeaves, cb)
		}
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if !keep[entry.Name()] {
			_ = os.Remove(filepath.Join(s.dir, entry.Name()))
		}
	}
}

// ClientLeafDER returns a copy of the leaf DER currently materialized on disk.
func (s *HandoffTLSStore) ClientLeafDER() []byte {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]byte(nil), s.clientLeafDER...)
}

// MatchesDiskClientLeaf reports whether `callerCert` matches the client leaf
// currently materialized on disk without allocating.
func (s *HandoffTLSStore) MatchesDiskClientLeaf(callerCert *tls.Certificate) bool {
	if s == nil || callerCert == nil || len(callerCert.Certificate) == 0 {
		return true
	}
	s.mu.RLock()
	match := bytes.Equal(callerCert.Certificate[0], s.clientLeafDER)
	s.mu.RUnlock()
	return match
}

// IsCallerCertConfirmedAt reports whether `callerCert` matches both the client
// leaf on disk and the leaf confirmed active in agentgateway before `reqArrived`
// (including grace), forcing the TLS bridge during any rotation overlap window.
func (s *HandoffTLSStore) IsCallerCertConfirmedAt(callerCert *tls.Certificate, reqArrived time.Time) bool {
	if s == nil || callerCert == nil || len(callerCert.Certificate) == 0 {
		return true
	}
	s.mu.RLock()
	match := bytes.Equal(callerCert.Certificate[0], s.confirmedLeafDER) &&
		bytes.Equal(s.confirmedLeafDER, s.clientLeafDER) &&
		!reqArrived.Before(s.confirmedLeafAt.Add(trustConfirmGrace))
	s.mu.RUnlock()
	return match
}

// TriggerSyncClientCertAsync starts a singleflight background SyncClientCert
// reload so rotation never blocks in-flight requests.
func (s *HandoffTLSStore) TriggerSyncClientCertAsync() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed || s.clientSyncFlight || s.bgCtx.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.clientSyncFlight = true
	s.bgWG.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.bgWG.Done()
		defer func() {
			s.mu.Lock()
			s.clientSyncFlight = false
			s.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(s.bgCtx, 15*time.Second)
		defer cancel()
		_ = s.SyncClientCert(ctx)
	}()
}

// SyncClientCert copies `srcCert` and `srcKey` into `dir` if they changed on
// disk, invoking OnReload when the leaf certificate rotated or has not yet been
// confirmed in agentgateway.
func (s *HandoffTLSStore) SyncClientCert(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	s.mu.Lock()
	changed, err := s.refreshClientPairLocked()
	needsConfirm := changed || s.confirmedCert != s.certPath || !bytes.Equal(s.confirmedLeafDER, s.clientLeafDER)
	cfg := HandoffTLSConfig{CertFile: s.certPath, KeyFile: s.keyPath, RootFile: s.rootPath}
	onReload := s.OnReload
	s.mu.Unlock()
	if err != nil || !needsConfirm {
		return err
	}
	if onReload != nil {
		if err := onReload(ctx); err != nil {
			return err
		}
	}
	s.MarkGenerationConfirmed(cfg)
	return nil
}

func (s *HandoffTLSStore) resolveCertEntry(serverCertPEM string) (parsedCertEntry, error) {
	s.mu.RLock()
	cached, ok := s.pemCache[serverCertPEM]
	s.mu.RUnlock()
	if ok {
		return cached, nil
	}
	canonical, hash, err := normalizeCertPEM(serverCertPEM)
	if err != nil {
		return parsedCertEntry{}, err
	}
	entry := parsedCertEntry{canonical: canonical, hash: hash}
	s.mu.Lock()
	if len(s.pemCache) >= maxParsedCertCache {
		clear(s.pemCache)
	}
	s.pemCache[serverCertPEM] = entry
	s.mu.Unlock()
	return entry, nil
}

// GenerationCoversRoot reports whether the backendTLS bundle compiled into a
// matched route (`matchedTLSGen` = `<certBase>|<rootBase>`, or empty in direct
// unit tests) contains `serverCertPEM`.
func (s *HandoffTLSStore) GenerationCoversRoot(matchedTLSGen, serverCertPEM string) bool {
	if s == nil || serverCertPEM == "" {
		return true
	}
	entry, err := s.resolveCertEntry(serverCertPEM)
	if err != nil {
		return false
	}
	if matchedTLSGen != "" {
		_, rootBase, ok := strings.Cut(matchedTLSGen, "|")
		if !ok || rootBase == "" {
			return false
		}
		s.mu.RLock()
		covered := s.rootBundles[rootBase][entry.hash]
		s.mu.RUnlock()
		return covered
	}
	s.mu.RLock()
	_, ok := s.confirmedAt[entry.hash]
	s.mu.RUnlock()
	return ok
}

// GenerationCoversCallerCert reports whether the client leaf compiled into a
// matched route (`matchedTLSGen` = `<certBase>|<rootBase>`, or empty in direct
// unit tests) matches `callerCert`.
func (s *HandoffTLSStore) GenerationCoversCallerCert(matchedTLSGen string, callerCert *tls.Certificate) bool {
	if s == nil || callerCert == nil || len(callerCert.Certificate) == 0 {
		return true
	}
	if matchedTLSGen != "" {
		certBase, _, ok := strings.Cut(matchedTLSGen, "|")
		if !ok || certBase == "" {
			return false
		}
		s.mu.RLock()
		leafDER, exists := s.certLeaves[certBase]
		match := exists && bytes.Equal(callerCert.Certificate[0], leafDER)
		s.mu.RUnlock()
		return match
	}
	s.mu.RLock()
	match := bytes.Equal(callerCert.Certificate[0], s.confirmedLeafDER) &&
		bytes.Equal(s.confirmedLeafDER, s.clientLeafDER)
	s.mu.RUnlock()
	return match
}

// IsTrustedConfirmed reports whether `serverCertPEM` is confirmed in
// agentgateway's active backendTLS root bundle.
func (s *HandoffTLSStore) IsTrustedConfirmed(serverCertPEM string) bool {
	if s == nil {
		return true
	}
	entry, err := s.resolveCertEntry(serverCertPEM)
	if err != nil {
		return false
	}
	s.mu.RLock()
	_, ok := s.confirmedAt[entry.hash]
	s.mu.RUnlock()
	return ok
}

// IsTrustedConfirmedAt reports whether `serverCertPEM` was confirmed in
// agentgateway strictly before `reqArrived` (accounting for route-match grace),
// guaranteeing `reqArrived`'s matched route already holds `serverCertPEM`.
func (s *HandoffTLSStore) IsTrustedConfirmedAt(serverCertPEM string, reqArrived time.Time) bool {
	if s == nil {
		return true
	}
	entry, err := s.resolveCertEntry(serverCertPEM)
	if err != nil {
		return false
	}
	s.mu.RLock()
	at, ok := s.confirmedAt[entry.hash]
	s.mu.RUnlock()
	return ok && !reqArrived.Before(at.Add(trustConfirmGrace))
}

// TriggerEnsureTrustedAsync starts a singleflight background EnsureTrusted
// reload for `serverCertPEM` so cold requests on a newly discovered Home Pod
// can complete immediately via the bootstrap TLS bridge while agentgateway
// loads the updated root bundle for all subsequent requests.
func (s *HandoffTLSStore) TriggerEnsureTrustedAsync(serverCertPEM string) {
	if s == nil {
		return
	}
	entry, err := s.resolveCertEntry(serverCertPEM)
	if err != nil {
		return
	}
	s.mu.Lock()
	if _, confirmed := s.confirmedAt[entry.hash]; confirmed || s.closed || s.inflight[entry.hash] || s.bgCtx.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.inflight[entry.hash] = true
	s.bgWG.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.bgWG.Done()
		defer func() {
			s.mu.Lock()
			delete(s.inflight, entry.hash)
			s.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(s.bgCtx, 15*time.Second)
		defer cancel()
		_ = s.EnsureTrusted(ctx, serverCertPEM)
	}()
}

// StartBridge starts an in-Pod TLS 1.3 bridge listener authenticated with the
// bootstrap `*.fiberd` certificate already trusted in `roots-*.pem` from
// startup. Requests that arrive before agentgateway finishes hot-reloading a
// new Home Pod's server certificate dial through this bridge (which verifies
// agentgateway's client certificate and pins the Home Pod's ServerKeySHA256)
// and switch automatically to zero-loopback direct TLS once reload completes.
func (s *HandoffTLSStore) StartBridge(listenAddr string, dial HandoffBridgeDialFunc) error {
	if s == nil || dial == nil {
		return errors.New("handoff bridge requires store and dialer")
	}
	if strings.TrimSpace(listenAddr) == "" {
		ip, err := nonLoopbackIP()
		if err != nil {
			return err
		}
		listenAddr = net.JoinHostPort(ip, "0")
	}
	lis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen handoff TLS bridge %s: %w", listenAddr, err)
	}
	host, port, err := net.SplitHostPort(lis.Addr().String())
	if err != nil {
		_ = lis.Close()
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = lis.Close()
		return errors.New("handoff TLS store is closed")
	}
	s.bridgeMu.Lock()
	s.bridgeLis = lis
	s.bridgeHost = host
	s.bridgePort = port
	s.bridgeDial = dial
	s.bridgeMu.Unlock()
	s.bgWG.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.bgWG.Done()
		s.serveBridge(lis, dial)
	}()
	return nil
}

// HasBridge reports whether StartBridge has bound an in-Pod TLS bridge.
func (s *HandoffTLSStore) HasBridge() bool {
	if s == nil {
		return false
	}
	s.bridgeMu.Lock()
	ok := s.bridgeLis != nil
	s.bridgeMu.Unlock()
	return ok
}

// Close stops background reload workers and the TLS bridge listener.
func (s *HandoffTLSStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.bgCancel()
	s.bridgeMu.Lock()
	lis := s.bridgeLis
	s.bridgeLis = nil
	s.bridgeMu.Unlock()
	var err error
	if lis != nil {
		err = lis.Close()
	}
	s.bgWG.Wait()
	return err
}

// IssueBridgeTicket registers a one-shot SNI routing key on the bootstrap TLS
// bridge forwarding to `endpointHostPort` with pinned `serverKeySHA256`.
func (s *HandoffTLSStore) IssueBridgeTicket(
	endpointHostPort, routingKey, serverKeySHA256 string,
	callerCert *tls.Certificate,
	until time.Time,
) (bridgeKey, bridgeHost, bridgePort string, err error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", "", err
	}
	bridgeKey = "br" + hex.EncodeToString(raw[:])
	now := time.Now()
	minExp := now.Add(minBridgeTicketHold)
	if until.Before(minExp) {
		until = minExp
	}
	s.bridgeMu.Lock()
	defer s.bridgeMu.Unlock()
	if s.bridgeLis == nil {
		return "", "", "", errors.New("handoff TLS bridge is not running")
	}
	if len(s.tickets) >= maxBridgeTickets {
		for k, t := range s.tickets {
			if !now.Before(t.expiresAt) {
				delete(s.tickets, k)
			}
		}
	}
	if len(s.tickets) >= maxBridgeTickets {
		return "", "", "", errors.New("handoff TLS bridge ticket table is full")
	}
	s.tickets[bridgeKey] = handoffBridgeTicket{
		endpointHostPort: endpointHostPort,
		routingKey:       routingKey,
		serverKeySHA256:  serverKeySHA256,
		callerCert:       callerCert,
		expiresAt:        until,
	}
	return bridgeKey, s.bridgeHost, s.bridgePort, nil
}

func (s *HandoffTLSStore) takeBridgeTicket(bridgeKey string) (handoffBridgeTicket, bool) {
	now := time.Now()
	s.bridgeMu.Lock()
	defer s.bridgeMu.Unlock()
	t, ok := s.tickets[bridgeKey]
	if ok {
		delete(s.tickets, bridgeKey)
	}
	if !ok || !now.Before(t.expiresAt) {
		return handoffBridgeTicket{}, false
	}
	return t, true
}

func (s *HandoffTLSStore) serveBridge(lis net.Listener, dial HandoffBridgeDialFunc) {
	for {
		rawConn, err := lis.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var matchedTicket handoffBridgeTicket
			var hasTicket bool
			tlsCfg := &tls.Config{
				MinVersion:   tls.VersionTLS13,
				MaxVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{s.bridgeCert},
				ClientAuth:   tls.RequireAnyClientCert,
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					sni := strings.ToLower(strings.TrimSpace(hello.ServerName))
					if !strings.HasSuffix(sni, handoff.Suffix) {
						return nil, errors.New("missing .fiberd SNI on handoff bridge")
					}
					key := strings.TrimSuffix(sni, handoff.Suffix)
					t, ok := s.takeBridgeTicket(key)
					if !ok {
						return nil, errors.New("unknown or expired handoff bridge ticket")
					}
					matchedTicket = t
					hasTicket = true
					return nil, nil
				},
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					if len(rawCerts) == 0 {
						return errors.New("missing client certificate")
					}
					s.mu.RLock()
					matchesStore := bytes.Equal(rawCerts[0], s.confirmedLeafDER) || bytes.Equal(rawCerts[0], s.clientLeafDER)
					s.mu.RUnlock()
					if matchesStore {
						return nil
					}
					if hasTicket && matchedTicket.callerCert != nil && len(matchedTicket.callerCert.Certificate) > 0 &&
						bytes.Equal(rawCerts[0], matchedTicket.callerCert.Certificate[0]) {
						return nil
					}
					return errors.New("untrusted client certificate on handoff bridge")
				},
			}
			downTLS := tls.Server(c, tlsCfg)
			if err := downTLS.Handshake(); err != nil || !hasTicket {
				_ = downTLS.Close()
				return
			}
			_ = c.SetDeadline(time.Time{})

			dialCtx, cancelDial := context.WithTimeout(s.bgCtx, 5*time.Second)
			upConn, err := dial(
				dialCtx,
				matchedTicket.endpointHostPort,
				matchedTicket.routingKey,
				matchedTicket.serverKeySHA256,
				matchedTicket.callerCert,
			)
			cancelDial()
			if err != nil {
				_ = downTLS.Close()
				return
			}
			s.BridgeConns.Add(1)
			spliceDuplexConns(downTLS, upConn)
		}(rawConn)
	}
}

func spliceDuplexConns(a, b net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func nonLoopbackIP() (string, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "", err
	}
	var ipv6Fallback string
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || ipnet.IP.IsLoopback() {
			continue
		}
		if v4 := ipnet.IP.To4(); v4 != nil {
			return v4.String(), nil
		}
		if ipv6Fallback == "" && ipnet.IP.IsGlobalUnicast() {
			ipv6Fallback = ipnet.IP.String()
		}
	}
	if ipv6Fallback != "" {
		return ipv6Fallback, nil
	}
	return "", errors.New("no non-loopback interface address found for handoff TLS bridge")
}

// EnsureTrusted ensures `serverCertPEM` is present in the active roots bundle
// and confirmed loaded by agentgateway before ExtProc releases the request to
// dial upstream.
func (s *HandoffTLSStore) EnsureTrusted(ctx context.Context, serverCertPEM string) error {
	if s == nil {
		return nil
	}
	entry, err := s.resolveCertEntry(serverCertPEM)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if _, already := s.confirmedAt[entry.hash]; already {
		// Touch LRU position on hit.
		if idx := slices.Index(s.order, entry.hash); idx >= 0 && idx != len(s.order)-1 {
			s.order = append(append(s.order[:idx], s.order[idx+1:]...), entry.hash)
		}
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	s.mu.Lock()
	if _, already := s.confirmedAt[entry.hash]; already {
		if idx := slices.Index(s.order, entry.hash); idx >= 0 && idx != len(s.order)-1 {
			s.order = append(append(s.order[:idx], s.order[idx+1:]...), entry.hash)
		}
		s.mu.Unlock()
		return nil
	}
	if _, exists := s.pems[entry.hash]; exists {
		if idx := slices.Index(s.order, entry.hash); idx >= 0 && idx != len(s.order)-1 {
			s.order = append(append(s.order[:idx], s.order[idx+1:]...), entry.hash)
		}
	} else {
		if len(s.order) >= maxRetainedHandoffRoots {
			oldest := s.order[0]
			s.order = s.order[1:]
			delete(s.pems, oldest)
			delete(s.confirmedAt, oldest)
		}
		s.order = append(s.order, entry.hash)
		s.pems[entry.hash] = entry.canonical
	}
	writeErr := s.writeRootsBundleLocked()
	cfg := HandoffTLSConfig{CertFile: s.certPath, KeyFile: s.keyPath, RootFile: s.rootPath}
	toConfirm := append([]string(nil), s.order...)
	onReload := s.OnReload
	s.mu.Unlock()
	if writeErr != nil {
		return writeErr
	}

	confirmStamp := time.Now().Add(-time.Hour)
	if onReload != nil {
		if err := onReload(ctx); err != nil {
			return err
		}
		confirmStamp = time.Now()
	}

	s.mu.Lock()
	for _, h := range toConfirm {
		if _, stillPresent := s.pems[h]; stillPresent {
			if _, had := s.confirmedAt[h]; !had {
				s.confirmedAt[h] = confirmStamp
			}
		}
	}
	s.mu.Unlock()
	s.MarkGenerationConfirmed(cfg)
	return nil
}

func (s *HandoffTLSStore) refreshClientPairLocked() (bool, error) {
	certBytes, err := os.ReadFile(s.srcCert)
	if err != nil {
		return false, fmt.Errorf("read handoff client cert %s: %w", s.srcCert, err)
	}
	keyBytes, err := os.ReadFile(s.srcKey)
	if err != nil {
		return false, fmt.Errorf("read handoff client key %s: %w", s.srcKey, err)
	}
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil || len(pair.Certificate) == 0 {
		return false, fmt.Errorf("parse handoff client keypair: %w", err)
	}
	h := sha256.New()
	_, _ = h.Write(certBytes)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(keyBytes)
	tag := hex.EncodeToString(h.Sum(nil)[:8])
	nextCert := filepath.Join(s.dir, "tls-"+tag+".crt")
	nextKey := filepath.Join(s.dir, "tls-"+tag+".key")

	leafChanged := !bytes.Equal(s.clientLeafDER, pair.Certificate[0]) || s.certPath != nextCert || s.keyPath != nextKey
	if _, err := writeAtomicMode(nextCert, certBytes, 0o600, 0o755); err != nil {
		return false, fmt.Errorf("materialize handoff client cert: %w", err)
	}
	if _, err := writeAtomicMode(nextKey, keyBytes, 0o600, 0o755); err != nil {
		return false, fmt.Errorf("materialize handoff client key: %w", err)
	}
	s.certPath = nextCert
	s.keyPath = nextKey
	s.clientLeafDER = append([]byte(nil), pair.Certificate[0]...)
	if s.certLeaves == nil {
		s.certLeaves = make(map[string][]byte)
	}
	s.certLeaves[filepath.Base(nextCert)] = append([]byte(nil), pair.Certificate[0]...)
	return leafChanged, nil
}

func (s *HandoffTLSStore) writeRootsBundleLocked() error {
	bundle := s.renderBundleLocked()
	sum := sha256.Sum256([]byte(bundle))
	tag := hex.EncodeToString(sum[:8])
	nextRoot := filepath.Join(s.dir, "roots-"+tag+".pem")
	if _, err := writeAtomicMode(nextRoot, []byte(bundle), 0o644, 0o755); err != nil {
		return fmt.Errorf("write handoff roots bundle: %w", err)
	}
	s.rootPath = nextRoot
	if s.rootBundles == nil {
		s.rootBundles = make(map[string]map[string]bool)
	}
	members := make(map[string]bool, len(s.order))
	for _, h := range s.order {
		if _, ok := s.pems[h]; ok {
			members[h] = true
		}
	}
	s.rootBundles[filepath.Base(nextRoot)] = members
	return nil
}

func (s *HandoffTLSStore) renderBundleLocked() string {
	var b strings.Builder
	b.WriteString(s.anchorPEM)
	for _, h := range s.order {
		if pemStr, ok := s.pems[h]; ok {
			b.WriteString(pemStr)
		}
	}
	return b.String()
}

func normalizeCertPEM(raw string) (string, string, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return "", "", errors.New("handoff server certificate PEM is invalid")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", "", fmt.Errorf("parse handoff server certificate: %w", err)
	}
	canonical := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
	sum := sha256.Sum256(block.Bytes)
	return canonical, hex.EncodeToString(sum[:16]), nil
}

func generateBridgeIdentity() (string, tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", tls.Certificate{}, fmt.Errorf("generate handoff bridge key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lampyr handoff bootstrap"},
		DNSNames:     []string{"*" + handoff.Suffix},
		NotBefore:    time.Unix(0, 0).UTC(),
		NotAfter:     time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return "", tls.Certificate{}, fmt.Errorf("build handoff bridge anchor: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", tls.Certificate{}, fmt.Errorf("marshal handoff bridge key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return "", tls.Certificate{}, fmt.Errorf("parse handoff bridge keypair: %w", err)
	}
	return string(certPEM), pair, nil
}
