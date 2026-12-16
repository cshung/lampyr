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
	"maps"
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
	maxRetainedHandoffRoots    = 512
	maxPerRevisionHandoffRoots = 8
	maxParsedCertCache         = 2048
	maxRecentClientLeaves      = 8
	maxBridgeTickets           = 1024
	minBridgeTicketHold        = 30 * time.Second
	trustConfirmGrace          = 500 * time.Millisecond
)

type parsedCertEntry struct {
	canonical string
	hash      string
	keyPin    string
}

type handoffBridgeTicket struct {
	endpointHostPort  string
	routingKey        string
	serverKeySHA256   string
	downstreamLeafDER []byte
	callerCert        *tls.Certificate
	expiresAt         time.Time
}

// HandoffBridgeDialFunc dials a verified HANDOFF Fiber over TLS 1.3 mTLS.
type HandoffBridgeDialFunc func(
	ctx context.Context,
	endpointHostPort, routingKey, serverKeySHA256 string,
	callerCert *tls.Certificate,
) (net.Conn, error)

// HandoffTLSConfig names the client mTLS keypair, bootstrap bridge root, and
// per-Revision grant root files rendered onto agentgateway's `backendTLS`
// policy for HANDOFF routes.
type HandoffTLSConfig struct {
	CertFile      string
	KeyFile       string
	RootFile      string
	RevisionRoots map[string]string
	DNSEnabled    bool
}

// ID returns the compact content-addressed identifier (`<certBase>|<rootBase>`)
// for the bootstrap root bundle.
func (c HandoffTLSConfig) ID() string {
	if c.CertFile == "" || c.RootFile == "" {
		return ""
	}
	return filepath.Base(c.CertFile) + "|" + filepath.Base(c.RootFile)
}

// RouteRootAndID selects the single-grant `backendTLS.root` bundle when every
// Fiber split in `splits` shares the same materialized grant certificate, and
// falls back to `c.RootFile` (the bootstrap bridge-only root) otherwise so no
// backend ever trusts multiple grants' server keys simultaneously.
func (c HandoffTLSConfig) RouteRootAndID(splits []WeightedSplit) (rootFile, tlsGen string) {
	var singleGrantRoot string
	sawFiberSplit := false
	for _, split := range splits {
		if split.ServiceHost != "" {
			continue
		}
		revRoot := c.RevisionRoots[split.Namespace+"/"+split.Revision]
		if revRoot == "" {
			singleGrantRoot = ""
			break
		}
		if !sawFiberSplit {
			singleGrantRoot = revRoot
			sawFiberSplit = true
		} else if revRoot != singleGrantRoot {
			singleGrantRoot = ""
			break
		}
	}
	chosenRoot := singleGrantRoot
	if chosenRoot == "" {
		chosenRoot = c.RootFile
	}
	if c.CertFile == "" || chosenRoot == "" {
		return chosenRoot, ""
	}
	return chosenRoot, filepath.Base(c.CertFile) + "|" + filepath.Base(chosenRoot)
}

// HandoffTLSStore materializes the gateway's client mTLS keypair (`0600`) and
// per-grant `*.fiberd` server certificates into content-addressed files in a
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

	mu                     sync.RWMutex
	reloadMu               sync.Mutex
	closed                 bool
	clientSyncFlight       bool
	certPath               string
	keyPath                string
	rootPath               string
	confirmedCert          string
	confirmedKey           string
	confirmedRoot          string
	clientLeafDER          []byte
	confirmedLeafDER       []byte
	confirmedLeafAt        time.Time
	order                  []string                   // LRU hash order (oldest -> most recent)
	pems                   map[string]string          // content hash -> trimmed PEM
	pemPins                map[string]string          // content hash -> serverKeySHA256
	confirmedAt            map[string]time.Time       // content hash -> time confirmed in agentgateway
	confirmedPins          map[string]bool            // serverKeySHA256 -> confirmed (for revKey=="" callers)
	grantRootPins          map[string]map[string]bool // grant-<tag>.pem -> included serverKeySHA256 pins
	revisionEntries        map[string][]parsedCertEntry
	revisionRoots          map[string]string          // "ns/rev" -> .../grant-<tag>.pem
	confirmedRevisionRoots map[string]string          // "ns/rev" -> .../grant-<tag>.pem confirmed in agentgateway
	rootBundles            map[string]map[string]bool // root file basename -> included cert hashes
	certLeaves             map[string][]byte          // cert file basename -> client leaf DER (recent ring)
	recentCertOrder        []string                   // bounded FIFO order of certLeaves keys
	inflight               map[string]bool            // async EnsureRevisionTrusted key -> running
	pemCache               map[string]parsedCertEntry // raw PEM -> parsed canonical + hash + keyPin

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
// (`0600`) and bootstrap bridge root bundle files from `srcCertFile` and `srcKeyFile`.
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
		dir:                    dir,
		srcCert:                srcCertFile,
		srcKey:                 srcKeyFile,
		anchorPEM:              anchorPEM,
		bridgeCert:             bridgeCert,
		bgCtx:                  bgCtx,
		bgCancel:               bgCancel,
		pems:                   make(map[string]string),
		pemPins:                make(map[string]string),
		confirmedAt:            make(map[string]time.Time),
		confirmedPins:          make(map[string]bool),
		grantRootPins:          make(map[string]map[string]bool),
		revisionEntries:        make(map[string][]parsedCertEntry),
		revisionRoots:          make(map[string]string),
		confirmedRevisionRoots: make(map[string]string),
		rootBundles:            make(map[string]map[string]bool),
		certLeaves:             make(map[string][]byte),
		inflight:               make(map[string]bool),
		pemCache:               make(map[string]parsedCertEntry),
		tickets:                make(map[string]handoffBridgeTicket),
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		bgCancel()
		return nil, fmt.Errorf("create handoff TLS dir: %w", err)
	}
	if _, err := s.refreshClientPairLocked(); err != nil {
		bgCancel()
		return nil, err
	}
	if err := s.writeBootstrapRootLocked(); err != nil {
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

func (s *HandoffTLSStore) configLocked() HandoffTLSConfig {
	return HandoffTLSConfig{
		CertFile:      s.certPath,
		KeyFile:       s.keyPath,
		RootFile:      s.rootPath,
		RevisionRoots: maps.Clone(s.revisionRoots),
	}
}

// Config returns the current content-addressed file paths to pass to
// ConfigOptions.Handoff.
func (s *HandoffTLSStore) Config() HandoffTLSConfig {
	if s == nil {
		return HandoffTLSConfig{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.configLocked()
}

// RetainRevisions drops `RevisionRoots` bindings for Revisions that are no
// longer active or retained so their per-Revision grant root files can be
// pruned once the next generation confirms.
func (s *HandoffTLSStore) RetainRevisions(active map[string]bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for revKey := range s.revisionRoots {
		if !active[revKey] {
			delete(s.revisionRoots, revKey)
			delete(s.revisionEntries, revKey)
		}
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
	return s.configLocked(), err
}

// MarkGenerationConfirmed records `cfg` as active in agentgateway and atomically
// prunes retired content-addressed files from `dir` under `s.mu` so concurrent
// EnsureRevisionTrusted/RefreshForSync writes are never removed.
func (s *HandoffTLSStore) MarkGenerationConfirmed(cfg HandoffTLSConfig) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.CertFile != "" && cfg.CertFile == s.certPath {
		prevCert := s.confirmedCert
		s.confirmedCert = cfg.CertFile
		if !bytes.Equal(s.confirmedLeafDER, s.clientLeafDER) {
			s.confirmedLeafDER = append([]byte(nil), s.clientLeafDER...)
			if prevCert == "" {
				s.confirmedLeafAt = time.Now().Add(-time.Hour)
			} else {
				s.confirmedLeafAt = time.Now()
			}
		}
	}
	if cfg.KeyFile != "" && cfg.KeyFile == s.keyPath {
		s.confirmedKey = cfg.KeyFile
	}
	if cfg.RootFile != "" && cfg.RootFile == s.rootPath {
		s.confirmedRoot = cfg.RootFile
	}
	if cfg.RevisionRoots != nil {
		nextConfirmed := make(map[string]string, len(cfg.RevisionRoots))
		for revKey, grantPath := range cfg.RevisionRoots {
			if cur, ok := s.revisionRoots[revKey]; ok && cur != "" {
				nextConfirmed[revKey] = grantPath
			}
		}
		s.confirmedRevisionRoots = nextConfirmed
	}
	keep := map[string]bool{
		filepath.Base(s.certPath):      true,
		filepath.Base(s.keyPath):       true,
		filepath.Base(s.rootPath):      true,
		filepath.Base(s.confirmedCert): true,
		filepath.Base(s.confirmedKey):  true,
		filepath.Base(s.confirmedRoot): true,
	}
	for _, grantPath := range s.revisionRoots {
		if grantPath != "" {
			keep[filepath.Base(grantPath)] = true
		}
	}
	for _, grantPath := range s.confirmedRevisionRoots {
		if grantPath != "" {
			keep[filepath.Base(grantPath)] = true
		}
	}
	for rb := range s.rootBundles {
		if !keep[rb] {
			delete(s.rootBundles, rb)
		}
	}
	for rb := range s.grantRootPins {
		if !keep[rb] {
			delete(s.grantRootPins, rb)
		}
	}
	keepPins := make(map[string]bool, len(s.pemPins))
	for _, pins := range s.grantRootPins {
		for pin := range pins {
			keepPins[pin] = true
		}
	}
	for _, pin := range s.pemPins {
		keepPins[pin] = true
	}
	for pin := range s.confirmedPins {
		if !keepPins[pin] {
			delete(s.confirmedPins, pin)
		}
	}
	keepLeaves := make(map[string]bool, len(s.recentCertOrder)+2)
	if s.certPath != "" {
		keepLeaves[filepath.Base(s.certPath)] = true
	}
	if s.confirmedCert != "" {
		keepLeaves[filepath.Base(s.confirmedCert)] = true
	}
	for _, cb := range s.recentCertOrder {
		keepLeaves[cb] = true
	}
	for cb := range s.certLeaves {
		if !keepLeaves[cb] {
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
	cfg := s.configLocked()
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
	canonical, hash, keyPin, err := normalizeCertPEM(serverCertPEM)
	if err != nil {
		return parsedCertEntry{}, err
	}
	entry := parsedCertEntry{canonical: canonical, hash: hash, keyPin: keyPin}
	s.mu.Lock()
	if len(s.pemCache) >= maxParsedCertCache {
		clear(s.pemCache)
	}
	s.pemCache[serverCertPEM] = entry
	s.mu.Unlock()
	return entry, nil
}

// GenerationPinsServerKey reports whether the backendTLS bundle compiled into a
// matched route (`matchedTLSGen` = `<certBase>|<rootBase>`, or empty in direct
// unit tests) exclusively pins `serverKeySHA256` (and `serverCertPEM` when
// non-empty).
func (s *HandoffTLSStore) GenerationPinsServerKey(matchedTLSGen, revKey, serverKeySHA256, serverCertPEM string) bool {
	if s == nil {
		return true
	}
	if serverCertPEM != "" {
		entry, err := s.resolveCertEntry(serverCertPEM)
		if err != nil {
			return false
		}
		if serverKeySHA256 != "" && entry.keyPin != serverKeySHA256 {
			return false
		}
		if serverKeySHA256 == "" {
			serverKeySHA256 = entry.keyPin
		}
	}
	if serverKeySHA256 == "" {
		return false
	}
	if matchedTLSGen != "" {
		_, rootBase, ok := strings.Cut(matchedTLSGen, "|")
		if !ok || rootBase == "" {
			return false
		}
		s.mu.RLock()
		pinned := s.grantRootPins[rootBase][serverKeySHA256]
		s.mu.RUnlock()
		return pinned
	}
	s.mu.RLock()
	var confirmed bool
	if revKey != "" {
		confirmed = s.grantRootPins[filepath.Base(s.confirmedRevisionRoots[revKey])][serverKeySHA256]
	} else {
		confirmed = s.confirmedPins[serverKeySHA256]
	}
	s.mu.RUnlock()
	return confirmed
}

// GenerationCoversRoot reports whether the backendTLS bundle compiled into a
// matched route (`matchedTLSGen` = `<certBase>|<rootBase>`, or empty in direct
// unit tests) exclusively pins `serverCertPEM`'s public key.
func (s *HandoffTLSStore) GenerationCoversRoot(matchedTLSGen, serverCertPEM string) bool {
	if s == nil || serverCertPEM == "" {
		return true
	}
	return s.GenerationPinsServerKey(matchedTLSGen, "", "", serverCertPEM)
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
// reload for `serverCertPEM`.
func (s *HandoffTLSStore) TriggerEnsureTrustedAsync(serverCertPEM string) {
	s.TriggerEnsureRevisionTrustedAsync("", "", serverCertPEM)
}

// TriggerEnsureRevisionTrustedAsync starts a singleflight background
// EnsureRevisionTrusted reload for `(revKey, serverKeySHA256, serverCertPEM)`
// so cold requests on a newly discovered Home Pod complete immediately via the
// bootstrap TLS bridge while agentgateway loads that Revision's isolated grant
// root bundle for all subsequent zero-loopback requests.
func (s *HandoffTLSStore) TriggerEnsureRevisionTrustedAsync(revKey, serverKeySHA256, serverCertPEM string) {
	if s == nil || serverCertPEM == "" {
		return
	}
	entry, err := s.resolveCertEntry(serverCertPEM)
	if err != nil {
		return
	}
	if serverKeySHA256 != "" && entry.keyPin != serverKeySHA256 {
		return
	}
	flightKey := revKey + "|" + entry.keyPin
	s.mu.Lock()
	var alreadyConfirmed bool
	if revKey != "" {
		alreadyConfirmed = s.grantRootPins[filepath.Base(s.confirmedRevisionRoots[revKey])][entry.keyPin]
	} else {
		alreadyConfirmed = s.confirmedPins[entry.keyPin]
	}
	if alreadyConfirmed || s.closed || s.inflight[flightKey] || s.bgCtx.Err() != nil {
		s.mu.Unlock()
		return
	}
	s.inflight[flightKey] = true
	s.bgWG.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.bgWG.Done()
		defer func() {
			s.mu.Lock()
			delete(s.inflight, flightKey)
			s.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(s.bgCtx, 15*time.Second)
		defer cancel()
		_ = s.EnsureRevisionTrusted(ctx, revKey, serverKeySHA256, serverCertPEM)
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

// IssueBridgeTicketForRoute registers a one-shot SNI routing key on the
// bootstrap TLS bridge for a request matched on `matchedTLSGen`, binding the
// matched generation's downstream client leaf separately from the upstream
// Fiber `callerCert`.
func (s *HandoffTLSStore) IssueBridgeTicketForRoute(
	matchedTLSGen, endpointHostPort, routingKey, serverKeySHA256 string,
	callerCert *tls.Certificate,
	until time.Time,
) (bridgeKey, bridgeHost, bridgePort string, err error) {
	var downstreamLeaf []byte
	if matchedTLSGen != "" {
		if certBase, _, ok := strings.Cut(matchedTLSGen, "|"); ok && certBase != "" {
			s.mu.RLock()
			if leaf, exists := s.certLeaves[certBase]; exists {
				downstreamLeaf = append([]byte(nil), leaf...)
			}
			s.mu.RUnlock()
		}
	}
	return s.issueBridgeTicketInternal(downstreamLeaf, endpointHostPort, routingKey, serverKeySHA256, callerCert, until)
}

// IssueBridgeTicket registers a one-shot SNI routing key on the bootstrap TLS
// bridge forwarding to `endpointHostPort` with pinned `serverKeySHA256`.
func (s *HandoffTLSStore) IssueBridgeTicket(
	endpointHostPort, routingKey, serverKeySHA256 string,
	callerCert *tls.Certificate,
	until time.Time,
) (bridgeKey, bridgeHost, bridgePort string, err error) {
	return s.issueBridgeTicketInternal(nil, endpointHostPort, routingKey, serverKeySHA256, callerCert, until)
}

func (s *HandoffTLSStore) issueBridgeTicketInternal(
	downstreamLeafDER []byte,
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
		endpointHostPort:  endpointHostPort,
		routingKey:        routingKey,
		serverKeySHA256:   serverKeySHA256,
		downstreamLeafDER: downstreamLeafDER,
		callerCert:        callerCert,
		expiresAt:         until,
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
					if hasTicket && len(matchedTicket.downstreamLeafDER) > 0 &&
						bytes.Equal(rawCerts[0], matchedTicket.downstreamLeafDER) {
						return nil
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

// EnsureTrusted ensures `serverCertPEM` is materialized in an isolated grant
// root bundle and confirmed loaded by agentgateway.
func (s *HandoffTLSStore) EnsureTrusted(ctx context.Context, serverCertPEM string) error {
	return s.EnsureRevisionTrusted(ctx, "", "", serverCertPEM)
}

func (s *HandoffTLSStore) isRevisionEntryConfirmedLocked(revKey string, entry parsedCertEntry) bool {
	if revKey != "" {
		return s.grantRootPins[filepath.Base(s.confirmedRevisionRoots[revKey])][entry.keyPin]
	}
	return s.confirmedPins[entry.keyPin]
}

// EnsureRevisionTrusted materializes an isolated per-Revision grant root
// bundle (`grant-<tag>.pem`, holding only the bootstrap bridge anchor and
// `revKey`'s active Home Pod server certificates), verifies `serverKeySHA256`,
// and waits for `OnReload` confirmation before returning.
func (s *HandoffTLSStore) EnsureRevisionTrusted(ctx context.Context, revKey, serverKeySHA256, serverCertPEM string) error {
	if s == nil {
		return nil
	}
	entry, err := s.resolveCertEntry(serverCertPEM)
	if err != nil {
		return err
	}
	if serverKeySHA256 != "" && entry.keyPin != serverKeySHA256 {
		return fmt.Errorf("handoff server certificate pin %s does not match expected %s", entry.keyPin, serverKeySHA256)
	}

	s.mu.Lock()
	if s.isRevisionEntryConfirmedLocked(revKey, entry) {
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
	if s.isRevisionEntryConfirmedLocked(revKey, entry) {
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
			oldPin := s.pemPins[oldest]
			delete(s.pems, oldest)
			delete(s.pemPins, oldest)
			delete(s.confirmedAt, oldest)
			if oldPin != "" {
				stillUsed := false
				for _, pins := range s.grantRootPins {
					if pins[oldPin] {
						stillUsed = true
						break
					}
				}
				if !stillUsed {
					for _, p := range s.pemPins {
						if p == oldPin {
							stillUsed = true
							break
						}
					}
				}
				if !stillUsed {
					delete(s.confirmedPins, oldPin)
				}
			}
		}
		s.order = append(s.order, entry.hash)
		s.pems[entry.hash] = entry.canonical
		s.pemPins[entry.hash] = entry.keyPin
	}
	grantPath, writeErr := s.writeRevisionRootLocked(revKey, entry)
	if writeErr == nil && revKey != "" {
		s.revisionRoots[revKey] = grantPath
	}
	cfg := s.configLocked()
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
	if _, stillPresent := s.pems[entry.hash]; stillPresent {
		if _, had := s.confirmedAt[entry.hash]; !had {
			s.confirmedAt[entry.hash] = confirmStamp
		}
		s.confirmedPins[entry.keyPin] = true
	}
	if revKey != "" && s.revisionRoots[revKey] == grantPath {
		s.confirmedRevisionRoots[revKey] = grantPath
		s.confirmedPins[entry.keyPin] = true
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
	certBase := filepath.Base(nextCert)
	s.certLeaves[certBase] = append([]byte(nil), pair.Certificate[0]...)
	if idx := slices.Index(s.recentCertOrder, certBase); idx >= 0 {
		s.recentCertOrder = append(append(s.recentCertOrder[:idx], s.recentCertOrder[idx+1:]...), certBase)
	} else {
		for len(s.recentCertOrder) >= maxRecentClientLeaves {
			evict := s.recentCertOrder[0]
			s.recentCertOrder = s.recentCertOrder[1:]
			if evict != filepath.Base(s.confirmedCert) {
				delete(s.certLeaves, evict)
			}
		}
		s.recentCertOrder = append(s.recentCertOrder, certBase)
	}
	return leafChanged, nil
}

func (s *HandoffTLSStore) writeBootstrapRootLocked() error {
	sum := sha256.Sum256([]byte(s.anchorPEM))
	tag := hex.EncodeToString(sum[:8])
	nextRoot := filepath.Join(s.dir, "roots-"+tag+".pem")
	if _, err := writeAtomicMode(nextRoot, []byte(s.anchorPEM), 0o644, 0o755); err != nil {
		return fmt.Errorf("write handoff bootstrap root: %w", err)
	}
	s.rootPath = nextRoot
	return nil
}

func (s *HandoffTLSStore) writeRevisionRootLocked(revKey string, entry parsedCertEntry) (string, error) {
	entries := []parsedCertEntry{entry}
	if revKey != "" {
		cur := s.revisionEntries[revKey]
		found := false
		for i, existing := range cur {
			if existing.keyPin == entry.keyPin {
				cur = append(append(cur[:i], cur[i+1:]...), entry)
				found = true
				break
			}
		}
		if !found {
			if len(cur) >= maxPerRevisionHandoffRoots {
				cur = cur[1:]
			}
			cur = append(cur, entry)
		}
		s.revisionEntries[revKey] = cur
		entries = cur
	}
	var b strings.Builder
	b.WriteString(s.anchorPEM)
	pins := make(map[string]bool, len(entries))
	hashes := make(map[string]bool, len(entries))
	for _, e := range entries {
		b.WriteString(e.canonical)
		pins[e.keyPin] = true
		hashes[e.hash] = true
	}
	bundle := b.String()
	sum := sha256.Sum256([]byte(bundle))
	tag := hex.EncodeToString(sum[:8])
	grantRoot := filepath.Join(s.dir, "grant-"+tag+".pem")
	if _, err := writeAtomicMode(grantRoot, []byte(bundle), 0o644, 0o755); err != nil {
		return "", fmt.Errorf("write handoff grant root: %w", err)
	}
	base := filepath.Base(grantRoot)
	s.grantRootPins[base] = pins
	s.rootBundles[base] = hashes
	return grantRoot, nil
}

func normalizeCertPEM(raw string) (string, string, string, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return "", "", "", errors.New("handoff server certificate PEM is invalid")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", "", fmt.Errorf("parse handoff server certificate: %w", err)
	}
	canonical := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
	sum := sha256.Sum256(block.Bytes)
	return canonical, hex.EncodeToString(sum[:16]), handoff.KeyPin(cert.RawSubjectPublicKeyInfo), nil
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
