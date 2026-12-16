// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
)

const (
	maxRetainedHandoffRoots    = 512
	maxPerRevisionHandoffRoots = 8
	maxParsedCertCache         = 2048
	maxRecentClientLeaves      = 8
	confirmedCertExpiryMargin  = 10 * time.Minute
)

type parsedPubCertEntry struct {
	canonical string
	hash      string
}

// HandoffTLSConfig names the client mTLS keypair and per-Revision public server
// certificate root files rendered onto agentgateway's `backendTLS` policy for
// HANDOFF routes.
type HandoffTLSConfig struct {
	CertFile      string
	KeyFile       string
	RootFile      string
	RevisionRoots map[string]string
	DNSEnabled    bool
}

// ID returns the compact content-addressed identifier (`<certBase>|<rootBase>`)
// when an explicit static RootFile is configured.
func (c HandoffTLSConfig) ID() string {
	if c.CertFile == "" || c.RootFile == "" {
		return ""
	}
	return filepath.Base(c.CertFile) + "|" + filepath.Base(c.RootFile)
}

// RouteRootAndID selects the isolated per-Revision `backendTLS.root` bundle
// when every Fiber split in `splits` shares the same materialized grant public
// certificate file, returning ("", "") while a Revision is still cold so
// RenderConfig routes cold traffic through the existing 127.0.0.1 local proxy.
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
		return "", ""
	}
	return chosenRoot, filepath.Base(c.CertFile) + "|" + filepath.Base(chosenRoot)
}

// HandoffTLSStore materializes the gateway's cert-manager client mTLS keypair
// (`0600`) and each Revision's verified `fiberd` public X.509 server
// certificates (`grant-<tag>.pem`, `0600`) into content-addressed files in a
// directory shared with agentgateway. Cold Revisions run over the existing
// 127.0.0.1 local proxy until their first Clone reveals `ServerPubCertPEM` and
// OnReload confirms the new route generation in agentgateway.
type HandoffTLSStore struct {
	dir                  string
	srcCert              string
	srcKey               string
	bgCtx                context.Context
	bgCancel             context.CancelFunc
	OnReload             func(context.Context) error
	HasUnrotatedSlots    func(revKey string, wantLeafDER []byte) bool
	RetireUnrotatedSlots func(revKey string, wantLeafDER []byte)
	LiveRevisionPubCerts func(revKey string) []string

	mu                     sync.RWMutex
	reloadMu               sync.Mutex
	closed                 bool
	clientSyncFlight       bool
	confirmedSeq           uint64
	certPath               string
	keyPath                string
	confirmedCert          string
	confirmedKey           string
	prevConfirmedCert      string
	prevConfirmedKey       string
	clientPair             tls.Certificate
	confirmedPair          tls.Certificate
	clientLeafDER          []byte
	clientNotAfter         time.Time
	confirmedLeafDER       []byte
	confirmedNotAfter      time.Time
	order                  []string                   // LRU hash order (oldest -> most recent)
	pems                   map[string]string          // cert hash -> canonical public cert PEM
	confirmedHashes        map[string]bool            // cert hash -> confirmed (for revKey=="" callers)
	revisionEntries        map[string][]parsedPubCertEntry
	revisionRoots          map[string]string          // "ns/rev" -> .../grant-<tag>.pem
	confirmedRevisionRoots map[string]string          // "ns/rev" -> .../grant-<tag>.pem confirmed in agentgateway
	deferredRotations      map[string][]byte          // "ns/rev" -> confirmedLeafDER awaiting replacement Clone
	deferredPendingCert    map[string]string          // "ns/rev" -> latest confirmed-leaf serverPubCertPEM observed during drain
	pendingDemotes         map[string]bool            // "ns/rev" -> unconfirmed root removed by DeferRevisionDirectTLS
	overflowRevisions      map[string]bool            // "ns/rev" -> demoted to local proxy while >maxPerRevisionHandoffRoots live Homes exist
	overflowPendingCert    map[string]string          // "ns/rev" -> latest serverPubCertPEM to restore once live Homes drop below cap
	rootBundles            map[string]map[string]bool // grant-<tag>.pem -> included public cert hashes
	certLeaves             map[string][]byte          // cert file basename -> client leaf DER (recent ring)
	recentCertOrder        []string                   // bounded FIFO order of certLeaves keys
	inflight               map[string]bool            // async EnsureRevisionTrusted key -> running
	pemCache               map[string]parsedPubCertEntry
	bgWG                   sync.WaitGroup
}

// NewHandoffTLSStore initializes `dir` with content-addressed client keypair
// (`0600`) files copied from `srcCertFile` and `srcKeyFile`.
func NewHandoffTLSStore(dir, srcCertFile, srcKeyFile string) (*HandoffTLSStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("handoff TLS directory is required")
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	s := &HandoffTLSStore{
		dir:                    dir,
		srcCert:                srcCertFile,
		srcKey:                 srcKeyFile,
		bgCtx:                  bgCtx,
		bgCancel:               bgCancel,
		pems:                   make(map[string]string),
		confirmedHashes:        make(map[string]bool),
		revisionEntries:        make(map[string][]parsedPubCertEntry),
		revisionRoots:          make(map[string]string),
		confirmedRevisionRoots: make(map[string]string),
		deferredRotations:      make(map[string][]byte),
		deferredPendingCert:    make(map[string]string),
		pendingDemotes:         make(map[string]bool),
		overflowRevisions:      make(map[string]bool),
		overflowPendingCert:    make(map[string]string),
		rootBundles:            make(map[string]map[string]bool),
		certLeaves:             make(map[string][]byte),
		inflight:               make(map[string]bool),
		pemCache:               make(map[string]parsedPubCertEntry),
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		bgCancel()
		return nil, fmt.Errorf("create handoff TLS dir: %w", err)
	}
	if _, err := s.refreshClientPairLocked(); err != nil {
		bgCancel()
		return nil, err
	}
	s.confirmedCert = s.certPath
	s.confirmedKey = s.keyPath
	s.confirmedPair = s.clientPair
	s.confirmedLeafDER = append([]byte(nil), s.clientLeafDER...)
	s.confirmedNotAfter = s.clientNotAfter
	return s, nil
}

func (s *HandoffTLSStore) configLocked() HandoffTLSConfig {
	return HandoffTLSConfig{
		CertFile:      s.certPath,
		KeyFile:       s.keyPath,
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

// ConfirmedClientCertificate returns the in-memory client tls.Certificate most
// recently confirmed active in agentgateway under `s.mu.RLock` (falling back to
// the freshest materialized pair when within confirmedCertExpiryMargin of
// expiry), avoiding any file-path TOCTOU race with MarkGenerationConfirmed.
func (s *HandoffTLSStore) ConfirmedClientCertificate() (tls.Certificate, error) {
	if s == nil {
		return tls.Certificate{}, errors.New("handoff TLS store is not initialized")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.confirmedNotAfter.IsZero() &&
		time.Until(s.confirmedNotAfter) < confirmedCertExpiryMargin &&
		len(s.clientPair.Certificate) > 0 &&
		s.clientNotAfter.After(s.confirmedNotAfter) {
		return s.clientPair, nil
	}
	if len(s.confirmedPair.Certificate) == 0 {
		return tls.Certificate{}, errors.New("no confirmed handoff client certificate available")
	}
	return s.confirmedPair, nil
}

// AttachRouter wires `router` and `s` together so handoff Clone observations,
// slot-drain notifications, pre-rotation slot checks, and live public-cert
// retention stay synchronized across direct backendTLS and local-proxy fallback.
func (s *HandoffTLSStore) AttachRouter(router *fiberdintegration.Router) {
	if s == nil || router == nil {
		return
	}
	s.mu.Lock()
	s.HasUnrotatedSlots = func(revKey string, wantLeafDER []byte) bool {
		ns, rev, ok := strings.Cut(revKey, "/")
		return ok && router.HasUnrotatedReuseSlot(ns, rev, wantLeafDER)
	}
	s.RetireUnrotatedSlots = func(revKey string, wantLeafDER []byte) {
		if ns, rev, ok := strings.Cut(revKey, "/"); ok {
			router.RetireUnmatchedReuseSlots(ns, rev, wantLeafDER)
		}
	}
	s.LiveRevisionPubCerts = func(revKey string) []string {
		if ns, rev, ok := strings.Cut(revKey, "/"); ok {
			return router.LiveReuseServerPubCerts(ns, rev)
		}
		return nil
	}
	s.mu.Unlock()
	router.OnHandoffPubCert = func(namespace, revision, serverPubCertPEM string, callerCert *tls.Certificate) {
		s.ObserveClonedHandoffFiber(namespace+"/"+revision, serverPubCertPEM, callerCert)
	}
	router.OnReuseSlotDrained = func(namespace, revision string) {
		s.NotifyRevisionSlotDrained(namespace + "/" + revision)
	}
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
	for revKey := range s.deferredRotations {
		if !active[revKey] {
			delete(s.deferredRotations, revKey)
			delete(s.deferredPendingCert, revKey)
			delete(s.pendingDemotes, revKey)
		}
	}
	for revKey := range s.pendingDemotes {
		if !active[revKey] {
			delete(s.pendingDemotes, revKey)
		}
	}
	for revKey := range s.overflowRevisions {
		if !active[revKey] {
			delete(s.overflowRevisions, revKey)
			delete(s.overflowPendingCert, revKey)
		}
	}
}

// DeferRevisionDirectTLS temporarily removes `revKey`'s direct backendTLS root
// binding, marks remaining pre-rotation reuse slots for retirement on drain,
// and schedules an async reload so RenderConfig routes `revKey` over the
// 127.0.0.1 local proxy while shared pre-rotation reuse slots drain.
func (s *HandoffTLSStore) DeferRevisionDirectTLS(revKey string) {
	if s == nil || revKey == "" {
		return
	}
	flightKey := "demote|" + revKey
	s.mu.Lock()
	_, had := s.revisionRoots[revKey]
	if had {
		delete(s.revisionRoots, revKey)
		delete(s.revisionEntries, revKey)
		s.pendingDemotes[revKey] = true
	}
	needReload := had || s.confirmedRevisionRoots[revKey] != "" || s.pendingDemotes[revKey]
	confirmedLeaf := append([]byte(nil), s.confirmedLeafDER...)
	s.deferredRotations[revKey] = confirmedLeaf
	retireFn := s.RetireUnrotatedSlots
	onReload := s.OnReload
	canRun := needReload && !s.closed && s.bgCtx.Err() == nil && onReload != nil && !s.inflight[flightKey]
	if canRun {
		s.inflight[flightKey] = true
		s.bgWG.Add(1)
	}
	s.mu.Unlock()

	if retireFn != nil && len(confirmedLeaf) > 0 {
		retireFn(revKey, confirmedLeaf)
	}
	s.NotifyRevisionSlotDrained(revKey)
	if !canRun {
		return
	}
	go func() {
		defer s.bgWG.Done()
		s.reloadMu.Lock()
		defer s.reloadMu.Unlock()

		s.mu.Lock()
		stillNeedsDemote := s.revisionRoots[revKey] == "" &&
			(s.confirmedRevisionRoots[revKey] != "" || s.pendingDemotes[revKey])
		if !stillNeedsDemote {
			delete(s.inflight, flightKey)
			s.mu.Unlock()
			return
		}
		seqBefore := s.confirmedSeq
		cfg := s.configLocked()
		s.mu.Unlock()

		defer func() {
			s.mu.Lock()
			delete(s.inflight, flightKey)
			s.mu.Unlock()
		}()

		ctx, cancel := context.WithTimeout(s.bgCtx, 15*time.Second)
		defer cancel()
		if err := onReload(ctx); err == nil {
			s.confirmIfUnchanged(seqBefore, cfg)
		}
	}()
}

// ObserveClonedHandoffFiber records a newly cloned or attached handoff Fiber's
// public certificate, blocking re-promotion until every pre-rotation reuse slot
// in `revKey` has drained and re-promoting once all live slots match the
// confirmed client leaf.
func (s *HandoffTLSStore) ObserveClonedHandoffFiber(revKey, serverPubCertPEM string, callerCert *tls.Certificate) {
	if s == nil || serverPubCertPEM == "" {
		return
	}
	for {
		s.mu.Lock()
		_, isDeferred := s.deferredRotations[revKey]
		confirmedLeaf := append([]byte(nil), s.confirmedLeafDER...)
		hasFn := s.HasUnrotatedSlots
		retireFn := s.RetireUnrotatedSlots
		hasCaller := callerCert != nil && len(callerCert.Certificate) > 0
		matchesConfirmed := (!isDeferred && !hasCaller) || (hasCaller && bytes.Equal(callerCert.Certificate[0], confirmedLeaf))
		if !matchesConfirmed {
			s.mu.Unlock()
			if isDeferred && retireFn != nil && len(confirmedLeaf) > 0 {
				retireFn(revKey, confirmedLeaf)
			}
			return
		}
		if !isDeferred || revKey == "" {
			s.mu.Unlock()
			break
		}
		// Record pending cert BEFORE unlocking to check HasUnrotatedSlots so a
		// concurrent NotifyRevisionSlotDrained on the last draining slot cannot
		// miss `deferredPendingCert`.
		s.deferredPendingCert[revKey] = serverPubCertPEM
		s.mu.Unlock()

		stillUnrotated := hasFn != nil && len(confirmedLeaf) > 0 && hasFn(revKey, confirmedLeaf)
		if stillUnrotated {
			return
		}

		s.mu.Lock()
		if !bytes.Equal(s.confirmedLeafDER, confirmedLeaf) {
			s.mu.Unlock()
			continue
		}
		delete(s.deferredRotations, revKey)
		delete(s.deferredPendingCert, revKey)
		s.mu.Unlock()
		break
	}
	s.TriggerEnsureRevisionTrustedAsync(revKey, serverPubCertPEM)
}

// NotifyRevisionSlotDrained re-evaluates deferred rotation or root-bundle
// overflow state for `revKey` after a reuse slot drains, scheduling direct TLS
// restoration once all blocking pre-rotation or excess-Home slots are gone.
func (s *HandoffTLSStore) NotifyRevisionSlotDrained(revKey string) {
	if s == nil || revKey == "" {
		return
	}
	for {
		s.mu.RLock()
		_, isDeferred := s.deferredRotations[revKey]
		pendingCert := s.deferredPendingCert[revKey]
		isOverflow := s.overflowRevisions[revKey]
		overflowCert := s.overflowPendingCert[revKey]
		confirmedLeaf := append([]byte(nil), s.confirmedLeafDER...)
		hasFn := s.HasUnrotatedSlots
		s.mu.RUnlock()

		if !isDeferred && !isOverflow {
			return
		}
		if isDeferred {
			stillUnrotated := hasFn != nil && len(confirmedLeaf) > 0 && hasFn(revKey, confirmedLeaf)
			if !stillUnrotated {
				restoreCert := pendingCert
				if restoreCert == "" {
					if liveEntries, _ := s.collectLiveCertState(revKey); len(liveEntries) > 0 {
						restoreCert = liveEntries[len(liveEntries)-1].canonical
					}
				}
				if restoreCert != "" {
					s.mu.Lock()
					if !bytes.Equal(s.confirmedLeafDER, confirmedLeaf) {
						s.mu.Unlock()
						continue
					}
					delete(s.deferredRotations, revKey)
					delete(s.deferredPendingCert, revKey)
					s.mu.Unlock()
					s.TriggerEnsureRevisionTrustedAsync(revKey, restoreCert)
					return
				}
			}
		}
		if isOverflow && overflowCert != "" {
			liveEntries, liveHashes := s.collectLiveCertState(revKey)
			restoreCert := overflowCert
			if entry, err := s.resolvePubCertEntry(overflowCert); err == nil {
				distinct := len(liveHashes)
				if !liveHashes[entry.hash] {
					if len(liveEntries) > 0 && len(liveHashes) <= maxPerRevisionHandoffRoots {
						restoreCert = liveEntries[len(liveEntries)-1].canonical
					} else {
						distinct++
					}
				}
				if distinct <= maxPerRevisionHandoffRoots {
					s.mu.Lock()
					delete(s.overflowRevisions, revKey)
					delete(s.overflowPendingCert, revKey)
					s.mu.Unlock()
					s.TriggerEnsureRevisionTrustedAsync(revKey, restoreCert)
				}
			}
		}
		return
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

func (s *HandoffTLSStore) confirmIfUnchanged(seqBefore uint64, fallbackCfg HandoffTLSConfig) {
	s.mu.RLock()
	alreadyConfirmed := s.confirmedSeq != seqBefore
	s.mu.RUnlock()
	if !alreadyConfirmed {
		s.MarkGenerationConfirmed(fallbackCfg)
	}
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
	s.confirmedSeq++
	if cfg.CertFile != "" && cfg.CertFile == s.certPath {
		if s.confirmedCert != "" && s.confirmedCert != cfg.CertFile {
			s.prevConfirmedCert = s.confirmedCert
			s.prevConfirmedKey = s.confirmedKey
		}
		s.confirmedCert = cfg.CertFile
		s.confirmedPair = s.clientPair
		s.confirmedNotAfter = s.clientNotAfter
		if !bytes.Equal(s.confirmedLeafDER, s.clientLeafDER) {
			s.confirmedLeafDER = append([]byte(nil), s.clientLeafDER...)
		}
	}
	if cfg.KeyFile != "" && cfg.KeyFile == s.keyPath {
		s.confirmedKey = cfg.KeyFile
	}
	if cfg.RevisionRoots != nil {
		nextConfirmed := make(map[string]string, len(cfg.RevisionRoots))
		for revKey, grantPath := range cfg.RevisionRoots {
			if grantPath != "" {
				nextConfirmed[revKey] = grantPath
			}
		}
		s.confirmedRevisionRoots = nextConfirmed
		for revKey := range s.pendingDemotes {
			if nextConfirmed[revKey] == "" && s.revisionRoots[revKey] == "" {
				delete(s.pendingDemotes, revKey)
			}
		}
	}
	keep := map[string]bool{
		filepath.Base(s.certPath):      true,
		filepath.Base(s.keyPath):       true,
		filepath.Base(s.confirmedCert): true,
		filepath.Base(s.confirmedKey):  true,
	}
	if s.prevConfirmedCert != "" {
		keep[filepath.Base(s.prevConfirmedCert)] = true
	}
	if s.prevConfirmedKey != "" {
		keep[filepath.Base(s.prevConfirmedKey)] = true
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
	keepHashes := make(map[string]bool, len(s.pems))
	for _, hashes := range s.rootBundles {
		for h := range hashes {
			keepHashes[h] = true
		}
	}
	for h := range s.pems {
		keepHashes[h] = true
	}
	for h := range s.confirmedHashes {
		if !keepHashes[h] {
			delete(s.confirmedHashes, h)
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

// MatchesDiskClientLeaf reports whether `callerCert` matches the client leaf
// currently materialized from disk without allocating.
func (s *HandoffTLSStore) MatchesDiskClientLeaf(callerCert *tls.Certificate) bool {
	if s == nil || callerCert == nil || len(callerCert.Certificate) == 0 {
		return true
	}
	s.mu.RLock()
	match := bytes.Equal(callerCert.Certificate[0], s.clientLeafDER)
	s.mu.RUnlock()
	return match
}

// MatchesConfirmedClientLeaf reports whether `callerCert` matches the client
// leaf currently confirmed active in agentgateway (which CallerGrants presents
// via ConfirmedCertFiles), avoiding warm reuse slot eviction while a newly
// rotated leaf is still awaiting confirmation.
func (s *HandoffTLSStore) MatchesConfirmedClientLeaf(callerCert *tls.Certificate) bool {
	if s == nil || callerCert == nil || len(callerCert.Certificate) == 0 {
		return true
	}
	s.mu.RLock()
	match := bytes.Equal(callerCert.Certificate[0], s.confirmedLeafDER)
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
	seqBefore := s.confirmedSeq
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
	s.confirmIfUnchanged(seqBefore, cfg)
	return nil
}

func (s *HandoffTLSStore) resolvePubCertEntry(serverPubCertPEM string) (parsedPubCertEntry, error) {
	s.mu.RLock()
	cached, ok := s.pemCache[serverPubCertPEM]
	s.mu.RUnlock()
	if ok {
		return cached, nil
	}
	canonical, hash, err := normalizePubCertPEM(serverPubCertPEM)
	if err != nil {
		return parsedPubCertEntry{}, err
	}
	entry := parsedPubCertEntry{canonical: canonical, hash: hash}
	s.mu.Lock()
	if len(s.pemCache) >= maxParsedCertCache {
		clear(s.pemCache)
	}
	s.pemCache[serverPubCertPEM] = entry
	s.mu.Unlock()
	return entry, nil
}

// GenerationCoversPubCert reports whether the backendTLS root bundle compiled
// into a matched route (`matchedTLSGen` = `<certBase>|<rootBase>`, or empty in
// direct unit tests) trusts `serverPubCertPEM`.
func (s *HandoffTLSStore) GenerationCoversPubCert(matchedTLSGen, revKey, serverPubCertPEM string) bool {
	if s == nil {
		return true
	}
	if serverPubCertPEM == "" {
		return false
	}
	entry, err := s.resolvePubCertEntry(serverPubCertPEM)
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
	var confirmed bool
	if revKey != "" {
		confirmed = s.rootBundles[filepath.Base(s.confirmedRevisionRoots[revKey])][entry.hash]
	} else {
		confirmed = s.confirmedHashes[entry.hash]
	}
	s.mu.RUnlock()
	return confirmed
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

// IsRevisionTrustedConfirmed reports whether `serverPubCertPEM` is confirmed in
// agentgateway's active backendTLS root bundle for `revKey`.
func (s *HandoffTLSStore) IsRevisionTrustedConfirmed(revKey, serverPubCertPEM string) bool {
	if s == nil {
		return true
	}
	entry, err := s.resolvePubCertEntry(serverPubCertPEM)
	if err != nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isRevisionEntryConfirmedLocked(revKey, entry)
}

// TriggerEnsureRevisionTrustedAsync starts a singleflight background
// EnsureRevisionTrusted reload for `(revKey, serverPubCertPEM)` so cold
// requests served over the 127.0.0.1 local proxy promote the Revision onto
// zero-loopback direct backendTLS once agentgateway confirms the new root file.
func (s *HandoffTLSStore) TriggerEnsureRevisionTrustedAsync(revKey, serverPubCertPEM string) {
	if s == nil || serverPubCertPEM == "" {
		return
	}
	entry, err := s.resolvePubCertEntry(serverPubCertPEM)
	if err != nil {
		return
	}
	flightKey := revKey + "|" + entry.hash
	s.mu.Lock()
	if s.isRevisionEntryConfirmedLocked(revKey, entry) ||
		s.closed || s.inflight[flightKey] || s.bgCtx.Err() != nil {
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
		_ = s.EnsureRevisionTrusted(ctx, revKey, serverPubCertPEM)
	}()
}

// Close stops background reload workers and waits for them to finish.
func (s *HandoffTLSStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.bgCancel()
	s.bgWG.Wait()
	return nil
}

// EnsureTrusted ensures `serverPubCertPEM` is materialized and confirmed in
// agentgateway.
func (s *HandoffTLSStore) EnsureTrusted(ctx context.Context, serverPubCertPEM string) error {
	return s.EnsureRevisionTrusted(ctx, "", serverPubCertPEM)
}

func (s *HandoffTLSStore) isRevisionEntryConfirmedLocked(revKey string, entry parsedPubCertEntry) bool {
	if revKey != "" {
		desired := s.revisionRoots[revKey]
		confirmed := s.confirmedRevisionRoots[revKey]
		return desired != "" && desired == confirmed && s.rootBundles[filepath.Base(confirmed)][entry.hash]
	}
	return s.confirmedHashes[entry.hash]
}

func (s *HandoffTLSStore) collectLiveCertState(revKey string) ([]parsedPubCertEntry, map[string]bool) {
	if s == nil || revKey == "" {
		return nil, nil
	}
	s.mu.RLock()
	fn := s.LiveRevisionPubCerts
	s.mu.RUnlock()
	if fn == nil {
		return nil, nil
	}
	rawPEMs := fn(revKey)
	if len(rawPEMs) == 0 {
		return nil, nil
	}
	live := make(map[string]bool, len(rawPEMs))
	entries := make([]parsedPubCertEntry, 0, len(rawPEMs))
	for _, raw := range rawPEMs {
		if e, err := s.resolvePubCertEntry(raw); err == nil && !live[e.hash] {
			live[e.hash] = true
			entries = append(entries, e)
		}
	}
	return entries, live
}

func (s *HandoffTLSStore) allEntriesConfirmedLocked(revKey string, entry parsedPubCertEntry, liveEntries []parsedPubCertEntry) bool {
	if !s.isRevisionEntryConfirmedLocked(revKey, entry) {
		return false
	}
	if revKey != "" {
		for _, le := range liveEntries {
			if !s.isRevisionEntryConfirmedLocked(revKey, le) {
				return false
			}
		}
	}
	return true
}

func (s *HandoffTLSStore) isDeferredBlocked(revKey string) bool {
	if s == nil || revKey == "" {
		return false
	}
	for {
		s.mu.RLock()
		_, deferred := s.deferredRotations[revKey]
		if !deferred {
			s.mu.RUnlock()
			return false
		}
		hasFn := s.HasUnrotatedSlots
		confirmedLeaf := append([]byte(nil), s.confirmedLeafDER...)
		s.mu.RUnlock()
		if hasFn == nil || len(confirmedLeaf) == 0 {
			return true
		}
		if hasFn(revKey, confirmedLeaf) {
			return true
		}
		s.mu.Lock()
		if !bytes.Equal(s.confirmedLeafDER, confirmedLeaf) {
			s.mu.Unlock()
			continue
		}
		delete(s.deferredRotations, revKey)
		delete(s.deferredPendingCert, revKey)
		s.mu.Unlock()
		return false
	}
}

// EnsureRevisionTrusted materializes an isolated per-Revision grant root
// bundle (`grant-<tag>.pem`, `0600`, holding only `revKey`'s verified `fiberd`
// public X.509 server certificates) and waits for `OnReload` confirmation.
func (s *HandoffTLSStore) EnsureRevisionTrusted(ctx context.Context, revKey, serverPubCertPEM string) error {
	if s == nil {
		return nil
	}
	entry, err := s.resolvePubCertEntry(serverPubCertPEM)
	if err != nil {
		return err
	}
	if s.isDeferredBlocked(revKey) {
		return nil
	}
	liveEntries, liveHashes := s.collectLiveCertState(revKey)

	s.mu.Lock()
	if revKey != "" {
		if _, deferred := s.deferredRotations[revKey]; deferred {
			s.mu.Unlock()
			return nil
		}
		if s.overflowRevisions[revKey] {
			distinct := len(liveHashes)
			if !liveHashes[entry.hash] {
				distinct++
			}
			if distinct > maxPerRevisionHandoffRoots {
				s.overflowPendingCert[revKey] = serverPubCertPEM
				s.mu.Unlock()
				return nil
			}
			delete(s.overflowRevisions, revKey)
			delete(s.overflowPendingCert, revKey)
		}
	}
	if s.allEntriesConfirmedLocked(revKey, entry, liveEntries) {
		if idx := slices.Index(s.order, entry.hash); idx >= 0 && idx != len(s.order)-1 {
			s.order = append(append(s.order[:idx], s.order[idx+1:]...), entry.hash)
		}
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	if s.isDeferredBlocked(revKey) {
		return nil
	}
	liveEntries, liveHashes = s.collectLiveCertState(revKey)

	s.mu.Lock()
	if revKey != "" {
		if _, deferred := s.deferredRotations[revKey]; deferred {
			s.mu.Unlock()
			return nil
		}
		if s.overflowRevisions[revKey] {
			distinct := len(liveHashes)
			if !liveHashes[entry.hash] {
				distinct++
			}
			if distinct > maxPerRevisionHandoffRoots {
				s.overflowPendingCert[revKey] = serverPubCertPEM
				s.mu.Unlock()
				return nil
			}
			delete(s.overflowRevisions, revKey)
			delete(s.overflowPendingCert, revKey)
		}
	}
	if s.allEntriesConfirmedLocked(revKey, entry, liveEntries) {
		if idx := slices.Index(s.order, entry.hash); idx >= 0 && idx != len(s.order)-1 {
			s.order = append(append(s.order[:idx], s.order[idx+1:]...), entry.hash)
		}
		s.mu.Unlock()
		return nil
	}
	recordKnownLocked := func(e parsedPubCertEntry) {
		if _, exists := s.pems[e.hash]; exists {
			if idx := slices.Index(s.order, e.hash); idx >= 0 && idx != len(s.order)-1 {
				s.order = append(append(s.order[:idx], s.order[idx+1:]...), e.hash)
			}
			return
		}
		if len(s.order) >= maxRetainedHandoffRoots {
			oldest := s.order[0]
			s.order = s.order[1:]
			delete(s.pems, oldest)
			stillUsed := false
			for _, hashes := range s.rootBundles {
				if hashes[oldest] {
					stillUsed = true
					break
				}
			}
			if !stillUsed {
				delete(s.confirmedHashes, oldest)
			}
		}
		s.order = append(s.order, e.hash)
		s.pems[e.hash] = e.canonical
	}
	for _, le := range liveEntries {
		recordKnownLocked(le)
	}
	recordKnownLocked(entry)
	grantPath, overflowed, writeErr := s.writeRevisionRootLocked(revKey, entry, liveEntries, liveHashes)
	var needReload bool
	if writeErr == nil {
		if overflowed {
			_, hadRoot := s.revisionRoots[revKey]
			delete(s.revisionRoots, revKey)
			delete(s.revisionEntries, revKey)
			s.overflowRevisions[revKey] = true
			s.overflowPendingCert[revKey] = serverPubCertPEM
			needReload = hadRoot || s.confirmedRevisionRoots[revKey] != ""
		} else {
			if revKey != "" {
				s.revisionRoots[revKey] = grantPath
				delete(s.pendingDemotes, revKey)
			}
			needReload = true
		}
	}
	seqBefore := s.confirmedSeq
	cfg := s.configLocked()
	onReload := s.OnReload
	s.mu.Unlock()
	if writeErr != nil {
		return writeErr
	}

	if needReload && onReload != nil {
		if err := onReload(ctx); err != nil {
			return err
		}
	}

	if overflowed {
		if needReload {
			s.confirmIfUnchanged(seqBefore, cfg)
		}
		s.NotifyRevisionSlotDrained(revKey)
		return nil
	}

	s.mu.Lock()
	if _, stillPresent := s.pems[entry.hash]; stillPresent {
		s.confirmedHashes[entry.hash] = true
	}
	if revKey != "" && s.revisionRoots[revKey] == grantPath {
		s.confirmedRevisionRoots[revKey] = grantPath
		s.confirmedHashes[entry.hash] = true
	}
	s.mu.Unlock()
	s.confirmIfUnchanged(seqBefore, cfg)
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
	parsedLeaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return false, fmt.Errorf("parse handoff client leaf x509: %w", err)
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
	s.clientPair = pair
	s.clientLeafDER = append([]byte(nil), pair.Certificate[0]...)
	s.clientNotAfter = parsedLeaf.NotAfter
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

func (s *HandoffTLSStore) writeRevisionRootLocked(revKey string, entry parsedPubCertEntry, liveEntries []parsedPubCertEntry, liveHashes map[string]bool) (string, bool, error) {
	entries := []parsedPubCertEntry{entry}
	if revKey != "" {
		distinctLive := len(liveHashes)
		if !liveHashes[entry.hash] {
			distinctLive++
		}
		if distinctLive > maxPerRevisionHandoffRoots {
			return "", true, nil
		}
		cur := s.revisionEntries[revKey]
		insertOne := func(target parsedPubCertEntry) bool {
			for i, existing := range cur {
				if existing.hash == target.hash {
					cur = append(append(cur[:i], cur[i+1:]...), target)
					return true
				}
			}
			if len(cur) >= maxPerRevisionHandoffRoots {
				evictIdx := -1
				for i, existing := range cur {
					if !liveHashes[existing.hash] && existing.hash != entry.hash {
						evictIdx = i
						break
					}
				}
				if evictIdx < 0 {
					return false
				}
				cur = append(cur[:evictIdx], cur[evictIdx+1:]...)
			}
			cur = append(cur, target)
			return true
		}
		for _, le := range liveEntries {
			if le.hash != entry.hash && !insertOne(le) {
				return "", true, nil
			}
		}
		if !insertOne(entry) {
			return "", true, nil
		}
		s.revisionEntries[revKey] = cur
		entries = cur
	}
	var b strings.Builder
	hashes := make(map[string]bool, len(entries))
	for _, e := range entries {
		b.WriteString(e.canonical)
		hashes[e.hash] = true
	}
	bundle := b.String()
	sum := sha256.Sum256([]byte(bundle))
	tag := hex.EncodeToString(sum[:8])
	grantRoot := filepath.Join(s.dir, "grant-"+tag+".pem")
	if _, err := writeAtomicMode(grantRoot, []byte(bundle), 0o600, 0o755); err != nil {
		return "", false, fmt.Errorf("write handoff grant root: %w", err)
	}
	s.rootBundles[filepath.Base(grantRoot)] = hashes
	return grantRoot, false, nil
}

func normalizePubCertPEM(raw string) (string, string, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return "", "", errors.New("handoff server public certificate PEM is invalid")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return "", "", fmt.Errorf("parse handoff server public certificate: %w", err)
	}
	canonical := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
	sum := sha256.Sum256(block.Bytes)
	return canonical, hex.EncodeToString(sum[:16]), nil
}
