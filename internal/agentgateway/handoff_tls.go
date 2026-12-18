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
	maxRetiredRevisionUIDs     = 512
	confirmedCertExpiryMargin  = 10 * time.Minute
)

type retiredUIDState uint8

const (
	retiredNone retiredUIDState = iota
	retiredDropped
	retiredSuperseded
)

var errSupersededRevisionUID = errors.New("handoff Revision UID has been superseded")

type parsedPubCertEntry struct {
	canonical string
	hash      string
}

type pendingLeafObservation struct {
	revKey           string
	revUID           string
	serverPubCertPEM string
	callerLeafDER    []byte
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
	retireUnrotatedSlots func(revKey string, preserveConfirmed bool)
	LiveRevisionPubCerts func(revKey string) []string

	mu                     sync.RWMutex
	reloadMu               sync.Mutex
	closed                 bool
	clientSyncFlight       bool
	clientSyncRerun        bool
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
	lastExpiryRefresh      time.Time
	order                  []string                   // LRU hash order (oldest -> most recent)
	pems                   map[string]string          // cert hash -> canonical public cert PEM
	confirmedHashes        map[string]bool            // cert hash -> confirmed (for revKey=="" callers)
	revisionUIDs           map[string]string          // "ns/rev" -> active Revision UID
	retiredUIDs            map[string]retiredUIDState // "ns/rev|<uid>" -> dropped or superseded
	retiredUIDOrder        []string                   // bounded FIFO order of retiredUIDs keys
	revisionEntries        map[string][]parsedPubCertEntry
	revisionRoots          map[string]string                 // "ns/rev" -> .../grant-<tag>.pem
	confirmedRevisionRoots map[string]string                 // "ns/rev" -> .../grant-<tag>.pem confirmed in agentgateway
	deferredRotations      map[string][]byte                 // "ns/rev" -> confirmedLeafDER awaiting replacement Clone
	deferredPendingCert    map[string]string                 // "ns/rev" -> latest confirmed-leaf serverPubCertPEM observed during drain
	pendingLeafObs         map[string]pendingLeafObservation // "ns/rev" -> unconfirmed disk-leaf observation awaiting client leaf confirmation
	pendingDemotes         map[string]bool                   // "ns/rev" -> unconfirmed root removed by DeferRevisionDirectTLS
	overflowRevisions      map[string]bool                   // "ns/rev" -> demoted to local proxy while >maxPerRevisionHandoffRoots live Homes exist
	overflowPendingCert    map[string]string                 // "ns/rev" -> latest serverPubCertPEM to restore once live Homes drop below cap
	rootBundles            map[string]map[string]bool        // grant-<tag>.pem -> included public cert hashes
	certLeaves             map[string][]byte                 // cert file basename -> client leaf DER (recent ring)
	recentCertOrder        []string                          // bounded FIFO order of certLeaves keys
	inflight               map[string]bool                   // async EnsureRevisionTrusted key -> running
	rerunInflight          map[string]bool                   // async EnsureRevisionTrusted key -> retry requested while running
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
		revisionUIDs:           make(map[string]string),
		retiredUIDs:            make(map[string]retiredUIDState),
		revisionEntries:        make(map[string][]parsedPubCertEntry),
		revisionRoots:          make(map[string]string),
		confirmedRevisionRoots: make(map[string]string),
		deferredRotations:      make(map[string][]byte),
		deferredPendingCert:    make(map[string]string),
		pendingLeafObs:         make(map[string]pendingLeafObservation),
		pendingDemotes:         make(map[string]bool),
		overflowRevisions:      make(map[string]bool),
		overflowPendingCert:    make(map[string]string),
		rootBundles:            make(map[string]map[string]bool),
		certLeaves:             make(map[string][]byte),
		inflight:               make(map[string]bool),
		rerunInflight:          make(map[string]bool),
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
// recently confirmed active in agentgateway under `s.mu.RLock` (refreshing and
// falling back to the freshest materialized pair on disk when within
// confirmedCertExpiryMargin of expiry, even if Controller.Sync is failing),
// avoiding any file-path TOCTOU race with MarkGenerationConfirmed.
func (s *HandoffTLSStore) ConfirmedClientCertificate() (tls.Certificate, error) {
	if s == nil {
		return tls.Certificate{}, errors.New("handoff TLS store is not initialized")
	}
	s.mu.RLock()
	nearExpiry := !s.confirmedNotAfter.IsZero() &&
		time.Until(s.confirmedNotAfter) < confirmedCertExpiryMargin
	if nearExpiry &&
		len(s.clientPair.Certificate) > 0 &&
		s.clientNotAfter.After(s.confirmedNotAfter) &&
		time.Until(s.clientNotAfter) >= confirmedCertExpiryMargin {
		pair := s.clientPair
		s.mu.RUnlock()
		return pair, nil
	}
	if !nearExpiry {
		if len(s.confirmedPair.Certificate) == 0 {
			s.mu.RUnlock()
			return tls.Certificate{}, errors.New("no confirmed handoff client certificate available")
		}
		pair := s.confirmedPair
		s.mu.RUnlock()
		return pair, nil
	}
	s.mu.RUnlock()

	var kickSync bool
	s.mu.Lock()
	if !s.confirmedNotAfter.IsZero() &&
		time.Until(s.confirmedNotAfter) < confirmedCertExpiryMargin &&
		(!s.clientNotAfter.After(s.confirmedNotAfter) || time.Until(s.clientNotAfter) < confirmedCertExpiryMargin) &&
		time.Since(s.lastExpiryRefresh) >= time.Second {
		s.lastExpiryRefresh = time.Now()
		if changed, err := s.refreshClientPairLocked(); err == nil && changed {
			kickSync = true
		}
	}
	var chosen tls.Certificate
	if !s.confirmedNotAfter.IsZero() &&
		time.Until(s.confirmedNotAfter) < confirmedCertExpiryMargin &&
		len(s.clientPair.Certificate) > 0 &&
		s.clientNotAfter.After(s.confirmedNotAfter) {
		chosen = s.clientPair
	} else if len(s.confirmedPair.Certificate) > 0 {
		chosen = s.confirmedPair
	}
	s.mu.Unlock()
	if kickSync {
		s.TriggerSyncClientCertAsync()
	}
	if len(chosen.Certificate) == 0 {
		return tls.Certificate{}, errors.New("no confirmed handoff client certificate available")
	}
	return chosen, nil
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
	s.retireUnrotatedSlots = func(revKey string, preserveConfirmed bool) {
		if ns, rev, ok := strings.Cut(revKey, "/"); ok {
			router.RetireReuseSlotsByLeaf(ns, rev, func(leaf []byte) bool {
				s.mu.RLock()
				defer s.mu.RUnlock()
				_, deferred := s.deferredRotations[revKey]
				// Keep both the confirmed leaf and any newer leaf already
				// used by the near-expiry fallback.
				if !deferred {
					return false
				}
				if preserveConfirmed {
					return !bytes.Equal(leaf, s.confirmedLeafDER) && !bytes.Equal(leaf, s.clientLeafDER)
				}
				target := s.effectiveAcceptableLeafLocked()
				return len(target) > 0 && !bytes.Equal(leaf, target)
			})
		}
	}
	s.LiveRevisionPubCerts = func(revKey string) []string {
		if ns, rev, ok := strings.Cut(revKey, "/"); ok {
			return router.LiveReuseServerPubCerts(ns, rev, s.RevisionUID(revKey))
		}
		return nil
	}
	s.mu.Unlock()
	router.OnHandoffPubCert = func(namespace, revision, revisionUID, serverPubCertPEM string, callerCert *tls.Certificate) {
		s.ObserveClonedHandoffFiberWithUID(namespace+"/"+revision, revisionUID, serverPubCertPEM, callerCert)
	}
	router.OnRevisionUIDChanged = func(namespace, revision, newUID string) {
		s.BindRevisionUID(namespace+"/"+revision, newUID)
	}
	router.OnReuseSlotDrained = func(namespace, revision string) {
		s.NotifyRevisionSlotDrained(namespace + "/" + revision)
	}
}

// RevisionUID returns the active Revision UID currently bound to `revKey`.
func (s *HandoffTLSStore) RevisionUID(revKey string) string {
	if s == nil || revKey == "" {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revisionUIDs[revKey]
}

// MatchesRevisionUID reports whether `revUID` (when non-empty) is valid and not
// superseded for `revKey`.
func (s *HandoffTLSStore) MatchesRevisionUID(revKey, revUID string) bool {
	if s == nil || revKey == "" || revUID == "" {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.retiredUIDs[revKey+"|"+revUID] != retiredNone {
		return false
	}
	known := s.revisionUIDs[revKey]
	return known == "" || known == revUID
}

func (s *HandoffTLSStore) recordRetiredUIDLocked(revKey, oldUID string, state retiredUIDState) {
	if revKey == "" || oldUID == "" || state == retiredNone {
		return
	}
	k := revKey + "|" + oldUID
	if cur := s.retiredUIDs[k]; cur != retiredNone {
		if state > cur {
			s.retiredUIDs[k] = state
		}
		return
	}
	for len(s.retiredUIDOrder) >= maxRetiredRevisionUIDs {
		evict := s.retiredUIDOrder[0]
		s.retiredUIDOrder = s.retiredUIDOrder[1:]
		delete(s.retiredUIDs, evict)
	}
	s.retiredUIDs[k] = state
	s.retiredUIDOrder = append(s.retiredUIDOrder, k)
}

func (s *HandoffTLSStore) unretireDroppedUIDLocked(revKey, uid string) bool {
	if revKey == "" || uid == "" {
		return true
	}
	k := revKey + "|" + uid
	switch s.retiredUIDs[k] {
	case retiredSuperseded:
		return false
	case retiredDropped:
		delete(s.retiredUIDs, k)
		if idx := slices.Index(s.retiredUIDOrder, k); idx >= 0 {
			s.retiredUIDOrder = slices.Delete(s.retiredUIDOrder, idx, idx+1)
		}
	}
	return true
}

func (s *HandoffTLSStore) invalidateRevisionStateLocked(revKey string) {
	_, had := s.revisionRoots[revKey]
	delete(s.revisionRoots, revKey)
	delete(s.revisionEntries, revKey)
	delete(s.deferredRotations, revKey)
	delete(s.deferredPendingCert, revKey)
	delete(s.pendingLeafObs, revKey)
	delete(s.overflowRevisions, revKey)
	delete(s.overflowPendingCert, revKey)
	if had || s.confirmedRevisionRoots[revKey] != "" {
		s.pendingDemotes[revKey] = true
	} else {
		delete(s.pendingDemotes, revKey)
	}
}

func (s *HandoffTLSStore) matchesOrBindsUIDLocked(revKey, revUID string) bool {
	if revKey == "" || revUID == "" {
		return true
	}
	if s.retiredUIDs[revKey+"|"+revUID] != retiredNone {
		return false
	}
	known := s.revisionUIDs[revKey]
	if known != "" && known != revUID {
		return false
	}
	if known == "" {
		s.revisionUIDs[revKey] = revUID
	}
	return true
}

// BindRevisionUID records `uid` as the active UID for `revKey`, invalidating
// any prior UID's root bundle and scheduling an async demotion reload if an
// earlier UID's root is still active in agentgateway.
func (s *HandoffTLSStore) BindRevisionUID(revKey, uid string) {
	if s == nil || revKey == "" || uid == "" {
		return
	}
	flightKey := "demote|" + revKey
	s.mu.Lock()
	if !s.unretireDroppedUIDLocked(revKey, uid) {
		s.mu.Unlock()
		return
	}
	prev := s.revisionUIDs[revKey]
	var invalidated bool
	if prev != "" && prev != uid {
		s.recordRetiredUIDLocked(revKey, prev, retiredSuperseded)
		s.invalidateRevisionStateLocked(revKey)
		invalidated = true
	}
	s.revisionUIDs[revKey] = uid
	needReload := invalidated && (s.confirmedRevisionRoots[revKey] != "" || s.pendingDemotes[revKey])
	onReload := s.OnReload
	canRun := needReload && !s.closed && s.bgCtx.Err() == nil && onReload != nil && !s.inflight[flightKey]
	if canRun {
		s.inflight[flightKey] = true
		s.bgWG.Add(1)
	}
	s.mu.Unlock()
	if !canRun {
		return
	}
	go s.runDemoteWorker(revKey, flightKey, onReload)
}

// RetainRevisions drops `RevisionRoots` bindings for Revisions that are no
// longer active or retained so their per-Revision grant root files can be
// pruned once the next generation confirms.
func (s *HandoffTLSStore) RetainRevisions(active map[string]bool) {
	if s == nil {
		return
	}
	uids := make(map[string]string, len(active))
	for k, ok := range active {
		if ok {
			uids[k] = ""
		}
	}
	s.RetainRevisionUIDs(uids)
}

// RetainRevisionUIDs reconciles active `revKey -> revisionUID` bindings,
// dropping removed Revisions and invalidating per-Revision TLS state whenever
// a Revision is recreated under the same `namespace/name` with a new UID.
func (s *HandoffTLSStore) RetainRevisionUIDs(active map[string]string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dropIfInactive := func(revKey string) {
		if _, ok := active[revKey]; ok {
			return
		}
		if prev := s.revisionUIDs[revKey]; prev != "" {
			s.recordRetiredUIDLocked(revKey, prev, retiredDropped)
		}
		delete(s.revisionUIDs, revKey)
		delete(s.revisionRoots, revKey)
		delete(s.revisionEntries, revKey)
		delete(s.deferredRotations, revKey)
		delete(s.deferredPendingCert, revKey)
		delete(s.pendingLeafObs, revKey)
		delete(s.pendingDemotes, revKey)
		delete(s.overflowRevisions, revKey)
		delete(s.overflowPendingCert, revKey)
	}
	for revKey := range s.revisionUIDs {
		dropIfInactive(revKey)
	}
	for revKey := range s.revisionRoots {
		dropIfInactive(revKey)
	}
	for revKey := range s.deferredRotations {
		dropIfInactive(revKey)
	}
	for revKey := range s.pendingLeafObs {
		dropIfInactive(revKey)
	}
	for revKey := range s.pendingDemotes {
		dropIfInactive(revKey)
	}
	for revKey := range s.overflowRevisions {
		dropIfInactive(revKey)
	}
	for revKey, uid := range active {
		if uid == "" {
			continue
		}
		if !s.unretireDroppedUIDLocked(revKey, uid) {
			continue
		}
		prev := s.revisionUIDs[revKey]
		if prev != "" && prev != uid {
			s.recordRetiredUIDLocked(revKey, prev, retiredSuperseded)
			s.invalidateRevisionStateLocked(revKey)
		}
		s.revisionUIDs[revKey] = uid
	}
}

// DeferRevisionDirectTLS temporarily removes `revKey`'s direct backendTLS root
// binding, marks remaining pre-rotation reuse slots for retirement on drain,
// and schedules an async reload so RenderConfig routes `revKey` over the
// 127.0.0.1 local proxy while shared pre-rotation reuse slots drain.
func (s *HandoffTLSStore) DeferRevisionDirectTLS(revKey string) {
	s.deferRevisionDirectTLSWithUID(revKey, "")
}

func (s *HandoffTLSStore) effectiveAcceptableLeafLocked() []byte {
	if !s.confirmedNotAfter.IsZero() &&
		time.Until(s.confirmedNotAfter) < confirmedCertExpiryMargin &&
		len(s.clientLeafDER) > 0 &&
		s.clientNotAfter.After(s.confirmedNotAfter) {
		return append([]byte(nil), s.clientLeafDER...)
	}
	return append([]byte(nil), s.confirmedLeafDER...)
}

func (s *HandoffTLSStore) deferRevisionDirectTLSWithUID(revKey, revUID string) {
	if s == nil || revKey == "" {
		return
	}
	flightKey := "demote|" + revKey
	s.mu.Lock()
	if !s.matchesOrBindsUIDLocked(revKey, revUID) {
		s.mu.Unlock()
		return
	}
	_, had := s.revisionRoots[revKey]
	if had {
		delete(s.revisionRoots, revKey)
		delete(s.revisionEntries, revKey)
		s.pendingDemotes[revKey] = true
	}
	needReload := had || s.confirmedRevisionRoots[revKey] != "" || s.pendingDemotes[revKey]
	s.deferredRotations[revKey] = append([]byte(nil), s.confirmedLeafDER...)
	retireFn := s.retireUnrotatedSlots
	onReload := s.OnReload
	canRun := needReload && !s.closed && s.bgCtx.Err() == nil && onReload != nil && !s.inflight[flightKey]
	if canRun {
		s.inflight[flightKey] = true
		s.bgWG.Add(1)
	}
	s.mu.Unlock()

	if retireFn != nil {
		retireFn(revKey, false)
	}
	s.NotifyRevisionSlotDrained(revKey)
	if !canRun {
		return
	}
	go s.runDemoteWorker(revKey, flightKey, onReload)
}

func (s *HandoffTLSStore) runDemoteWorker(revKey, flightKey string, onReload func(context.Context) error) {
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
}

// ObserveClonedHandoffFiber records a newly cloned or attached handoff Fiber's
// public certificate without an explicit Revision UID constraint.
func (s *HandoffTLSStore) ObserveClonedHandoffFiber(revKey, serverPubCertPEM string, callerCert *tls.Certificate) {
	s.ObserveClonedHandoffFiberWithUID(revKey, "", serverPubCertPEM, callerCert)
}

// ObserveClonedHandoffFiberWithUID records a newly cloned or attached handoff
// Fiber's public certificate, rejecting superseded Revision UIDs and blocking
// re-promotion until every pre-rotation reuse slot in `revKey` has drained.
func (s *HandoffTLSStore) ObserveClonedHandoffFiberWithUID(revKey, revUID, serverPubCertPEM string, callerCert *tls.Certificate) {
	if s == nil || serverPubCertPEM == "" {
		return
	}
	for {
		s.mu.Lock()
		if !s.matchesOrBindsUIDLocked(revKey, revUID) {
			s.mu.Unlock()
			return
		}
		_, isDeferred := s.deferredRotations[revKey]
		confirmedLeaf := append([]byte(nil), s.confirmedLeafDER...)
		matchesDiskLeaf := callerCert != nil && len(callerCert.Certificate) > 0 && bytes.Equal(callerCert.Certificate[0], s.clientLeafDER)
		hasFn := s.HasUnrotatedSlots
		hasCaller := callerCert != nil && len(callerCert.Certificate) > 0
		matchesConfirmed := (!isDeferred && !hasCaller) || (hasCaller && bytes.Equal(callerCert.Certificate[0], confirmedLeaf))
		if !matchesConfirmed {
			if matchesDiskLeaf {
				if revKey != "" {
					s.pendingLeafObs[revKey] = pendingLeafObservation{
						revKey:           revKey,
						revUID:           revUID,
						serverPubCertPEM: serverPubCertPEM,
						callerLeafDER:    append([]byte(nil), callerCert.Certificate[0]...),
					}
				}
				s.mu.Unlock()
				// Near-expiry fallback presented the newer unconfirmed disk leaf;
				// retain the UID-bound observation, keep the new-leaf slot alive,
				// and kick client cert confirmation.
				s.TriggerSyncClientCertAsync()
				return
			}
			s.mu.Unlock()
			if revKey != "" && hasCaller && len(confirmedLeaf) > 0 {
				s.deferRevisionDirectTLSWithUID(revKey, revUID)
			}
			return
		}
		if revKey != "" {
			delete(s.pendingLeafObs, revKey)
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
		if !s.matchesOrBindsUIDLocked(revKey, revUID) {
			s.mu.Unlock()
			return
		}
		if !bytes.Equal(s.confirmedLeafDER, confirmedLeaf) {
			s.mu.Unlock()
			continue
		}
		delete(s.deferredRotations, revKey)
		delete(s.deferredPendingCert, revKey)
		s.mu.Unlock()
		break
	}
	s.TriggerEnsureRevisionUIDTrustedAsync(revKey, revUID, serverPubCertPEM)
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
		snapUID := s.revisionUIDs[revKey]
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
					if s.revisionUIDs[revKey] != snapUID {
						s.mu.Unlock()
						if snapUID == "" {
							continue
						}
						return
					}
					if !bytes.Equal(s.confirmedLeafDER, confirmedLeaf) {
						s.mu.Unlock()
						continue
					}
					if _, stillDef := s.deferredRotations[revKey]; !stillDef || (pendingCert != "" && s.deferredPendingCert[revKey] != pendingCert) {
						s.mu.Unlock()
						return
					}
					delete(s.deferredRotations, revKey)
					delete(s.deferredPendingCert, revKey)
					s.mu.Unlock()
					s.TriggerEnsureRevisionUIDTrustedAsync(revKey, snapUID, restoreCert)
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
					if s.revisionUIDs[revKey] != snapUID {
						s.mu.Unlock()
						if snapUID == "" {
							continue
						}
						return
					}
					if !s.overflowRevisions[revKey] || s.overflowPendingCert[revKey] != overflowCert {
						s.mu.Unlock()
						return
					}
					s.mu.Unlock()
					s.TriggerEnsureRevisionUIDTrustedAsync(revKey, snapUID, restoreCert)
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
	replay, retire, deferred := s.markGenerationConfirmedLocked(cfg)
	for _, revKey := range deferred {
		retire(revKey, true)
		s.NotifyRevisionSlotDrained(revKey)
	}
	for _, obs := range replay {
		s.ObserveClonedHandoffFiberWithUID(
			obs.revKey,
			obs.revUID,
			obs.serverPubCertPEM,
			&tls.Certificate{Certificate: [][]byte{obs.callerLeafDER}},
		)
	}
}

func (s *HandoffTLSStore) markGenerationConfirmedLocked(cfg HandoffTLSConfig) ([]pendingLeafObservation, func(string, bool), []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.confirmedSeq++
	var leafConfirmed bool
	var deferred []string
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
			for revKey := range s.deferredRotations {
				delete(s.deferredPendingCert, revKey)
				if s.retireUnrotatedSlots != nil {
					deferred = append(deferred, revKey)
				}
			}
		}
		leafConfirmed = true
	}
	var replay []pendingLeafObservation
	if leafConfirmed && len(s.pendingLeafObs) > 0 {
		for revKey, obs := range s.pendingLeafObs {
			if !s.matchesOrBindsUIDLocked(revKey, obs.revUID) {
				delete(s.pendingLeafObs, revKey)
				continue
			}
			if bytes.Equal(obs.callerLeafDER, s.confirmedLeafDER) {
				replay = append(replay, obs)
				delete(s.pendingLeafObs, revKey)
			} else if !bytes.Equal(obs.callerLeafDER, s.clientLeafDER) {
				delete(s.pendingLeafObs, revKey)
			}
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
		return replay, s.retireUnrotatedSlots, deferred
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if !keep[entry.Name()] {
			_ = os.Remove(filepath.Join(s.dir, entry.Name()))
		}
	}
	return replay, s.retireUnrotatedSlots, deferred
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
	if s.closed || s.bgCtx.Err() != nil {
		s.mu.Unlock()
		return
	}
	if s.clientSyncFlight {
		s.clientSyncRerun = true
		s.mu.Unlock()
		return
	}
	s.clientSyncFlight = true
	s.bgWG.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.bgWG.Done()
		for {
			ctx, cancel := context.WithTimeout(s.bgCtx, 15*time.Second)
			syncErr := s.SyncClientCert(ctx)
			cancel()

			s.mu.Lock()
			if syncErr == nil && s.clientSyncRerun && !s.closed && s.bgCtx.Err() == nil &&
				(s.confirmedCert != s.certPath || !bytes.Equal(s.confirmedLeafDER, s.clientLeafDER)) {
				s.clientSyncRerun = false
				s.mu.Unlock()
				continue
			}
			s.clientSyncRerun = false
			s.clientSyncFlight = false
			s.mu.Unlock()
			return
		}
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

type matchedHandoffTLS struct {
	roots map[string]bool
	leaf  []byte
}

func (g matchedHandoffTLS) coversCaller(caller *tls.Certificate) bool {
	return caller == nil || len(caller.Certificate) == 0 || bytes.Equal(caller.Certificate[0], g.leaf)
}

// matchedGeneration captures immutable metadata before acquisition can cause a
// reload. Pruning the store does not invalidate a request's matched backend.
func (s *HandoffTLSStore) matchedGeneration(gen string) matchedHandoffTLS {
	certBase, rootBase, ok := strings.Cut(gen, "|")
	if s == nil || !ok {
		return matchedHandoffTLS{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return matchedHandoffTLS{roots: s.rootBundles[rootBase], leaf: s.certLeaves[certBase]}
}

func (s *HandoffTLSStore) matchedGenerationCovers(gen matchedHandoffTLS, serverPubCertPEM string, callerCert *tls.Certificate) (bool, bool) {
	entry, err := s.resolvePubCertEntry(serverPubCertPEM)
	return err == nil && gen.roots[entry.hash], gen.coversCaller(callerCert)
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
// EnsureRevisionTrusted reload for `(revKey, serverPubCertPEM)`.
func (s *HandoffTLSStore) TriggerEnsureRevisionTrustedAsync(revKey, serverPubCertPEM string) {
	s.TriggerEnsureRevisionUIDTrustedAsync(revKey, "", serverPubCertPEM)
}

// TriggerEnsureRevisionUIDTrustedAsync starts a singleflight background
// EnsureRevisionUIDTrusted reload for `(revKey, revUID, serverPubCertPEM)`,
// rejecting observations from superseded Revision UIDs.
func (s *HandoffTLSStore) TriggerEnsureRevisionUIDTrustedAsync(revKey, revUID, serverPubCertPEM string) {
	if s == nil || serverPubCertPEM == "" {
		return
	}
	entry, err := s.resolvePubCertEntry(serverPubCertPEM)
	if err != nil {
		return
	}
	flightKey := revKey + "|" + revUID + "|" + entry.hash
	s.mu.Lock()
	if !s.matchesOrBindsUIDLocked(revKey, revUID) ||
		s.isRevisionEntryConfirmedLocked(revKey, entry) ||
		s.closed || s.bgCtx.Err() != nil {
		s.mu.Unlock()
		return
	}
	if s.inflight[flightKey] {
		s.rerunInflight[flightKey] = true
		s.mu.Unlock()
		return
	}
	s.inflight[flightKey] = true
	s.bgWG.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.bgWG.Done()
		for {
			ctx, cancel := context.WithTimeout(s.bgCtx, 15*time.Second)
			ensureErr := s.EnsureRevisionUIDTrusted(ctx, revKey, revUID, serverPubCertPEM)
			cancel()

			s.mu.Lock()
			if ensureErr == nil && s.rerunInflight[flightKey] &&
				!s.closed && s.bgCtx.Err() == nil &&
				s.matchesOrBindsUIDLocked(revKey, revUID) &&
				!s.isRevisionEntryConfirmedLocked(revKey, entry) {
				delete(s.rerunInflight, flightKey)
				s.mu.Unlock()
				continue
			}
			delete(s.rerunInflight, flightKey)
			delete(s.inflight, flightKey)
			s.mu.Unlock()
			return
		}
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
// bundle without an explicit Revision UID constraint.
func (s *HandoffTLSStore) EnsureRevisionTrusted(ctx context.Context, revKey, serverPubCertPEM string) error {
	return s.EnsureRevisionUIDTrusted(ctx, revKey, "", serverPubCertPEM)
}

// EnsureRevisionUIDTrusted materializes an isolated UID-bound per-Revision
// grant root bundle (`grant-<tag>.pem`, `0600`) and waits for `OnReload`
// confirmation, rejecting requests from superseded Revision UIDs.
func (s *HandoffTLSStore) EnsureRevisionUIDTrusted(ctx context.Context, revKey, revUID, serverPubCertPEM string) error {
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
	if !s.matchesOrBindsUIDLocked(revKey, revUID) {
		s.mu.Unlock()
		return errSupersededRevisionUID
	}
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
	if !s.matchesOrBindsUIDLocked(revKey, revUID) {
		s.mu.Unlock()
		return errSupersededRevisionUID
	}
	boundUID := s.revisionUIDs[revKey]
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
	uidStillCurrent := revKey == "" || (s.matchesOrBindsUIDLocked(revKey, revUID) && (boundUID == "" || s.revisionUIDs[revKey] == boundUID))
	if !uidStillCurrent {
		s.mu.Unlock()
		return errSupersededRevisionUID
	}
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
