// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"github.com/hyperlight-dev/lampyr/internal/project"
	"github.com/hyperlight-dev/lampyr/internal/servingrevision"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/dynamic"
	"knative.dev/networking/pkg/apis/networking"
	netv1alpha1 "knative.dev/networking/pkg/apis/networking/v1alpha1"
	knativeingress "knative.dev/networking/pkg/ingress"
	servingv1 "knative.dev/serving/pkg/apis/serving/v1"
	asconfig "knative.dev/serving/pkg/autoscaler/config"
	"knative.dev/serving/pkg/autoscaler/config/autoscalerconfig"
)

var (
	kingressGVR = schema.GroupVersionResource{
		Group:    "networking.internal.knative.dev",
		Version:  "v1alpha1",
		Resource: "ingresses",
	}
	revisionGVR = schema.GroupVersionResource{
		Group:    "serving.knative.dev",
		Version:  "v1",
		Resource: "revisions",
	}
	secretGVR = schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "secrets",
	}
	serviceGVR = schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "services",
	}
	configMapGVR = schema.GroupVersionResource{
		Group:    "",
		Version:  "v1",
		Resource: "configmaps",
	}
	capacityGrantGVR = schema.GroupVersionResource{
		Group:    "fiberd.io",
		Version:  "v1alpha1",
		Resource: "capacitygrants",
	}
)

type defaultTLSState struct {
	certPath string
	keyPath  string
	hosts    []string
	dirName  string
}

type stagedGeneration struct {
	gen        string
	rules      []RouteRule
	certDirs   map[string]bool
	referenced map[string]bool
	revisions  map[string]fiberdintegration.RevisionRoute
}

func cloneRevisionMap(src map[string]fiberdintegration.RevisionRoute) map[string]fiberdintegration.RevisionRoute {
	out := make(map[string]fiberdintegration.RevisionRoute, len(src))
	for k, r := range src {
		if r.ContainerConcurrency != nil {
			cc := *r.ContainerConcurrency
			r.ContainerConcurrency = &cc
		}
		if r.ActiveState != nil {
			as := *r.ActiveState
			r.ActiveState = &as
		}
		out[k] = r
	}
	return out
}

func cloneBoolMap(src map[string]bool) map[string]bool {
	out := make(map[string]bool, len(src))
	for k, v := range src {
		if v {
			out[k] = true
		}
	}
	return out
}

func isH2CPortName(name string) bool {
	return strings.EqualFold(name, "h2c") || strings.EqualFold(name, networking.ServicePortNameH2C)
}

// Controller reconciles Knative Revision and Ingress resources directly from
// Kubernetes into Router's in-memory Revision table and agentgateway's live
// configuration file.
type Controller struct {
	API                dynamic.Interface
	Router             *fiberdintegration.Router
	Table              *Table
	SyncRevisions      bool
	ConfigPath         string
	CertsDir           string
	DefaultCert        string
	DefaultKey         string
	HandoffTLS         *HandoffTLSStore
	HandoffDNSEnabled  bool
	Options            ConfigOptions
	ReadinessURL       string
	GenerationProbeURL string
	ProbeWaitTimeout   time.Duration
	PublicDomain       string
	PrivateDomain      string
	HTTPClient         *http.Client
	Now                func() time.Time

	syncMu             sync.Mutex
	hasConfirmedGen    bool
	lastReadyGen       string
	readyUIDs          map[string]string
	liveRules          []RouteRule
	liveCertDirs       map[string]bool
	liveDefaultTLS     defaultTLSState
	liveReferenced     map[string]bool
	liveRevisions      map[string]fiberdintegration.RevisionRoute
	latestRevisionUIDs map[string]string
	grantModeCache     map[string]grantModeCacheEntry
	pendingGens        []stagedGeneration
}

const (
	grantModeCacheTTL     = 15 * time.Second
	grantModeNotFoundTTL  = 10 * time.Second
	grantModeForbiddenTTL = 30 * time.Second
)

type grantModeCacheEntry struct {
	revisionUID   string
	handoff       bool
	notFound      bool
	forbidden     bool
	readyObserved bool
	expiresAt     time.Time
}

func acceptsIngressClass(annotations map[string]string) bool {
	class := strings.TrimSpace(annotations[networking.IngressClassAnnotationKey])
	return class == "" || class == IngressClass
}

type clusterRevisionSnapshot struct {
	routes    map[string]fiberdintegration.RevisionRoute
	ready     map[string]bool
	active    map[string]bool
	lampyr    map[string]bool
	nonLampyr map[string]bool
	uids      map[string]string
}

func (c *Controller) loadAutoscalerConfig(ctx context.Context) (*autoscalerconfig.Config, error) {
	defaults := servingrevision.DefaultAutoscalerConfig()
	if c.API == nil {
		return defaults, nil
	}
	raw, err := c.API.Resource(configMapGVR).Namespace("knative-serving").Get(
		ctx,
		asconfig.ConfigName,
		metav1.GetOptions{},
	)
	if apierrors.IsNotFound(err) {
		return defaults, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get Knative autoscaler configuration: %w", err)
	}
	var configMap corev1.ConfigMap
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw.Object, &configMap); err != nil {
		return nil, fmt.Errorf("decode Knative autoscaler configuration: %w", err)
	}
	config, err := asconfig.NewConfigFromMap(configMap.Data)
	if err != nil {
		return nil, fmt.Errorf("parse Knative autoscaler configuration: %w", err)
	}
	return config, nil
}

func (c *Controller) buildClusterRevisions(
	ctx context.Context,
	referenced map[string]bool,
) (clusterRevisionSnapshot, error) {
	autoscalerConfig, err := c.loadAutoscalerConfig(ctx)
	if err != nil {
		return clusterRevisionSnapshot{}, err
	}
	list, err := c.API.Resource(revisionGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return clusterRevisionSnapshot{}, fmt.Errorf("list Knative Revisions: %w", err)
	}
	nextReadyUIDs := make(map[string]string, len(list.Items))
	snap := clusterRevisionSnapshot{
		routes:    make(map[string]fiberdintegration.RevisionRoute, len(list.Items)),
		ready:     make(map[string]bool, len(list.Items)),
		active:    make(map[string]bool, len(list.Items)),
		lampyr:    make(map[string]bool, len(list.Items)),
		nonLampyr: make(map[string]bool),
		uids:      make(map[string]string, len(list.Items)),
	}
	for i := range list.Items {
		item := &list.Items[i]
		if item.GetDeletionTimestamp() != nil {
			continue
		}
		key := item.GetNamespace() + "/" + item.GetName()
		if strings.TrimSpace(item.GetAnnotations()["lampyr.dev/fiberd-template"]) == "" {
			snap.nonLampyr[key] = true
			continue
		}
		snap.lampyr[key] = true
		snap.uids[key] = string(item.GetUID())
		var rev servingv1.Revision
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &rev); err != nil {
			log.Printf("decode Knative Revision %s: %v", key, err)
			continue
		}
		uidStr := string(rev.UID)
		previouslyReady := uidStr != "" && c.readyUIDs[key] == uidStr
		resCond := rev.Status.GetCondition(servingv1.RevisionConditionResourcesAvailable)
		rolloutPending := resCond != nil && resCond.IsUnknown()
		readyNow := rev.IsReady() || (previouslyReady && rolloutPending)
		if readyNow && uidStr != "" {
			nextReadyUIDs[key] = uidStr
		}
		snap.ready[key] = readyNow
		execPolicy := project.ExecutionPolicy{
			Mode:        rev.Annotations["lampyr.dev/execution-mode"],
			IdleTimeout: rev.Annotations["lampyr.dev/idle-timeout"],
		}
		if execPolicy.Mode == "" {
			execPolicy.Mode = project.ExecutionFresh
		}
		effective, err := (project.Manifest{Execution: &execPolicy}).EffectiveExecution()
		if err != nil {
			continue
		}
		timeoutSeconds := int64(300)
		if rev.Spec.TimeoutSeconds != nil {
			if *rev.Spec.TimeoutSeconds <= 0 {
				continue
			}
			timeoutSeconds = *rev.Spec.TimeoutSeconds
		}
		cc := rev.Spec.GetContainerConcurrency()
		if cc < 0 || (effective.Mode == project.ExecutionFresh && cc != 1) {
			continue
		}
		var ccPtr *int64
		var targetPtr *float64
		if effective.Mode == project.ExecutionReuse && cc != 1 {
			val := cc
			ccPtr = &val
			target, err := servingrevision.ResolveConcurrencyTarget(
				rev.Annotations,
				cc,
				autoscalerConfig,
			)
			if err != nil {
				continue
			}
			targetPtr = &target
		}
		isActive := rev.GetRoutingState() == servingv1.RoutingStateActive
		if isActive {
			snap.active[key] = true
		}
		isHandoff := c.isRevisionHandoff(ctx, &rev, readyNow || isActive || referenced[key], readyNow, rolloutPending)
		activeCopy := isActive
		route := fiberdintegration.RevisionRoute{
			Kind:                 "revision",
			Namespace:            rev.Namespace,
			Revision:             rev.Name,
			UID:                  string(rev.UID),
			Execution:            effective,
			ContainerConcurrency: ccPtr,
			TargetConcurrency:    targetPtr,
			H2C:                  rev.GetProtocol() == networking.ProtocolH2C,
			Handoff:              isHandoff,
			Unready:              !readyNow,
			ActiveState:          &activeCopy,
			Timeout:              (time.Duration(timeoutSeconds) * time.Second).String(),
			Routed:               readyNow && (isActive || referenced[key]),
		}
		if err := route.Validate(); err != nil {
			continue
		}
		snap.routes[key] = route
	}
	c.readyUIDs = nextReadyUIDs
	for key := range c.grantModeCache {
		if !snap.lampyr[key] {
			delete(c.grantModeCache, key)
		}
	}
	return snap, nil
}

func (c *Controller) isRevisionHandoff(ctx context.Context, rev *servingv1.Revision, checkGrant, readyNow, rolloutPending bool) bool {
	switch strings.ToLower(strings.TrimSpace(rev.Annotations["lampyr.dev/endpoint-mode"])) {
	case "handoff":
		return true
	case "direct":
		return false
	}
	if !checkGrant || c.API == nil {
		return false
	}
	key := rev.Namespace + "/" + rev.Name
	uid := string(rev.UID)
	now := c.now()
	if cached, ok := c.grantModeCache[key]; ok && cached.revisionUID == uid && now.Before(cached.expiresAt) {
		if cached.forbidden || (!rolloutPending && !(cached.notFound && readyNow && !cached.readyObserved)) {
			return cached.handoff
		}
	}
	putCache := func(entry grantModeCacheEntry) bool {
		if c.grantModeCache == nil {
			c.grantModeCache = make(map[string]grantModeCacheEntry)
		}
		c.grantModeCache[key] = entry
		return entry.handoff
	}
	fallbackHandoff := false
	if prev, hadPrev := c.liveRevisions[key]; hadPrev && (prev.UID == "" || prev.UID == uid) {
		fallbackHandoff = prev.Handoff
	}
	raw, err := c.API.Resource(capacityGrantGVR).Namespace(rev.Namespace).Get(ctx, rev.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return putCache(grantModeCacheEntry{
				revisionUID:   uid,
				handoff:       false,
				notFound:      true,
				readyObserved: readyNow,
				expiresAt:     now.Add(grantModeNotFoundTTL),
			})
		}
		if apierrors.IsForbidden(err) {
			return putCache(grantModeCacheEntry{
				revisionUID:   uid,
				handoff:       fallbackHandoff,
				forbidden:     true,
				readyObserved: readyNow,
				expiresAt:     now.Add(grantModeForbiddenTTL),
			})
		}
		log.Printf("get CapacityGrant %s for endpointMode: %v", key, err)
		return fallbackHandoff
	}
	mode, _, _ := unstructured.NestedString(raw.Object, "spec", "endpointMode")
	return putCache(grantModeCacheEntry{
		revisionUID:   uid,
		handoff:       strings.EqualFold(strings.TrimSpace(mode), "handoff"),
		readyObserved: readyNow,
		expiresAt:     now.Add(grantModeCacheTTL),
	})
}

// ReloadHandoffTLS reconciles agentgateway's configuration and waits for the
// updated generation probe when HandoffTLSStore adds a grant server certificate
// or rotates the client certificate.
func (c *Controller) ReloadHandoffTLS(ctx context.Context) error {
	return c.Sync(ctx)
}

func collectReferencedServices(items []unstructured.Unstructured) map[string]bool {
	referenced := map[string]bool{}
	for i := range items {
		item := &items[i]
		if !acceptsIngressClass(item.GetAnnotations()) || item.GetDeletionTimestamp() != nil {
			continue
		}
		var ing netv1alpha1.Ingress
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &ing); err != nil {
			continue
		}
		for _, rule := range ing.Spec.Rules {
			if rule.HTTP == nil {
				continue
			}
			for _, p := range rule.HTTP.Paths {
				for _, sp := range p.Splits {
					pct := sp.Percent
					if len(p.Splits) == 1 && pct == 0 {
						pct = 100
					}
					if pct <= 0 {
						continue
					}
					ns := sp.ServiceNamespace
					if ns == "" {
						ns = ing.Namespace
					}
					if sp.ServiceName != "" {
						referenced[ns+"/"+sp.ServiceName] = true
					}
				}
			}
		}
	}
	return referenced
}

// Sync reconciles all current Knative Revisions and Ingresses once.
func (c *Controller) Sync(ctx context.Context) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()

	if strings.TrimSpace(c.GenerationProbeURL) == "" {
		return errors.New("agentgateway generation probe URL is required")
	}

	list, err := c.API.Resource(kingressGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list Knative Ingresses: %w", err)
	}
	slices.SortFunc(list.Items, func(a, b unstructured.Unstructured) int {
		if c := cmp.Compare(a.GetNamespace(), b.GetNamespace()); c != 0 {
			return c
		}
		return cmp.Compare(a.GetName(), b.GetName())
	})
	desiredReferenced := collectReferencedServices(list.Items)
	stagedReferenced := make(map[string]bool, len(desiredReferenced)+len(c.liveReferenced))
	for k := range desiredReferenced {
		stagedReferenced[k] = true
	}
	for k := range c.liveReferenced {
		stagedReferenced[k] = true
	}
	for _, pg := range c.pendingGens {
		for k := range pg.referenced {
			stagedReferenced[k] = true
		}
	}

	var revisions map[string]fiberdintegration.RevisionRoute
	var stagedRevisions map[string]fiberdintegration.RevisionRoute
	var revSnap clusterRevisionSnapshot
	if c.SyncRevisions {
		revSnap, err = c.buildClusterRevisions(ctx, stagedReferenced)
		if err != nil {
			return err
		}
		revisions = revSnap.routes
		stagedRevisions = cloneRevisionMap(revSnap.routes)
		if c.latestRevisionUIDs == nil {
			c.latestRevisionUIDs = make(map[string]string)
		}
		for key, uid := range revSnap.uids {
			if uid != "" {
				c.latestRevisionUIDs[key] = uid
			}
		}
		retainOldRev := func(k string, old fiberdintegration.RevisionRoute) {
			if old.Unready || !old.Routed {
				return
			}
			if latestUID := c.latestRevisionUIDs[k]; old.UID != "" && latestUID != "" && old.UID != latestUID {
				return
			}
			// Never overwrite an existing Revision or rebind to a recreated UID.
			if _, exists := stagedRevisions[k]; exists || revSnap.lampyr[k] {
				return
			}
			stagedRevisions[k] = old
		}
		for k, r := range c.liveRevisions {
			retainOldRev(k, r)
		}
		for _, pg := range c.pendingGens {
			for k, r := range pg.revisions {
				retainOldRev(k, r)
			}
		}
	} else {
		revisions = c.Router.Revisions()
	}

	var rules []RouteRule
	seenRuleIDs := map[string]bool{}
	nextOrder := 1
	addRule := func(rule RouteRule) {
		if !seenRuleIDs[rule.ID] {
			seenRuleIDs[rule.ID] = true
			rule.Order = nextOrder
			nextOrder++
			rules = append(rules, rule)
		}
	}
	var sniTLS []SNITLS
	activeCertDirs := map[string]bool{}
	type pendingIngress struct {
		ing     *netv1alpha1.Ingress
		reason  string
		message string
	}
	var toMarkReady []*netv1alpha1.Ingress
	var toMarkPending []pendingIngress

	now := c.now()
	opts := c.Options
	var stagedHandoffCfg HandoffTLSConfig
	if c.HandoffTLS != nil {
		activeUIDs := make(map[string]string, len(revisions)+len(stagedRevisions)+len(revSnap.uids))
		for k, r := range stagedRevisions {
			activeUIDs[k] = r.UID
		}
		for k, r := range revisions {
			activeUIDs[k] = r.UID
		}
		for k, uid := range revSnap.uids {
			if _, ok := activeUIDs[k]; ok && uid != "" {
				activeUIDs[k] = uid
			}
		}
		c.HandoffTLS.RetainRevisionUIDs(activeUIDs)
		hcfg, hErr := c.HandoffTLS.RefreshForSync()
		if hErr != nil {
			log.Printf("refresh handoff client TLS: %v", hErr)
			hcfg = c.HandoffTLS.Config()
		}
		hcfg.DNSEnabled = c.HandoffDNSEnabled
		stagedHandoffCfg = hcfg
		opts.Handoff = &hcfg
	}
	opts.DefaultCert = ""
	opts.DefaultKey = ""
	var defaultCertHosts []string
	var candidateDefaultTLS defaultTLSState
	if defCert, defKey, defHosts, defDir, defErr, ok := c.materializeDefaultTLS(now); defErr != nil {
		return defErr
	} else if ok {
		opts.DefaultCert = defCert
		opts.DefaultKey = defKey
		defaultCertHosts = defHosts
		activeCertDirs[defDir] = true
		candidateDefaultTLS = defaultTLSState{
			certPath: defCert,
			keyPath:  defKey,
			hosts:    slices.Clone(defHosts),
			dirName:  defDir,
		}
	}
	hasDefaultTLS := opts.DefaultCert != "" && opts.DefaultKey != ""

	for i := range list.Items {
		item := &list.Items[i]
		if !acceptsIngressClass(item.GetAnnotations()) {
			continue
		}
		if item.GetDeletionTimestamp() != nil {
			continue
		}
		var ing netv1alpha1.Ingress
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(item.Object, &ing); err != nil {
			log.Printf("decode Knative Ingress %s/%s: %v", item.GetNamespace(), item.GetName(), err)
			continue
		}
		tlsEntries, certDirs, transientErr, tlsErr := c.syncIngressTLS(ctx, &ing, hasDefaultTLS, now)
		if transientErr != nil {
			return transientErr
		}
		if tlsErr != nil {
			log.Printf("sync Knative Ingress TLS %s/%s: %v", ing.Namespace, ing.Name, tlsErr)
			rejectingRules, transientErr, _ := c.extractIngressRules(
				ctx,
				&ing,
				revisions,
				revSnap.ready,
				revSnap.lampyr,
				revSnap.nonLampyr,
			)
			if transientErr != nil {
				return transientErr
			}
			for _, rule := range rejectingRules {
				rule.HTTPRedirect = false
				rule.Splits = nil
				rule.ID = StableRouteID("ing", ing.Namespace, ing.Name, rule)
				addRule(rule)
			}
			toMarkPending = append(toMarkPending, pendingIngress{
				ing:     &ing,
				reason:  "TLSNotReady",
				message: tlsErr.Error(),
			})
			continue
		}
		for _, d := range certDirs {
			activeCertDirs[d] = true
		}
		ingRules, transientErr, targetsReady := c.extractIngressRules(ctx, &ing, revisions, revSnap.ready, revSnap.lampyr, revSnap.nonLampyr)
		if transientErr != nil {
			return transientErr
		}
		for _, r := range ingRules {
			addRule(r)
		}
		sniTLS = append(sniTLS, tlsEntries...)
		if !redirectRulesCoveredByTLS(ingRules, defaultCertHosts, tlsEntries) {
			toMarkPending = append(toMarkPending, pendingIngress{
				ing:     &ing,
				reason:  "TLSNotReady",
				message: "HTTPS redirect requires an external TLS certificate covering every redirected hostname",
			})
		} else if targetsReady {
			toMarkReady = append(toMarkReady, &ing)
		} else {
			toMarkPending = append(toMarkPending, pendingIngress{
				ing:     &ing,
				reason:  "RevisionNotReady",
				message: "target Knative Revision is not ready yet",
			})
		}
	}

	// Direct cluster-local routes for every routed Revision Service alias so
	// direct calls to <revision>.<namespace>.svc.cluster.local also work.
	revKeys := make([]string, 0, len(revisions))
	for key := range revisions {
		revKeys = append(revKeys, key)
	}
	slices.Sort(revKeys)
	for _, key := range revKeys {
		rev := revisions[key]
		if !rev.Routed && !(c.SyncRevisions && (revSnap.active[key] || desiredReferenced[key])) {
			continue
		}
		revH2C := rev.H2C
		if !c.SyncRevisions && !revH2C {
			detectedH2C, transientErr := c.isRevisionBackendH2C(ctx, rev.Namespace, rev.Revision)
			if transientErr != nil {
				return transientErr
			}
			revH2C = detectedH2C
		}
		timeout, _ := time.ParseDuration(rev.Timeout)
		revRule := RouteRule{
			External: false,
			Hostnames: []string{
				fmt.Sprintf("%s.%s.svc.cluster.local", rev.Revision, rev.Namespace),
				fmt.Sprintf("%s.%s.svc", rev.Revision, rev.Namespace),
				fmt.Sprintf("%s.%s", rev.Revision, rev.Namespace),
			},
			PathPrefix: "/",
			Splits: []WeightedSplit{{
				Namespace: rev.Namespace,
				Revision:  rev.Revision,
				H2C:       revH2C,
				Reuse:     rev.Execution.Mode == project.ExecutionReuse,
				Handoff:   rev.Handoff,
				Percent:   100,
			}},
			Timeout: timeout,
			H2C:     revH2C,
		}
		revRule.ID = StableRouteID("rev", rev.Namespace, rev.Revision, revRule)
		addRule(revRule)
	}

	opts.ExtraTLS = sniTLS
	opts.Generation = ""

	if ctx.Err() != nil {
		return ctx.Err()
	}

	seedRendered, err := RenderConfig(opts, rules)
	if err != nil {
		return err
	}
	gen := ConfigGeneration(seedRendered)
	opts.Generation = gen
	rendered, err := RenderConfig(opts, rules)
	if err != nil {
		return err
	}
	if c.SyncRevisions {
		c.Router.SetRevisions(stagedRevisions)
	}
	retainedRules := make([]RouteRule, 0, len(c.liveRules))
	retainedRules = append(retainedRules, c.liveRules...)
	retainedCertDirs := cloneBoolMap(c.liveCertDirs)
	for _, pg := range c.pendingGens {
		retainedRules = append(retainedRules, pg.rules...)
		for k := range pg.certDirs {
			retainedCertDirs[k] = true
		}
	}
	keepCertDirs := cloneBoolMap(retainedCertDirs)
	for k := range activeCertDirs {
		keepCertDirs[k] = true
	}
	c.Table.Stage(retainedRules, rules)
	changed, err := WriteAtomic(c.ConfigPath, rendered)
	if err != nil {
		c.Table.Stage(retainedRules, nil)
		c.pruneStaleCertDirs(retainedCertDirs)
		return fmt.Errorf("write agentgateway config %s: %w", c.ConfigPath, err)
	}
	if changed {
		c.lastReadyGen = ""
	}
	routedHere := cloneBoolMap(desiredReferenced)
	for k, r := range revisions {
		if r.Routed && !r.Unready {
			routedHere[k] = true
		}
	}
	snapEntry := stagedGeneration{
		gen:        gen,
		rules:      slices.Clone(rules),
		certDirs:   cloneBoolMap(activeCertDirs),
		referenced: routedHere,
		revisions:  cloneRevisionMap(revSnap.routes),
	}
	for i := range c.pendingGens {
		if c.pendingGens[i].gen == gen {
			c.pendingGens = slices.Delete(c.pendingGens, i, i+1)
			break
		}
	}
	c.pendingGens = append(c.pendingGens, snapEntry)
	c.pruneStaleCertDirs(keepCertDirs)

	if changed || gen != c.lastReadyGen {
		if err := c.waitAgentgatewayReady(ctx, gen); err != nil {
			return err
		}
		c.lastReadyGen = gen
	}
	c.hasConfirmedGen = true
	if c.HandoffTLS != nil {
		c.HandoffTLS.MarkGenerationConfirmed(stagedHandoffCfg)
	}
	c.pendingGens = nil
	c.liveRules = slices.Clone(rules)
	c.liveCertDirs = cloneBoolMap(activeCertDirs)
	c.liveDefaultTLS = candidateDefaultTLS
	c.liveReferenced = routedHere
	c.liveRevisions = cloneRevisionMap(revSnap.routes)
	if c.SyncRevisions {
		finalRoutes := make(map[string]fiberdintegration.RevisionRoute, len(revSnap.routes))
		finalRouted := cloneBoolMap(desiredReferenced)
		for k, r := range revSnap.routes {
			wantRouted := revSnap.ready[k] && (revSnap.active[k] || desiredReferenced[k])
			r.Routed = wantRouted
			if wantRouted {
				finalRouted[k] = true
			}
			finalRoutes[k] = r
		}
		c.Router.SetRevisions(finalRoutes)
		c.liveReferenced = finalRouted
		c.liveRevisions = cloneRevisionMap(finalRoutes)
		// Superseded UIDs are only needed while a generation is unconfirmed,
		// so reset the history to the confirmed Revision snapshot.
		confirmedUIDs := make(map[string]string, len(revSnap.uids))
		for key, uid := range revSnap.uids {
			if uid != "" {
				confirmedUIDs[key] = uid
			}
		}
		c.latestRevisionUIDs = confirmedUIDs
	}
	c.Table.Replace(rules)
	c.pruneStaleCertDirs(activeCertDirs)
	c.Router.SetReady(true)

	pubDomain := c.PublicDomain
	if pubDomain == "" {
		pubDomain = PublicServiceDomain
	}
	privDomain := c.PrivateDomain
	if privDomain == "" {
		privDomain = PrivateServiceDomain
	}
	publicLB := []netv1alpha1.LoadBalancerIngressStatus{{DomainInternal: pubDomain}}
	privateLB := []netv1alpha1.LoadBalancerIngressStatus{{DomainInternal: privDomain}}

	for _, ing := range toMarkReady {
		if err := c.ensureIngressReady(ctx, ing, publicLB, privateLB); err != nil {
			log.Printf("update Knative Ingress status %s/%s: %v", ing.Namespace, ing.Name, err)
		}
	}
	for _, p := range toMarkPending {
		if err := c.ensureIngressPending(ctx, p.ing, p.reason, p.message, publicLB, privateLB); err != nil {
			log.Printf("update pending Knative Ingress status %s/%s: %v", p.ing.Namespace, p.ing.Name, err)
		}
	}
	return nil
}

func isValidDNSLabel(label string) bool {
	if label == "" {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		if c == '-' && i != 0 {
			continue
		}
		if c == '_' {
			continue
		}
		return false
	}
	return true
}

func usableCertDNSNames(dnsNames []string) []string {
	var out []string
	for _, dns := range dnsNames {
		if dns == "" || dns == "*" || isReservedProbeHost(dns) {
			continue
		}
		if net.ParseIP(dns) != nil {
			continue
		}
		if strings.HasPrefix(dns, ".") || strings.HasSuffix(dns, ".") {
			continue
		}
		labels := strings.Split(dns, ".")
		if strings.Contains(dns, "*") {
			if len(labels) < 2 || labels[0] != "*" {
				continue
			}
			valid := true
			for _, l := range labels[1:] {
				if !isValidDNSLabel(l) {
					valid = false
					break
				}
			}
			if !valid {
				continue
			}
		} else {
			valid := true
			for _, l := range labels {
				if !isValidDNSLabel(l) {
					valid = false
					break
				}
			}
			if !valid {
				continue
			}
		}
		out = append(out, dns)
	}
	return dedupeTLSNames(out)
}

func (c *Controller) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func parseAndCheckCertChain(rawCerts [][]byte, now time.Time) (*x509.Certificate, error, bool) {
	if len(rawCerts) == 0 {
		return nil, errors.New("certificate chain is empty"), false
	}
	var leaf *x509.Certificate
	timeValid := true
	for i, raw := range rawCerts {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, err, false
		}
		if i == 0 {
			leaf = cert
			hasEKUExtension := len(cert.ExtKeyUsage) > 0 || len(cert.UnknownExtKeyUsage) > 0
			allowsServerAuth := slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) ||
				slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
			if hasEKUExtension && !allowsServerAuth {
				return nil, errors.New("certificate extended key usage does not permit TLS server authentication"), false
			}
		}
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			timeValid = false
		}
	}
	return leaf, nil, timeValid
}

func (c *Controller) certsBaseDir() string {
	if c.CertsDir != "" {
		return c.CertsDir
	}
	if c.ConfigPath != "" {
		return filepath.Join(filepath.Dir(c.ConfigPath), ".lampyr-certs")
	}
	return ""
}

func (c *Controller) retainConfirmedDefaultTLS(now time.Time, cause error) (string, string, []string, string, error, bool) {
	if c.liveDefaultTLS.dirName != "" && fileExists(c.liveDefaultTLS.certPath) && fileExists(c.liveDefaultTLS.keyPath) {
		certBytes, cErr := os.ReadFile(c.liveDefaultTLS.certPath)
		keyBytes, kErr := os.ReadFile(c.liveDefaultTLS.keyPath)
		if cErr == nil && kErr == nil {
			if pair, pErr := tls.X509KeyPair(certBytes, keyBytes); pErr == nil {
				if _, chErr, timeValid := parseAndCheckCertChain(pair.Certificate, now); chErr == nil {
					log.Printf("retain confirmed default TLS certificate during source rotation (%v)", cause)
					var hosts []string
					if timeValid {
						hosts = slices.Clone(c.liveDefaultTLS.hosts)
					}
					return c.liveDefaultTLS.certPath, c.liveDefaultTLS.keyPath, hosts, c.liveDefaultTLS.dirName, nil, true
				}
			}
		}
	}
	return "", "", nil, "", cause, false
}

func (c *Controller) materializeDefaultTLS(now time.Time) (string, string, []string, string, error, bool) {
	srcCert := c.DefaultCert
	srcKey := c.DefaultKey
	if srcCert == "" || srcKey == "" {
		srcCert = c.Options.DefaultCert
		srcKey = c.Options.DefaultKey
	}
	if srcCert == "" && srcKey == "" {
		return "", "", nil, "", nil, false
	}
	certExists := fileExists(srcCert)
	keyExists := fileExists(srcKey)
	if !certExists || !keyExists {
		if !certExists && !keyExists && c.liveDefaultTLS.dirName == "" {
			return "", "", nil, "", nil, false
		}
		return c.retainConfirmedDefaultTLS(now, fmt.Errorf("default TLS files incomplete (%s exists=%t, %s exists=%t)", srcCert, certExists, srcKey, keyExists))
	}
	certBytes, err := os.ReadFile(srcCert)
	if err != nil {
		if os.IsNotExist(err) && c.liveDefaultTLS.dirName == "" {
			return "", "", nil, "", nil, false
		}
		return c.retainConfirmedDefaultTLS(now, fmt.Errorf("read default TLS cert %s: %w", srcCert, err))
	}
	keyBytes, err := os.ReadFile(srcKey)
	if err != nil {
		if os.IsNotExist(err) && c.liveDefaultTLS.dirName == "" {
			return "", "", nil, "", nil, false
		}
		return c.retainConfirmedDefaultTLS(now, fmt.Errorf("read default TLS key %s: %w", srcKey, err))
	}
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil || len(pair.Certificate) == 0 {
		if err != nil {
			return c.retainConfirmedDefaultTLS(now, fmt.Errorf("load default TLS keypair: %w", err))
		}
		return c.retainConfirmedDefaultTLS(now, errors.New("default TLS certificate chain is empty"))
	}
	leaf, err, timeValid := parseAndCheckCertChain(pair.Certificate, now)
	if err != nil {
		return c.retainConfirmedDefaultTLS(now, fmt.Errorf("parse default TLS certificate: %w", err))
	}
	if !timeValid {
		if certPath, keyPath, hosts, dirName, _, retained := c.retainConfirmedDefaultTLS(now, errors.New("default TLS certificate is expired or not yet valid")); retained {
			return certPath, keyPath, hosts, dirName, nil, true
		}
	}
	baseDir := c.certsBaseDir()
	if baseDir == "" {
		return "", "", nil, "", errors.New("default TLS requires certs directory or config path"), false
	}
	dirName := certDirKey("_default", "default", certBytes, keyBytes)
	dir := filepath.Join(baseDir, dirName)
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	if _, err := writeAtomicMode(certPath, certBytes, 0o644, 0o700); err != nil {
		return "", "", nil, "", fmt.Errorf("write default TLS cert: %w", err), false
	}
	if _, err := writeAtomicMode(keyPath, keyBytes, 0o600, 0o700); err != nil {
		return "", "", nil, "", fmt.Errorf("write default TLS key: %w", err), false
	}
	var hosts []string
	if timeValid {
		hosts = usableCertDNSNames(leaf.DNSNames)
	}
	return certPath, keyPath, hosts, dirName, nil, true
}

func redirectRulesCoveredByTLS(rules []RouteRule, defaultCertHosts []string, tlsEntries []SNITLS) bool {
	availCertHosts := slices.Clone(defaultCertHosts)
	for _, te := range tlsEntries {
		if !te.InternalOnly && strings.TrimSpace(te.Hostname) != "" {
			availCertHosts = append(availCertHosts, te.Hostname)
		}
	}
	for _, r := range rules {
		if !r.External || !r.HTTPRedirect {
			continue
		}
		if len(availCertHosts) == 0 || len(r.Hostnames) == 0 {
			return false
		}
		for _, rh := range r.Hostnames {
			if !certCoversRequestedHost(availCertHosts, rh) {
				return false
			}
		}
	}
	return true
}

func (c *Controller) isProjectedLampyrBackend(ctx context.Context, namespace, name string) (bool, error) {
	if c.API == nil || namespace == "" || name == "" {
		return true, nil
	}
	if revRaw, err := c.API.Resource(revisionGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{}); err == nil {
		return strings.TrimSpace(revRaw.GetAnnotations()["lampyr.dev/fiberd-template"]) != "", nil
	} else if !apierrors.IsNotFound(err) {
		return false, fmt.Errorf("get Revision %s/%s: %w", namespace, name, err)
	}
	svcRaw, err := c.API.Resource(serviceGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, fmt.Errorf("get Service %s/%s: %w", namespace, name, err)
	}
	var svc corev1.Service
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(svcRaw.Object, &svc); err != nil {
		return false, nil
	}
	extName := strings.ToLower(strings.TrimSpace(svc.Spec.ExternalName))
	if svc.Labels["app.kubernetes.io/managed-by"] == "lampyr" ||
		strings.HasPrefix(extName, "fiber-router.") ||
		strings.HasPrefix(extName, "fiber-router-h2c.") {
		return true, nil
	}
	return false, nil
}

func (c *Controller) isRevisionBackendH2C(ctx context.Context, namespace, revision string) (bool, error) {
	if c.API == nil || namespace == "" || revision == "" {
		return false, nil
	}
	raw, err := c.API.Resource(serviceGVR).Namespace(namespace).Get(ctx, revision, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get Revision Service %s/%s: %w", namespace, revision, err)
	}
	var svc corev1.Service
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw.Object, &svc); err != nil {
		return false, nil
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(svc.Spec.ExternalName)), "fiber-router-h2c.") {
		return true, nil
	}
	for _, p := range svc.Spec.Ports {
		if p.Protocol != "" && p.Protocol != corev1.ProtocolTCP {
			continue
		}
		if p.Port == 81 || isServicePortH2C(p) {
			return true, nil
		}
	}
	return false, nil
}

func isServicePortH2C(p corev1.ServicePort) bool {
	return isH2CPortName(p.Name) || (p.AppProtocol != nil && (strings.EqualFold(*p.AppProtocol, "kubernetes.io/h2c") || strings.EqualFold(*p.AppProtocol, "h2c")))
}

func (c *Controller) resolveServicePort(ctx context.Context, namespace, serviceName string, sp intstr.IntOrString) (int, bool, error, bool) {
	raw, err := c.API.Resource(serviceGVR).Namespace(namespace).Get(ctx, serviceName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return 0, false, nil, false
		}
		return 0, false, fmt.Errorf("get Service %s/%s: %w", namespace, serviceName, err), false
	}
	var svc corev1.Service
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw.Object, &svc); err != nil {
		return 0, false, nil, false
	}
	if sp.Type == intstr.String && sp.StrVal != "" {
		for _, p := range svc.Spec.Ports {
			if p.Protocol != "" && p.Protocol != corev1.ProtocolTCP {
				continue
			}
			if p.Name == sp.StrVal && p.Port > 0 {
				return int(p.Port), isServicePortH2C(p), nil, true
			}
		}
		return 0, false, nil, false
	}
	wantPort := int(sp.IntVal)
	if wantPort <= 0 {
		wantPort = 80
	}
	if svc.Spec.Type == corev1.ServiceTypeExternalName && len(svc.Spec.Ports) == 0 {
		return wantPort, false, nil, true
	}
	for _, p := range svc.Spec.Ports {
		if p.Protocol != "" && p.Protocol != corev1.ProtocolTCP {
			continue
		}
		if int(p.Port) == wantPort {
			return wantPort, isServicePortH2C(p), nil, true
		}
	}
	return 0, false, nil, false
}

func (c *Controller) extractIngressRules(
	ctx context.Context,
	ing *netv1alpha1.Ingress,
	revisions map[string]fiberdintegration.RevisionRoute,
	readyRevs map[string]bool,
	knownLampyr map[string]bool,
	knownNonLampyr map[string]bool,
) ([]RouteRule, error, bool) {
	var out []RouteRule
	targetsReady := true
	seenIDs := map[string]bool{}
	for ruleIdx, rule := range ing.Spec.Rules {
		if rule.HTTP == nil {
			continue
		}
		external := rule.Visibility != netv1alpha1.IngressVisibilityClusterLocal
		hasSpecifiedHosts := false
		for _, rh := range rule.Hosts {
			if strings.TrimSpace(rh) != "" {
				hasSpecifiedHosts = true
				break
			}
		}
		hostnames := expandHosts(rule.Hosts)
		if hasSpecifiedHosts && len(hostnames) == 0 {
			targetsReady = false
			continue
		}
		if !hasSpecifiedHosts {
			hostnames = []string{"*"}
		}
		// Ensure earlier wildcard rules also enter the exact-host lookup bucket
		// for any matching exact host declared on a later rule of this Ingress.
		if len(hostnames) > 0 {
			seenHost := make(map[string]bool, len(hostnames))
			var wildcards []string
			for _, h := range hostnames {
				norm := strings.ToLower(h)
				seenHost[norm] = true
				if h == "*" || strings.HasPrefix(norm, "*.") {
					wildcards = append(wildcards, norm)
				}
			}
			if len(wildcards) > 0 {
				for _, laterRule := range ing.Spec.Rules[ruleIdx+1:] {
					for _, lh := range expandHosts(laterRule.Hosts) {
						lnorm := strings.ToLower(lh)
						if lh == "*" || strings.HasPrefix(lnorm, "*.") || seenHost[lnorm] {
							continue
						}
						for _, wc := range wildcards {
							if dnsPatternMatches(wc, lnorm) {
								seenHost[lnorm] = true
								hostnames = append(hostnames, lh)
								break
							}
						}
					}
				}
			}
		}
		for _, httpPath := range rule.HTTP.Paths {
			var splits []WeightedSplit
			var maxTimeout time.Duration
			allH2C := true
			anyH2C := false
			pathIncomplete := false
			for _, split := range httpPath.Splits {
				ns := split.ServiceNamespace
				if ns == "" {
					ns = ing.Namespace
				}
				revName := split.ServiceName
				percent := split.Percent
				if len(httpPath.Splits) == 1 && percent == 0 {
					percent = 100
				}
				if percent <= 0 {
					continue
				}
				knativePortH2C := split.ServicePort.IntVal == 81 || isH2CPortName(split.ServicePort.StrVal)
				var splitH2C bool
				var splitReuse bool
				var splitHandoff bool
				key := ns + "/" + revName
				_, hasKnativeRevHeader := split.AppendHeaders["Knative-Serving-Revision"]
				if !hasKnativeRevHeader {
					_, hasKnativeRevHeader = httpPath.AppendHeaders["Knative-Serving-Revision"]
				}
				isPendingLampyr := knownLampyr[key] || (c.SyncRevisions && hasKnativeRevHeader && !knownNonLampyr[key])
				if !isPendingLampyr && !c.SyncRevisions && hasKnativeRevHeader {
					if _, knownRoute := revisions[key]; !knownRoute {
						var projErr error
						isPendingLampyr, projErr = c.isProjectedLampyrBackend(ctx, ns, revName)
						if projErr != nil {
							return nil, projErr, false
						}
					}
				}
				var serviceHost string
				if rev, ok := revisions[key]; ok {
					splitH2C = knativePortH2C
					if c.SyncRevisions {
						// Authoritative protocol from the watched Kubernetes Revision
						// overrides any single-port rollout simplification on KIngress splits.
						splitH2C = rev.H2C
					} else if rev.H2C {
						splitH2C = true
					}
					splitReuse = rev.Execution.Mode == project.ExecutionReuse
					splitHandoff = rev.Handoff
					if !rev.Routed || (c.SyncRevisions && !readyRevs[key]) {
						targetsReady = false
					}
					if d, err := time.ParseDuration(rev.Timeout); err == nil && d > maxTimeout {
						maxTimeout = d
					}
				} else if isPendingLampyr {
					splitH2C = knativePortH2C
					targetsReady = false
				} else {
					port, portH2C, transientErr, ok := c.resolveServicePort(ctx, ns, revName, split.ServicePort)
					if transientErr != nil {
						return nil, transientErr, false
					}
					if !ok {
						targetsReady = false
						pathIncomplete = true
						break
					}
					splitH2C = isH2CPortName(split.ServicePort.StrVal) || portH2C || (hasKnativeRevHeader && knativePortH2C)
					serviceHost = fmt.Sprintf("%s.%s.svc.cluster.local:%d", revName, ns, port)
				}
				if splitH2C {
					anyH2C = true
				} else {
					allH2C = false
				}
				splits = append(splits, WeightedSplit{
					Namespace:     ns,
					Revision:      revName,
					ServiceHost:   serviceHost,
					H2C:           splitH2C,
					Reuse:         splitReuse,
					Handoff:       splitHandoff,
					Percent:       percent,
					AppendHeaders: split.AppendHeaders,
				})
			}
			if pathIncomplete || len(splits) == 0 {
				// Preserve a rejecting RouteRule (Splits == nil -> 503) at this exact
				// rule/path precedence position so requests matching an unresolved path
				// never fall through to a broader later rule while targetsReady=false.
				targetsReady = false
				splits = nil
				anyH2C = false
				allH2C = false
			}
			h2c := anyH2C && allH2C
			headers := make(map[string]string, len(httpPath.Headers))
			for k, match := range httpPath.Headers {
				headers[k] = match.Exact
			}
			isACME := strings.HasPrefix(httpPath.Path, "/.well-known/acme-challenge/")
			candidate := RouteRule{
				Group:        ing.Namespace + "/" + ing.Name,
				External:     external,
				HTTPRedirect: external && !isACME && ing.Spec.HTTPOption == netv1alpha1.HTTPOptionRedirected,
				Hostnames:    hostnames,
				PathPrefix:   httpPath.Path,
				Headers:      headers,
				Append:       httpPath.AppendHeaders,
				RewriteHost:  httpPath.RewriteHost,
				Splits:       splits,
				Timeout:      maxTimeout,
				H2C:          h2c,
			}
			candidate.ID = StableRouteID("ing", ing.Namespace, ing.Name, candidate)
			if seenIDs[candidate.ID] {
				continue
			}
			seenIDs[candidate.ID] = true
			out = append(out, candidate)
		}
	}
	return out, nil, targetsReady
}

func isReservedProbeHost(host string) bool {
	return strings.EqualFold(strings.TrimSpace(host), ConfigProbeHost)
}

func dedupeTLSNames(hosts []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || isReservedProbeHost(h) || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

func expandHosts(hosts []string) []string {
	var cleaned []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || isReservedProbeHost(h) {
			continue
		}
		cleaned = append(cleaned, h)
	}
	if len(cleaned) == 0 {
		return nil
	}
	expanded := knativeingress.ExpandedHosts(sets.New(cleaned...))
	var out []string
	for _, h := range sets.List(expanded) {
		if !isReservedProbeHost(h) {
			out = append(out, h)
		}
	}
	return out
}

func stableSNIName(namespace, name string, idx, hostIdx int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%d", namespace, name, idx, hostIdx)))
	return "sni-" + hex.EncodeToString(sum[:8])
}

func certDirKey(namespace, name string, certBytes, keyBytes []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00", namespace, name)
	_, _ = h.Write(certBytes)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(keyBytes)
	return "tls-" + hex.EncodeToString(h.Sum(nil)[:12])
}

func (c *Controller) syncIngressTLS(ctx context.Context, ing *netv1alpha1.Ingress, _ bool, now time.Time) ([]SNITLS, []string, error, error) {
	if len(ing.Spec.TLS) == 0 {
		return nil, nil, nil, nil
	}
	if c.CertsDir == "" {
		return nil, nil, nil, fmt.Errorf("SNI TLS requested on %s/%s without a configured certs directory", ing.Namespace, ing.Name)
	}
	type candidateSNI struct {
		sni          SNITLS
		fromWildcard bool
	}
	var candidates []candidateSNI
	var dirs []string
	for idx, tlsSpec := range ing.Spec.TLS {
		ns := tlsSpec.SecretNamespace
		if ns == "" {
			ns = ing.Namespace
		}
		if ns != ing.Namespace {
			return nil, nil, nil, fmt.Errorf("cross-namespace TLS secret %s/%s is not permitted on %s/%s", ns, tlsSpec.SecretName, ing.Namespace, ing.Name)
		}
		if tlsSpec.SecretName == "" {
			return nil, nil, nil, fmt.Errorf("TLS entry %d on %s/%s has an empty secretName", idx, ing.Namespace, ing.Name)
		}
		certPath, keyPath, certHosts, dirName, transientErr, ok := c.materializeTLSSecret(ctx, ns, tlsSpec.SecretName, now)
		if transientErr != nil {
			return nil, nil, transientErr, nil
		}
		if !ok {
			return nil, nil, nil, fmt.Errorf("TLS secret %s/%s is missing or invalid", ns, tlsSpec.SecretName)
		}
		dirs = append(dirs, dirName)
		hasExplicitTLSHosts := hasNonEmptyString(tlsSpec.Hosts)
		hosts := dedupeTLSNames(tlsSpec.Hosts)
		directExact := map[string]bool{}
		if hasExplicitTLSHosts && len(hosts) == 0 {
			return nil, nil, nil, fmt.Errorf("TLS entry %d on %s/%s specifies only reserved hostnames", idx, ing.Namespace, ing.Name)
		}
		if hasExplicitTLSHosts {
			for _, h := range hosts {
				if !strings.HasPrefix(strings.ToLower(h), "*.") {
					directExact[strings.ToLower(h)] = true
				}
			}
			validCertHosts := dedupeTLSNames(certHosts)
			for _, h := range hosts {
				if !certCoversRequestedHost(validCertHosts, h) {
					return nil, nil, nil, fmt.Errorf("TLS secret %s/%s does not cover requested host %q", ns, tlsSpec.SecretName, h)
				}
			}
			var explicitCovered []string
			for _, rule := range ing.Spec.Rules {
				for _, rh := range expandHosts(rule.Hosts) {
					if rh == "*" {
						continue
					}
					for _, h := range hosts {
						if narrow, ok := narrowerHostIntersection(rh, h); ok {
							explicitCovered = append(explicitCovered, narrow)
						}
					}
				}
			}
			hosts = dedupeTLSNames(append(hosts, explicitCovered...))
		}
		if !hasExplicitTLSHosts {
			for _, ch := range certHosts {
				if !strings.HasPrefix(strings.ToLower(ch), "*.") {
					directExact[strings.ToLower(ch)] = true
				}
			}
			hasCatchAllRule := false
			var ruleHosts []string
			for _, rule := range ing.Spec.Rules {
				hadSpecified := hasNonEmptyString(rule.Hosts)
				rh := expandHosts(rule.Hosts)
				if hadSpecified && len(rh) == 0 {
					continue
				}
				if !hadSpecified || slices.Contains(rh, "*") {
					hasCatchAllRule = true
				}
				ruleHosts = append(ruleHosts, rh...)
			}
			ruleHosts = dedupeTLSNames(ruleHosts)
			var covered []string
			for _, rh := range ruleHosts {
				if rh == "*" {
					continue
				}
				for _, ch := range certHosts {
					if narrow, ok := narrowerHostIntersection(rh, ch); ok {
						covered = append(covered, narrow)
					}
				}
			}
			covered = dedupeTLSNames(covered)
			if hasCatchAllRule {
				hosts = dedupeTLSNames(append(slices.Clone(certHosts), covered...))
			} else if len(covered) > 0 {
				hosts = covered
			} else {
				return nil, nil, nil, fmt.Errorf("TLS secret %s/%s does not cover any rule host on %s/%s", ns, tlsSpec.SecretName, ing.Namespace, ing.Name)
			}
		}
		for hostIdx, host := range hosts {
			norm := strings.ToLower(host)
			isSynthesizedExact := !strings.HasPrefix(norm, "*.") && !directExact[norm]
			candidates = append(candidates, candidateSNI{
				sni: SNITLS{
					Name:         stableSNIName(ing.Namespace, ing.Name, idx, hostIdx),
					Hostname:     host,
					CertFile:     certPath,
					KeyFile:      keyPath,
					InternalOnly: sniHostIsInternalOnly(ing, host),
				},
				fromWildcard: isSynthesizedExact,
			})
		}
	}
	hasDirectExact := map[string]bool{}
	for _, cand := range candidates {
		norm := strings.ToLower(cand.sni.Hostname)
		if !cand.fromWildcard && !strings.HasPrefix(norm, "*.") {
			hasDirectExact[norm] = true
		}
	}
	out := make([]SNITLS, 0, len(candidates))
	for _, cand := range candidates {
		if cand.fromWildcard && hasDirectExact[strings.ToLower(cand.sni.Hostname)] {
			continue
		}
		out = append(out, cand.sni)
	}
	return out, dirs, nil, nil
}

func certCoversRequestedHost(certHosts []string, requested string) bool {
	rn := strings.ToLower(strings.TrimSpace(requested))
	if rn == "" {
		return false
	}
	if rn == "*" {
		return false
	}
	rWild := strings.HasPrefix(rn, "*.")
	for _, ch := range certHosts {
		cn := strings.ToLower(strings.TrimSpace(ch))
		if cn == "" {
			continue
		}
		if rn == cn {
			return true
		}
		if !rWild && strings.HasPrefix(cn, "*.") && x509WildcardMatches(cn, rn) {
			return true
		}
	}
	return false
}

func x509WildcardMatches(certWildcard, exactHost string) bool {
	if !strings.HasPrefix(certWildcard, "*.") {
		return certWildcard == exactHost
	}
	suffix := certWildcard[1:]
	if !strings.HasSuffix(exactHost, suffix) || len(exactHost) <= len(suffix) {
		return false
	}
	leftLabel := exactHost[:len(exactHost)-len(suffix)]
	return !strings.Contains(leftLabel, ".")
}

func narrowerHostIntersection(ruleHost, certHost string) (string, bool) {
	rn := strings.ToLower(strings.TrimSpace(ruleHost))
	cn := strings.ToLower(strings.TrimSpace(certHost))
	if rn == "" || cn == "" || rn == "*" || cn == "*" {
		return "", false
	}
	rWild := strings.HasPrefix(rn, "*.")
	cWild := strings.HasPrefix(cn, "*.")
	if !rWild && !cWild {
		if rn == cn {
			return ruleHost, true
		}
		return "", false
	}
	if rWild && !cWild {
		if dnsPatternMatches(rn, cn) {
			return certHost, true
		}
		return "", false
	}
	if !rWild && cWild {
		if x509WildcardMatches(cn, rn) {
			return ruleHost, true
		}
		return "", false
	}
	// Both are wildcards: certHost (*.suffix) only authenticates single-label
	// children of suffix, so it is usable only when ruleHost covers certHost.
	if dnsPatternMatches(rn, cn) {
		return certHost, true
	}
	return "", false
}

func dnsPatternMatches(pattern, candidate string) bool {
	if pattern == "" || candidate == "" {
		return false
	}
	if pattern == "*" || candidate == "*" || pattern == candidate {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:]
		return strings.HasSuffix(candidate, suffix) && len(candidate) > len(suffix)
	}
	return false
}

func sniPatternOverlapsRuleHosts(sniHost string, ruleHosts []string) bool {
	sniNorm := strings.ToLower(strings.TrimSpace(sniHost))
	for _, raw := range ruleHosts {
		rh := strings.ToLower(strings.TrimSpace(raw))
		if dnsPatternMatches(sniNorm, rh) || dnsPatternMatches(rh, sniNorm) {
			return true
		}
	}
	return false
}

func hasNonEmptyString(list []string) bool {
	for _, s := range list {
		if strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

func sniHostIsInternalOnly(ing *netv1alpha1.Ingress, host string) bool {
	var externalHosts, internalHosts []string
	hasExternalRule := false
	hasExternalCatchAll := false
	for _, rule := range ing.Spec.Rules {
		hadSpecified := hasNonEmptyString(rule.Hosts)
		rh := expandHosts(rule.Hosts)
		if hadSpecified && len(rh) == 0 {
			continue
		}
		if rule.Visibility != netv1alpha1.IngressVisibilityClusterLocal {
			hasExternalRule = true
			if len(rh) == 0 || slices.Contains(rh, "*") {
				hasExternalCatchAll = true
			}
			for _, eh := range rh {
				if eh != "*" {
					externalHosts = append(externalHosts, eh)
				}
			}
		} else {
			internalHosts = append(internalHosts, rh...)
		}
	}
	if !hasExternalRule {
		return true
	}
	if strings.TrimSpace(host) == "" {
		return !hasExternalCatchAll && len(internalHosts) > 0
	}
	sniNorm := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(sniNorm, "*.") {
		for _, rawEH := range externalHosts {
			eh := strings.ToLower(strings.TrimSpace(rawEH))
			if dnsPatternMatches(eh, sniNorm) {
				return false
			}
		}
		if !hasExternalCatchAll {
			return true
		}
		for _, rawIH := range internalHosts {
			ih := strings.ToLower(strings.TrimSpace(rawIH))
			if dnsPatternMatches(sniNorm, ih) || dnsPatternMatches(ih, sniNorm) {
				return true
			}
		}
		return false
	}
	if sniPatternOverlapsRuleHosts(host, externalHosts) {
		return false
	}
	if sniPatternOverlapsRuleHosts(host, internalHosts) {
		return true
	}
	return !hasExternalCatchAll
}

func (c *Controller) materializeTLSSecret(ctx context.Context, namespace, name string, now time.Time) (string, string, []string, string, error, bool) {
	if namespace == "" || name == "" {
		return "", "", nil, "", nil, false
	}
	raw, err := c.API.Resource(secretGVR).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return "", "", nil, "", nil, false
		}
		return "", "", nil, "", fmt.Errorf("get TLS secret %s/%s: %w", namespace, name, err), false
	}
	var secret corev1.Secret
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw.Object, &secret); err != nil {
		return "", "", nil, "", nil, false
	}
	certBytes := secret.Data[corev1.TLSCertKey]
	keyBytes := secret.Data[corev1.TLSPrivateKeyKey]
	if len(certBytes) == 0 || len(keyBytes) == 0 {
		return "", "", nil, "", nil, false
	}
	pair, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil || len(pair.Certificate) == 0 {
		return "", "", nil, "", nil, false
	}
	leaf, err, timeValid := parseAndCheckCertChain(pair.Certificate, now)
	if err != nil || !timeValid {
		return "", "", nil, "", nil, false
	}
	certHosts := usableCertDNSNames(leaf.DNSNames)
	if len(certHosts) == 0 {
		return "", "", nil, "", nil, false
	}
	dirName := certDirKey(namespace, name, certBytes, keyBytes)
	dir := filepath.Join(c.CertsDir, dirName)
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	if _, err := writeAtomicMode(certPath, certBytes, 0o644, 0o700); err != nil {
		return "", "", nil, "", fmt.Errorf("write TLS cert %s/%s: %w", namespace, name, err), false
	}
	if _, err := writeAtomicMode(keyPath, keyBytes, 0o600, 0o700); err != nil {
		return "", "", nil, "", fmt.Errorf("write TLS key %s/%s: %w", namespace, name, err), false
	}
	return certPath, keyPath, certHosts, dirName, nil, true
}

func (c *Controller) pruneStaleCertDirs(active map[string]bool) {
	baseDir := c.certsBaseDir()
	if !c.hasConfirmedGen || baseDir == "" {
		return
	}
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "tls-") {
			continue
		}
		if !active[entry.Name()] {
			_ = os.RemoveAll(filepath.Join(baseDir, entry.Name()))
		}
	}
}

func (c *Controller) waitAgentgatewayReady(ctx context.Context, gen string) error {
	if strings.TrimSpace(c.GenerationProbeURL) == "" {
		return errors.New("agentgateway generation probe URL is required")
	}
	if gen == "" {
		return errors.New("agentgateway config generation is empty")
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	waitBudget := c.ProbeWaitTimeout
	if waitBudget <= 0 {
		waitBudget = 10 * time.Second
	}
	deadline := time.Now().Add(waitBudget)
	waitCtx, cancelWait := context.WithDeadline(ctx, deadline)
	defer cancelWait()
	for {
		readyOK := c.ReadinessURL == ""
		if !readyOK {
			reqCtx, cancelReq := context.WithTimeout(waitCtx, 2*time.Second)
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.ReadinessURL, nil)
			if err != nil {
				cancelReq()
				return err
			}
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				readyOK = resp.StatusCode == http.StatusOK
			}
			cancelReq()
		}
		genOK := c.GenerationProbeURL == "" || gen == ""
		var lastErr error
		if readyOK && !genOK {
			probeURL := strings.TrimRight(c.GenerationProbeURL, "/") + "/__lampyr_config_gen/" + gen + "/"
			reqCtx, cancelReq := context.WithTimeout(waitCtx, 2*time.Second)
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probeURL, nil)
			if err != nil {
				cancelReq()
				return err
			}
			req.Host = ConfigProbeHost
			resp, err := client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				genOK = resp.StatusCode == http.StatusOK
			} else {
				lastErr = err
			}
			cancelReq()
		}
		if readyOK && genOK {
			return nil
		}
		if !time.Now().Before(deadline) || ctx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if lastErr != nil {
				return fmt.Errorf("agentgateway config %s is not active yet: %w", gen, lastErr)
			}
			return fmt.Errorf("agentgateway is not ready (gen=%s)", gen)
		}
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if lastErr != nil {
				return fmt.Errorf("agentgateway config %s is not active yet: %w", gen, lastErr)
			}
			return fmt.Errorf("agentgateway is not ready (gen=%s)", gen)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (c *Controller) ensureIngressReady(
	ctx context.Context,
	ing *netv1alpha1.Ingress,
	publicLB, privateLB []netv1alpha1.LoadBalancerIngressStatus,
) error {
	desired := ing.DeepCopy()
	desired.Status.InitializeConditions()
	desired.Status.ObservedGeneration = desired.Generation
	desired.Status.MarkNetworkConfigured()
	desired.Status.MarkLoadBalancerReady(publicLB, privateLB)

	if ing.Status.ObservedGeneration == desired.Status.ObservedGeneration &&
		ing.Status.GetCondition(netv1alpha1.IngressConditionReady).IsTrue() &&
		ing.Status.PublicLoadBalancer != nil &&
		ing.Status.PrivateLoadBalancer != nil &&
		slices.Equal(ing.Status.PublicLoadBalancer.Ingress, publicLB) &&
		slices.Equal(ing.Status.PrivateLoadBalancer.Ingress, privateLB) {
		return nil
	}
	objMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(desired)
	if err != nil {
		return err
	}
	_, err = c.API.Resource(kingressGVR).Namespace(ing.Namespace).UpdateStatus(
		ctx,
		&unstructured.Unstructured{Object: objMap},
		metav1.UpdateOptions{},
	)
	return err
}

func (c *Controller) ensureIngressPending(
	ctx context.Context,
	ing *netv1alpha1.Ingress,
	reason, message string,
	publicLB, privateLB []netv1alpha1.LoadBalancerIngressStatus,
) error {
	cond := ing.Status.GetCondition(netv1alpha1.IngressConditionReady)
	if cond != nil &&
		!cond.IsTrue() &&
		cond.Reason == reason &&
		cond.Message == message &&
		ing.Status.ObservedGeneration == ing.Generation &&
		ing.Status.PublicLoadBalancer != nil &&
		ing.Status.PrivateLoadBalancer != nil &&
		slices.Equal(ing.Status.PublicLoadBalancer.Ingress, publicLB) &&
		slices.Equal(ing.Status.PrivateLoadBalancer.Ingress, privateLB) {
		return nil
	}
	desired := ing.DeepCopy()
	desired.Status.InitializeConditions()
	desired.Status.ObservedGeneration = desired.Generation
	desired.Status.PublicLoadBalancer = &netv1alpha1.LoadBalancerStatus{Ingress: publicLB}
	desired.Status.PrivateLoadBalancer = &netv1alpha1.LoadBalancerStatus{Ingress: privateLB}
	desired.Status.MarkLoadBalancerNotReady()
	desired.Status.MarkIngressNotReady(reason, message)
	objMap, err := runtime.DefaultUnstructuredConverter.ToUnstructured(desired)
	if err != nil {
		return err
	}
	_, err = c.API.Resource(kingressGVR).Namespace(ing.Namespace).UpdateStatus(
		ctx,
		&unstructured.Unstructured{Object: objMap},
		metav1.UpdateOptions{},
	)
	return err
}

func (c *Controller) Run(ctx context.Context) {
	if err := c.Sync(ctx); err != nil {
		log.Printf("initial agentgateway sync: %v", err)
	}
	dirty := make(chan struct{}, 1)
	notify := func() {
		select {
		case dirty <- struct{}{}:
		default:
		}
	}
	go c.watchLoop(ctx, kingressGVR, metav1.ListOptions{}, notify)
	if c.SyncRevisions {
		go c.watchLoop(ctx, revisionGVR, metav1.ListOptions{}, notify)
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-dirty:
			if err := c.Sync(ctx); err != nil && ctx.Err() == nil {
				log.Printf("agentgateway sync: %v", err)
			}
		case <-ticker.C:
			if err := c.Sync(ctx); err != nil && ctx.Err() == nil {
				log.Printf("agentgateway sync: %v", err)
			}
		}
	}
}

func (c *Controller) watchLoop(ctx context.Context, gvr schema.GroupVersionResource, opts metav1.ListOptions, notify func()) {
	for {
		if ctx.Err() != nil {
			return
		}
		watcher, err := c.API.Resource(gvr).Namespace(metav1.NamespaceAll).Watch(ctx, opts)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		for range watcher.ResultChan() {
			notify()
		}
		watcher.Stop()
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
