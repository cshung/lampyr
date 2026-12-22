// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// IngressClass is the Knative ingress.class value handled by Lampyr's
// agentgateway control plane.
const (
	IngressClass = "lampyr.ingress.networking.knative.dev"

	PublicServiceDomain  = "lampyr-gateway.lampyr-system.svc.cluster.local"
	PrivateServiceDomain = "lampyr-gateway-internal.lampyr-system.svc.cluster.local"
	ConfigProbeHost      = "lampyr-config-probe.internal"

	retiredRouteGrace = 60 * time.Second
)

// WeightedSplit is one Revision or Kubernetes Service target within a route rule.
type WeightedSplit struct {
	Namespace     string
	Revision      string
	ServiceHost   string
	H2C           bool
	Reuse         bool
	Handoff       bool
	Percent       int
	AppendHeaders map[string]string
}

// RouteRule describes one matched HTTP route and its weighted Revision targets.
type RouteRule struct {
	ID           string
	Group        string
	Order        int
	External     bool
	HTTPRedirect bool
	Hostnames    []string
	PathPrefix   string
	Headers      map[string]string
	Append       map[string]string
	RewriteHost  string
	Splits       []WeightedSplit
	Timeout      time.Duration
	H2C          bool
}

// SelectSplit chooses one Revision target according to Knative split weights.
func (rule *RouteRule) SelectSplit() (WeightedSplit, bool) {
	if len(rule.Splits) == 0 {
		return WeightedSplit{}, false
	}
	if len(rule.Splits) == 1 {
		return rule.Splits[0], true
	}
	total := 0
	for _, split := range rule.Splits {
		w := split.Percent
		if w < 0 {
			w = 0
		}
		total += w
	}
	if total <= 0 {
		return rule.Splits[0], true
	}
	pick := rand.IntN(total)
	acc := 0
	for _, split := range rule.Splits {
		if split.Percent <= 0 {
			continue
		}
		acc += split.Percent
		if pick < acc {
			return split, true
		}
	}
	return rule.Splits[len(rule.Splits)-1], true
}

func cloneRouteRule(rule RouteRule) RouteRule {
	rule.Hostnames = slices.Clone(rule.Hostnames)
	rule.Headers = maps.Clone(rule.Headers)
	rule.Append = maps.Clone(rule.Append)
	if rule.Splits != nil {
		splits := make([]WeightedSplit, len(rule.Splits))
		for i, split := range rule.Splits {
			split.AppendHeaders = maps.Clone(split.AppendHeaders)
			splits[i] = split
		}
		rule.Splits = splits
	}
	return rule
}

type retiredRule struct {
	rule      RouteRule
	expiresAt time.Time
}

// Table stores the active route rules indexed by content-addressed route ID
// for ext_proc and WebSocket handlers, retaining superseded IDs briefly so
// requests matched before agentgateway finishes hot-reloading still resolve.
type Table struct {
	mu      sync.RWMutex
	rules   map[string]RouteRule
	retired map[string]retiredRule
}

func NewTable() *Table {
	return &Table{
		rules:   make(map[string]RouteRule),
		retired: make(map[string]retiredRule),
	}
}

// Stage replaces the active table with the union of live (last acknowledged)
// and candidate (about to be written) rules without retiring live rules yet,
// keeping memory bounded while both generations remain valid during reload.
func (t *Table) Stage(live, candidate []RouteRule) {
	next := make(map[string]RouteRule, len(live)+len(candidate))
	for _, rule := range live {
		next[rule.ID] = cloneRouteRule(rule)
	}
	for _, rule := range candidate {
		next[rule.ID] = cloneRouteRule(rule)
	}
	t.mu.Lock()
	t.rules = next
	t.mu.Unlock()
}

func (t *Table) Replace(rules []RouteRule) {
	now := time.Now()
	next := make(map[string]RouteRule, len(rules))
	for _, rule := range rules {
		next[rule.ID] = cloneRouteRule(rule)
	}
	t.mu.Lock()
	for id, old := range t.rules {
		if _, kept := next[id]; !kept {
			t.retired[id] = retiredRule{
				rule:      old,
				expiresAt: now.Add(retiredRouteGrace),
			}
		}
	}
	for id, entry := range t.retired {
		if _, active := next[id]; active || !now.Before(entry.expiresAt) {
			delete(t.retired, id)
		}
	}
	t.rules = next
	t.mu.Unlock()
}

func (t *Table) Lookup(id string) (RouteRule, bool) {
	t.mu.RLock()
	rule, ok := t.rules[id]
	if !ok {
		if entry, found := t.retired[id]; found && time.Now().Before(entry.expiresAt) {
			rule, ok = entry.rule, true
		}
	}
	t.mu.RUnlock()
	if !ok {
		return RouteRule{}, false
	}
	return cloneRouteRule(rule), true
}

// StableRouteID derives a deterministic, NUL-delimited content-addressed route
// identifier so neither hyphenated namespace/name pairs nor rule reordering can
// alias two distinct routes to the same ID.
func StableRouteID(kind, namespace, name string, rule RouteRule) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%t\x00%t\x00%s\x00%s\x00%d\x00%t\x00",
		kind, namespace, name, rule.External, rule.HTTPRedirect, rule.PathPrefix, rule.RewriteHost, rule.Timeout, rule.H2C)
	hosts := slices.Clone(rule.Hostnames)
	slices.Sort(hosts)
	for _, host := range hosts {
		_, _ = fmt.Fprintf(h, "h:%s\x00", host)
	}
	writeSortedMap(h, "m", rule.Headers)
	writeSortedMap(h, "a", rule.Append)
	for _, split := range rule.Splits {
		_, _ = fmt.Fprintf(h, "s:%s\x00%s\x00%s\x00%t\x00%t:%d\x00", split.Namespace, split.Revision, split.ServiceHost, split.H2C, split.Reuse, split.Percent)
		if split.Handoff {
			_, _ = fmt.Fprint(h, "ho:1\x00")
		}
		writeSortedMap(h, "sa", split.AppendHeaders)
	}
	sum := hex.EncodeToString(h.Sum(nil))[:20]
	return fmt.Sprintf("lampyr-%s-%s", kind, sum)
}

func writeSortedMap(h interface{ Write([]byte) (int, error) }, tag string, m map[string]string) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "%s:%s=%s\x00", tag, k, m[k])
	}
}

// ConfigGeneration hashes rendered config bytes into a short probe token.
func ConfigGeneration(rendered []byte) string {
	sum := sha256.Sum256(rendered)
	return hex.EncodeToString(sum[:8])
}

// SNITLS holds a TLS certificate/key pair for an optional SNI hostname set.
type SNITLS struct {
	Name         string
	Hostname     string
	CertFile     string
	KeyFile      string
	InternalOnly bool
}

// ConfigOptions configures the standalone agentgateway YAML document.
type ConfigOptions struct {
	AdminAddr         string
	StatsAddr         string
	ReadinessAddr     string
	HTTPPort          int
	HTTPSPort         int
	InternalPort      int
	InternalHTTPSPort int
	ExtProcAddr       string
	WebSocketAddr     string
	RouterProbeAddr   string
	DefaultCert       string
	DefaultKey        string
	ExtraTLS          []SNITLS
	Handoff           *HandoffTLSConfig
	Generation        string
}

func (o ConfigOptions) withDefaults() ConfigOptions {
	if o.AdminAddr == "" {
		o.AdminAddr = "127.0.0.1:15000"
	}
	if o.StatsAddr == "" {
		o.StatsAddr = "0.0.0.0:15020"
	}
	if o.ReadinessAddr == "" {
		o.ReadinessAddr = "0.0.0.0:15021"
	}
	if o.HTTPPort == 0 {
		o.HTTPPort = 8080
	}
	if o.HTTPSPort == 0 {
		o.HTTPSPort = 8443
	}
	if o.InternalPort == 0 {
		o.InternalPort = 8090
	}
	if o.InternalHTTPSPort == 0 {
		o.InternalHTTPSPort = 8444
	}
	if o.ExtProcAddr == "" {
		o.ExtProcAddr = "127.0.0.1:18080"
	}
	if o.WebSocketAddr == "" {
		o.WebSocketAddr = "127.0.0.1:18081"
	}
	if o.RouterProbeAddr == "" {
		o.RouterProbeAddr = "127.0.0.1:18090"
	}
	return o
}

func buildHTTPSGateway(port int, hasDefaultTLS bool, defaultCert, defaultKey string, extra []SNITLS, listenerPrefix string) map[string]any {
	if len(extra) == 0 {
		return map[string]any{
			"port":     port,
			"protocol": "HTTPS",
			"tls": map[string]any{
				"cert": defaultCert,
				"key":  defaultKey,
			},
		}
	}
	listeners := make([]any, 0, len(extra)+1)
	hasCatchAll := hasDefaultTLS
	for _, sni := range extra {
		if sni.Hostname == "" {
			if hasCatchAll {
				continue
			}
			hasCatchAll = true
		}
		listener := map[string]any{
			"name":     listenerPrefix + sni.Name,
			"protocol": "HTTPS",
			"tls": map[string]any{
				"cert": sni.CertFile,
				"key":  sni.KeyFile,
			},
		}
		if sni.Hostname != "" {
			listener["hostname"] = sni.Hostname
		}
		listeners = append(listeners, listener)
	}
	if hasDefaultTLS {
		listeners = append(listeners, map[string]any{
			"name":     listenerPrefix + "default-tls",
			"protocol": "HTTPS",
			"tls": map[string]any{
				"cert": defaultCert,
				"key":  defaultKey,
			},
		})
	}
	return map[string]any{
		"port":      port,
		"listeners": listeners,
	}
}

// RenderConfig produces a deterministic standalone agentgateway YAML config.
func RenderConfig(opts ConfigOptions, rules []RouteRule) ([]byte, error) {
	opts = opts.withDefaults()
	hasDefaultTLS := opts.DefaultCert != "" && opts.DefaultKey != ""
	externalExtra := make([]SNITLS, 0, len(opts.ExtraTLS))
	for _, sni := range opts.ExtraTLS {
		if !sni.InternalOnly {
			externalExtra = append(externalExtra, sni)
		}
	}
	hasExternalTLS := hasDefaultTLS || len(externalExtra) > 0
	hasInternalTLS := hasDefaultTLS || len(opts.ExtraTLS) > 0

	gateways := map[string]any{
		"external-http": map[string]any{
			"port":     opts.HTTPPort,
			"protocol": "HTTP",
		},
		"internal-http": map[string]any{
			"port":     opts.InternalPort,
			"protocol": "HTTP",
		},
	}
	if hasExternalTLS {
		gateways["external-https"] = buildHTTPSGateway(opts.HTTPSPort, hasDefaultTLS, opts.DefaultCert, opts.DefaultKey, externalExtra, "")
	}
	if hasInternalTLS {
		gateways["internal-https"] = buildHTTPSGateway(opts.InternalHTTPSPort, hasDefaultTLS, opts.DefaultCert, opts.DefaultKey, opts.ExtraTLS, "internal-")
	}

	sorted := slices.Clone(rules)
	for i := range sorted {
		sorted[i] = cloneRouteRule(sorted[i])
	}
	slices.SortFunc(sorted, func(a, b RouteRule) int {
		if a.Order != b.Order {
			return cmp.Compare(a.Order, b.Order)
		}
		return strings.Compare(a.ID, b.ID)
	})
	internalExtraExact := propagateOrderedExactHosts(sorted)
	effectiveSpecs, overflowGroups := computeOrderedMatchSpecs(sorted, hasExternalTLS, hasInternalTLS)
	emittedOverflowGroup := map[string]bool{}

	allGateways := []string{"external-http", "internal-http"}
	if hasExternalTLS {
		allGateways = append(allGateways, "external-https")
	}
	if hasInternalTLS {
		allGateways = append(allGateways, "internal-https")
	}

	routes := make([]any, 0, len(sorted)*3+2)
	if opts.Generation != "" {
		routes = append(routes,
			map[string]any{
				"name":      "lampyr-config-gen",
				"gateways":  []string{"internal-http"},
				"hostnames": []string{ConfigProbeHost},
				"matches": []any{
					map[string]any{"path": map[string]any{"pathPrefix": "/__lampyr_config_gen/" + opts.Generation + "/"}},
				},
				"backends": []any{map[string]any{
					"weight": 1,
					"host":   opts.RouterProbeAddr,
				}},
			},
			map[string]any{
				"name":      "lampyr-config-probe-reject",
				"gateways":  allGateways,
				"hostnames": []string{ConfigProbeHost},
				"matches": []any{
					map[string]any{"path": map[string]any{"pathPrefix": "/"}},
				},
				"policies": map[string]any{
					"directResponse": map[string]any{
						"status": 404,
					},
				},
			},
		)
	}
	for ruleIdx, rule := range sorted {
		grpKey := ruleGroupKey(rule)
		if grpIDs, isOverflow := overflowGroups[grpKey]; isOverflow {
			if emittedOverflowGroup[grpKey] {
				continue
			}
			emittedOverflowGroup[grpKey] = true
			routes = appendOverflowGroupRoutes(routes, sorted, internalExtraExact, grpKey, grpIDs, opts, hasExternalTLS, hasInternalTLS)
			continue
		}
		routeName := rule.ID
		if rule.Order > 0 {
			routeName = fmt.Sprintf("o%08d-%s", rule.Order, rule.ID)
		}
		attached := []string{"internal-http"}
		if hasInternalTLS {
			attached = append(attached, "internal-https")
		}
		redirectHTTP := false
		if rule.External {
			if rule.HTTPRedirect {
				redirectHTTP = true
				if hasExternalTLS {
					attached = []string{"external-https", "internal-http"}
				} else {
					attached = []string{"internal-http"}
				}
			} else if hasExternalTLS {
				attached = []string{"external-http", "external-https", "internal-http"}
			} else {
				attached = []string{"external-http", "internal-http"}
			}
			if hasInternalTLS {
				attached = append(attached, "internal-https")
			}
		}
		httpMatches, wsMatches := renderMatchEntries(effectiveSpecs[ruleIdx])

		if redirectHTTP {
			redirMatches := make([]any, 0, len(httpMatches)+len(wsMatches))
			redirMatches = append(redirMatches, wsMatches...)
			redirMatches = append(redirMatches, httpMatches...)
			redirRoute := map[string]any{
				"name":     routeName + "-http-redirect",
				"gateways": []string{"external-http"},
				"matches":  redirMatches,
				"policies": map[string]any{
					"requestRedirect": map[string]any{
						"scheme": "https",
						"status": 301,
					},
				},
			}
			routes = appendRouteForHosts(routes, redirRoute, rule.Hostnames)
		}

		hasService := false
		hasFiber := false
		for _, split := range rule.Splits {
			if split.ServiceHost != "" {
				hasService = true
			} else {
				hasFiber = true
			}
		}
		isServiceOnly := hasService && !hasFiber
		if isServiceOnly {
			totalPositive := 0
			for _, split := range rule.Splits {
				if split.Percent > 0 {
					totalPositive += split.Percent
				}
			}
			activeSplits := make([]WeightedSplit, 0, len(rule.Splits))
			for _, split := range rule.Splits {
				if totalPositive > 0 && split.Percent <= 0 {
					continue
				}
				activeSplits = append(activeSplits, split)
			}
			wsPolicies := map[string]any{
				"requestHeaderModifier": map[string]any{
					"set": map[string]string{
						"x-lampyr-route-id": rule.ID,
					},
				},
			}
			if rule.RewriteHost != "" {
				wsPolicies["urlRewrite"] = map[string]any{
					"authority": map[string]any{"full": rule.RewriteHost},
				}
			}
			wsRoute := map[string]any{
				"name":     routeName + "-ws",
				"gateways": attached,
				"matches":  wsMatches,
				"policies": wsPolicies,
				"backends": []any{map[string]any{
					"weight": 1,
					"host":   opts.WebSocketAddr,
				}},
			}
			routes = appendRouteForHostsWithInternalExact(routes, wsRoute, rule.Hostnames, internalExtraExact[ruleIdx], hasInternalTLS)

			svcHeaders := map[string]string{}
			for k, v := range rule.Append {
				svcHeaders[k] = v
			}
			if len(activeSplits) == 1 {
				for k, v := range activeSplits[0].AppendHeaders {
					svcHeaders[k] = v
				}
			}
			svcBackends := make([]any, 0, len(activeSplits))
			for _, split := range activeSplits {
				w := split.Percent
				if w <= 0 {
					w = 1
				}
				httpPol := map[string]any{}
				if split.H2C || rule.H2C {
					httpPol["version"] = "HTTP/2.0"
				} else {
					httpPol["version"] = "HTTP/1.1"
				}
				if rule.Timeout > 0 {
					httpPol["requestTimeout"] = rule.Timeout.String()
				}
				bePolicies := map[string]any{
					"http": httpPol,
				}
				if len(activeSplits) > 1 && len(split.AppendHeaders) > 0 {
					bePolicies["requestHeaderModifier"] = map[string]any{
						"set": split.AppendHeaders,
					}
				}
				be := map[string]any{
					"weight":   w,
					"host":     split.ServiceHost,
					"policies": bePolicies,
				}
				svcBackends = append(svcBackends, be)
			}
			svcPolicies := map[string]any{
				"transformations": map[string]any{
					"response": map[string]any{
						"set": map[string]string{
							":status": `default(proxy.error.reason, "") == "UpstreamFailure" && response.code == 503 ? 502 : response.code`,
						},
					},
				},
			}
			if rule.RewriteHost != "" {
				svcPolicies["urlRewrite"] = map[string]any{
					"authority": map[string]any{"full": rule.RewriteHost},
				}
			}
			if len(svcHeaders) > 0 {
				svcPolicies["requestHeaderModifier"] = map[string]any{
					"set": svcHeaders,
				}
			}
			svcRoute := map[string]any{
				"name":     routeName,
				"gateways": attached,
				"matches":  httpMatches,
				"policies": svcPolicies,
				"backends": svcBackends,
			}
			routes = appendRouteForHostsWithInternalExact(routes, svcRoute, rule.Hostnames, internalExtraExact[ruleIdx], hasInternalTLS)
			continue
		}

		// 1. WebSocket upgrade sub-route: tunnels 101 upgrades with exact
		// close tracking so fresh Fibers stay alive for the full session.
		wsPolicies := map[string]any{
			"requestHeaderModifier": map[string]any{
				"set": map[string]string{
					"x-lampyr-route-id": rule.ID,
				},
			},
		}
		if rule.RewriteHost != "" {
			wsPolicies["urlRewrite"] = map[string]any{
				"authority": map[string]any{"full": rule.RewriteHost},
			}
		}
		wsRoute := map[string]any{
			"name":     routeName + "-ws",
			"gateways": attached,
			"matches":  wsMatches,
			"policies": wsPolicies,
			"backends": []any{map[string]any{
				"weight": 1,
				"host":   opts.WebSocketAddr,
			}},
		}
		routes = appendRouteForHostsWithInternalExact(routes, wsRoute, rule.Hostnames, internalExtraExact[ruleIdx], hasInternalTLS)

		hasH1 := false
		hasH2C := false
		hasReuse := false
		hasHandoffSplit := false
		hasDirectFiberSplit := false
		for _, split := range rule.Splits {
			if split.H2C {
				hasH2C = true
			} else {
				hasH1 = true
			}
			if split.Reuse {
				hasReuse = true
			}
			if split.ServiceHost == "" {
				if split.Handoff {
					hasHandoffSplit = true
				} else {
					hasDirectFiberSplit = true
				}
			}
		}
		var routeRootFile, routeTLSGen string
		if opts.Handoff != nil &&
			opts.Handoff.DNSEnabled &&
			opts.Handoff.CertFile != "" &&
			opts.Handoff.KeyFile != "" {
			routeRootFile, routeTLSGen = opts.Handoff.RouteRootAndID(rule.Splits)
		}
		allFiberHandoff := hasHandoffSplit && !hasDirectFiberSplit && !hasService && routeRootFile != ""
		hasMixedEndpointMode := hasHandoffSplit && (!allFiberHandoff || hasDirectFiberSplit)
		// HANDOFF routes with a confirmed per-Revision public certificate bundle
		// isolate agentgateway's connection pool by per-Fiber `<routing_key>.fiberd`
		// SNI and run zero-loopback on ext_proc; cold HANDOFF Revisions (before
		// their first Clone reveals ServerPubCertPEM), multi-grant canary splits,
		// direct reuse, mixed H1+H2C, and mixed Service+Fiber routes forward
		// through WebSocketHandler's 127.0.0.1 local proxy.
		useLocalProxy := (hasH1 && hasH2C) || (hasService && hasFiber) || hasMixedEndpointMode || (hasReuse && !allFiberHandoff)

		if useLocalProxy {
			mixedPolicies := map[string]any{
				"requestHeaderModifier": map[string]any{
					"set": map[string]string{
						"x-lampyr-route-id": rule.ID,
					},
				},
			}
			if rule.RewriteHost != "" {
				mixedPolicies["urlRewrite"] = map[string]any{
					"authority": map[string]any{"full": rule.RewriteHost},
				}
			}
			localHTTPPolicy := map[string]any{}
			if rule.Timeout > 0 {
				localHTTPPolicy["requestTimeout"] = rule.Timeout.String()
			}
			if rule.H2C || (hasH2C && !hasH1) {
				localHTTPPolicy["version"] = "HTTP/2.0"
			}
			mixedBackend := map[string]any{
				"weight": 1,
				"host":   opts.WebSocketAddr,
			}
			if len(localHTTPPolicy) > 0 {
				mixedBackend["policies"] = map[string]any{"http": localHTTPPolicy}
			}
			mixedRoute := map[string]any{
				"name":     routeName,
				"gateways": attached,
				"matches":  httpMatches,
				"policies": mixedPolicies,
				"backends": []any{mixedBackend},
			}
			routes = appendRouteForHostsWithInternalExact(routes, mixedRoute, rule.Hostnames, internalExtraExact[ruleIdx], hasInternalTLS)
			continue
		}

		// 2. Direct HTTP / SSE / gRPC route: agentgateway dials the leased
		// Home Pod Fiber port directly via extproc.fiberTarget.
		// agentgateway evaluates metadataContext entries as CEL expressions,
		// so rule.ID is formatted as a quoted CEL string literal.
		routeMetaContext := map[string]any{
			"id": fmt.Sprintf("%q", rule.ID),
		}
		if allFiberHandoff {
			routeMetaContext["tlsGen"] = fmt.Sprintf("%q", routeTLSGen)
		}
		routePolicies := map[string]any{
			"transformations": map[string]any{
				"response": map[string]any{
					"set": map[string]string{
						":status": `default(proxy.error.reason, "") == "UpstreamFailure" && response.code == 503 ? 502 : response.code`,
					},
				},
			},
			"extProc": map[string]any{
				"host":        opts.ExtProcAddr,
				"failureMode": "failClosed",
				"processingOptions": map[string]any{
					"requestHeaderMode":   "send",
					"responseHeaderMode":  "send",
					"requestBodyMode":     "none",
					"responseBodyMode":    "none",
					"requestTrailerMode":  "skip",
					"responseTrailerMode": "skip",
					"allowModeOverride":   true,
				},
				"metadataContext": map[string]any{
					"lampyr.route": routeMetaContext,
				},
			},
		}
		if rule.RewriteHost != "" {
			routePolicies["urlRewrite"] = map[string]any{
				"authority": map[string]any{"full": rule.RewriteHost},
			}
		} else if allFiberHandoff {
			// Preserve the downstream Host/:authority header for the Fiber while
			// dynamic.target (`<routing_key>.fiberd:<port>`) supplies the TLS SNI.
			routePolicies["urlRewrite"] = map[string]any{
				"authority": "none",
			}
		}

		httpPolicy := map[string]any{}
		if rule.Timeout > 0 {
			httpPolicy["requestTimeout"] = rule.Timeout.String()
		}
		if rule.H2C || (hasH2C && !hasH1) {
			httpPolicy["version"] = "HTTP/2.0"
		} else {
			httpPolicy["version"] = "HTTP/1.1"
		}
		backendPolicies := map[string]any{"http": httpPolicy}
		if allFiberHandoff {
			backendPolicies["backendTLS"] = map[string]any{
				"cert":         opts.Handoff.CertFile,
				"key":          opts.Handoff.KeyFile,
				"root":         routeRootFile,
				"insecureHost": true,
				"alpn":         []string{},
			}
		}
		target := "extproc.fiberTarget"
		if allFiberHandoff && hasReuse {
			// Route ext_proc runs once, but backend extAuthz runs before the
			// dynamic target is reevaluated on each attempt. Never retry a
			// status returned by the application.
			routePolicies["retry"] = map[string]any{
				"attempts": 1, "codes": []int{}, "precondition": readRetryPrecondition,
			}
			if rule.Timeout > 0 {
				routePolicies["timeout"] = map[string]string{"requestTimeout": rule.Timeout.String()}
			}
			// The gateway strips Transfer-Encoding before evaluating retry.
			// Stream unknown-length bodies without retaining bytes for replay.
			routePolicies["buffer"] = map[string]any{"request": map[string]any{
				"maxBytes": 0, "failureMode": "failOpen",
			}}
			routeMetaContext["retryRead"] = readRetryPrecondition + ` ? "1" : "0"`
			backendPolicies["extAuthz"] = readRetryPolicy(opts.ExtProcAddr, rule.Timeout)
			backendPolicies["requestHeaderModifier"] = map[string]any{"remove": []string{"x-retry-attempt"}}
			target = `default(extauthz.newTarget, extproc.fiberTarget)`
		}
		backendEntry := map[string]any{
			"weight": 1,
			"dynamic": map[string]any{
				"target": target,
			},
			"policies": backendPolicies,
		}

		httpRoute := map[string]any{
			"name":     routeName,
			"gateways": attached,
			"matches":  httpMatches,
			"policies": routePolicies,
			"backends": []any{backendEntry},
		}
		routes = appendRouteForHostsWithInternalExact(routes, httpRoute, rule.Hostnames, internalExtraExact[ruleIdx], hasInternalTLS)
	}

	doc := map[string]any{
		"config": map[string]any{
			"adminAddr":                     opts.AdminAddr,
			"statsAddr":                     opts.StatsAddr,
			"readinessAddr":                 opts.ReadinessAddr,
			"connectionTerminationDeadline": "20s",
		},
		"gateways": gateways,
		"routes":   routes,
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode agentgateway config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close agentgateway config encoder: %w", err)
	}
	return buf.Bytes(), nil
}

// WriteAtomic writes data to path with mode 0644 via an atomic rename in the
// same directory, skipping the write when the existing file already matches.
func WriteAtomic(path string, data []byte) (bool, error) {
	return writeAtomicMode(path, data, 0o644, 0o755)
}

func writeAtomicMode(path string, data []byte, fileMode, dirMode os.FileMode) (bool, error) {
	if info, statErr := os.Stat(path); statErr == nil && info.Mode().Perm() == fileMode {
		if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
			return false, nil
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, ".agw-cfg-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(fileMode); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return false, err
	}
	cleanup = false
	return true, nil
}

type headerPredicate struct {
	name  string
	exact string
}

type orderedMatchSpec struct {
	pathPrefix string
	headers    []headerPredicate
}

const maxSynthesizedMatchesPerRule = 4096

func normalizeRulePath(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

func hasLiteralPrefix(base, candidate string) bool {
	if base == "" || base == "/" {
		return strings.HasPrefix(candidate, "/")
	}
	return strings.HasPrefix(candidate, base)
}

func renderPathMatch(pathPrefix string) map[string]any {
	if pathPrefix == "" || pathPrefix == "/" {
		return map[string]any{"pathPrefix": "/"}
	}
	return map[string]any{"regex": "^(?s:" + regexp.QuoteMeta(pathPrefix) + ".*)"}
}

func normalizeHeaderPredicates(in map[string]string) []headerPredicate {
	if len(in) == 0 {
		return nil
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]headerPredicate, 0, len(keys))
	for _, k := range keys {
		out = append(out, headerPredicate{
			name:  strings.ToLower(strings.TrimSpace(k)),
			exact: in[k],
		})
	}
	return out
}

func mergeHeaderPredicates(a, b []headerPredicate) []headerPredicate {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make([]headerPredicate, 0, len(a)+len(b))
	out = append(out, a...)
	for _, bp := range b {
		dup := false
		for _, ap := range a {
			if ap.name == bp.name && ap.exact == bp.exact {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, bp)
		}
	}
	slices.SortFunc(out, func(x, y headerPredicate) int {
		if c := strings.Compare(x.name, y.name); c != 0 {
			return c
		}
		return strings.Compare(x.exact, y.exact)
	})
	return out
}

func matchSpecKey(s orderedMatchSpec) string {
	if len(s.headers) == 0 {
		return s.pathPrefix
	}
	var b strings.Builder
	b.WriteString(s.pathPrefix)
	for _, h := range s.headers {
		b.WriteByte('\x00')
		b.WriteString(h.name)
		b.WriteByte('=')
		b.WriteString(h.exact)
	}
	return b.String()
}

func rulesMayOverlapHosts(a, b RouteRule) bool {
	if len(a.Hostnames) == 0 || len(b.Hostnames) == 0 {
		return true
	}
	for _, ha := range a.Hostnames {
		na := strings.ToLower(strings.TrimSpace(ha))
		for _, hb := range b.Hostnames {
			nb := strings.ToLower(strings.TrimSpace(hb))
			if na == nb || na == "*" || nb == "*" {
				return true
			}
			if strings.HasPrefix(na, "*.") && strings.HasSuffix(nb, na[1:]) && len(nb) > len(na)-1 {
				return true
			}
			if strings.HasPrefix(nb, "*.") && strings.HasSuffix(na, nb[1:]) && len(na) > len(nb)-1 {
				return true
			}
		}
	}
	return false
}

const fastPathSynthesizedBudget = 32

func ruleGroupKey(r RouteRule) string {
	if r.Group != "" {
		return r.Group
	}
	return "__default__"
}

func wildcardCoversHost(wc, cand string) bool {
	if cand == "" || cand == "*" || wc == cand {
		return false
	}
	if wc == "*" {
		return true
	}
	if strings.HasPrefix(wc, "*.") {
		suffix := wc[1:]
		return strings.HasSuffix(cand, suffix) && len(cand) > len(suffix)
	}
	return false
}

func propagateOrderedExactHosts(sorted []RouteRule) [][]string {
	intExtra := make([][]string, len(sorted))
	for i := range sorted {
		if sorted[i].Order <= 0 {
			continue
		}
		grp := ruleGroupKey(sorted[i])
		hostnames := sorted[i].Hostnames
		if len(hostnames) == 0 {
			hostnames = []string{"*"}
		}
		seen := make(map[string]bool, len(hostnames))
		var wildcards []string
		for _, h := range hostnames {
			norm := strings.ToLower(strings.TrimSpace(h))
			seen[norm] = true
			if norm == "*" || strings.HasPrefix(norm, "*.") {
				wildcards = append(wildcards, norm)
			}
		}
		if len(wildcards) == 0 {
			continue
		}
		seenInt := map[string]bool{}
		for j := i + 1; j < len(sorted); j++ {
			later := sorted[j]
			if ruleGroupKey(later) != grp || later.Order <= sorted[i].Order {
				continue
			}
			laterHosts := later.Hostnames
			if len(laterHosts) == 0 {
				laterHosts = []string{"*"}
			}
			for _, lh := range laterHosts {
				lnorm := strings.ToLower(strings.TrimSpace(lh))
				if lnorm == "" || lnorm == "*" || seen[lnorm] {
					continue
				}
				matched := false
				for _, wc := range wildcards {
					if wildcardCoversHost(wc, lnorm) {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
				if sorted[i].External && !later.External {
					if !seenInt[lnorm] {
						seenInt[lnorm] = true
						intExtra[i] = append(intExtra[i], lh)
					}
				} else {
					seen[lnorm] = true
					hostnames = append(hostnames, lh)
				}
			}
		}
		sorted[i].Hostnames = hostnames
	}
	return intExtra
}

func appendRouteForHostsWithInternalExact(routes []any, base map[string]any, hostnames, internalExact []string, hasInternalTLS bool) []any {
	if len(internalExact) > 0 {
		intGWs := []string{"internal-http"}
		if hasInternalTLS {
			intGWs = append(intGWs, "internal-https")
		}
		intCopy := make(map[string]any, len(base)+1)
		for k, v := range base {
			intCopy[k] = v
		}
		intCopy["name"] = fmt.Sprintf("%s-int-exact", base["name"])
		intCopy["gateways"] = intGWs
		intCopy["hostnames"] = internalExact
		routes = append(routes, intCopy)
	}
	return appendRouteForHosts(routes, base, hostnames)
}

func appendRouteForHosts(routes []any, base map[string]any, hostnames []string) []any {
	if len(hostnames) == 0 {
		return append(routes, base)
	}
	hasStar := false
	explicit := make([]string, 0, len(hostnames))
	for _, h := range hostnames {
		if h == "*" {
			hasStar = true
		} else if h != "" {
			explicit = append(explicit, h)
		}
	}
	if !hasStar {
		if len(explicit) > 0 {
			base["hostnames"] = explicit
		}
		return append(routes, base)
	}
	// Bare "*" in agentgateway v1.8.1 matches literal Host "*", whereas omitting
	// hostnames renders HostnameMatch::None (true catch-all). Emit a hostless
	// catch-all route plus an exact-host companion for any propagated exact hosts.
	if len(explicit) > 0 {
		exactCopy := make(map[string]any, len(base)+1)
		for k, v := range base {
			exactCopy[k] = v
		}
		exactCopy["name"] = fmt.Sprintf("%s-exact", base["name"])
		exactCopy["hostnames"] = explicit
		routes = append(routes, exactCopy)
	}
	return append(routes, base)
}

type overflowHostBucket struct {
	hostSpec []string
	specs    []orderedMatchSpec
}

func canonicalHostSet(rawHosts []string) (string, []string) {
	hasCatchAll := len(rawHosts) == 0
	seen := map[string]bool{}
	var normList []string
	var hosts []string
	for _, h := range rawHosts {
		if h == "*" {
			hasCatchAll = true
			continue
		}
		norm := strings.ToLower(strings.TrimSpace(h))
		if norm != "" && !seen[norm] {
			seen[norm] = true
			normList = append(normList, norm)
			hosts = append(hosts, h)
		}
	}
	slices.Sort(normList)
	var hostSpec []string
	if hasCatchAll {
		hostSpec = append([]string{"*"}, hosts...)
		normList = append([]string{"*"}, normList...)
	} else {
		hostSpec = hosts
	}
	return strings.Join(normList, "\x00"), hostSpec
}

func collectOverflowBuckets(rules []RouteRule, extraHosts [][]string) ([]string, []overflowHostBucket) {
	var ids []string
	bucketIdx := map[string]int{}
	seenSpec := map[string]map[string]bool{}
	var buckets []overflowHostBucket
	for idx, r := range rules {
		ids = append(ids, r.ID)
		combinedHosts := r.Hostnames
		if idx < len(extraHosts) && len(extraHosts[idx]) > 0 {
			combinedHosts = append(slices.Clone(r.Hostnames), extraHosts[idx]...)
		}
		hKey, hSpec := canonicalHostSet(combinedHosts)
		bi, exists := bucketIdx[hKey]
		if !exists {
			bi = len(buckets)
			bucketIdx[hKey] = bi
			seenSpec[hKey] = map[string]bool{}
			buckets = append(buckets, overflowHostBucket{hostSpec: hSpec})
		}
		sp := orderedMatchSpec{
			pathPrefix: normalizeRulePath(r.PathPrefix),
			headers:    normalizeHeaderPredicates(r.Headers),
		}
		sk := matchSpecKey(sp)
		if !seenSpec[hKey][sk] {
			seenSpec[hKey][sk] = true
			buckets[bi].specs = append(buckets[bi].specs, sp)
		}
	}
	return ids, buckets
}

func appendOverflowGroupRoutes(
	routes []any,
	sorted []RouteRule,
	internalExtra [][]string,
	grpKey string,
	_ []string,
	opts ConfigOptions,
	hasExternalTLS, hasInternalTLS bool,
) []any {
	var minOrder int
	var allRules, extRules []RouteRule
	var allExtra [][]string
	for idx, r := range sorted {
		if ruleGroupKey(r) != grpKey {
			continue
		}
		if minOrder == 0 || (r.Order > 0 && r.Order < minOrder) {
			minOrder = r.Order
		}
		allRules = append(allRules, r)
		if idx < len(internalExtra) {
			allExtra = append(allExtra, internalExtra[idx])
		} else {
			allExtra = append(allExtra, nil)
		}
		if r.External {
			extRules = append(extRules, r)
		}
	}
	allIDs, allBuckets := collectOverflowBuckets(allRules, allExtra)

	sum := sha256.Sum256([]byte(grpKey + "\x00" + strings.Join(allIDs, ",")))
	baseName := "lampyr-grp-" + hex.EncodeToString(sum[:8])
	if minOrder > 0 {
		baseName = fmt.Sprintf("o%08d-%s", minOrder, baseName)
	}

	internalGWs := []string{"internal-http"}
	if hasInternalTLS {
		internalGWs = append(internalGWs, "internal-https")
	}

	if len(extRules) > 0 {
		extIDs, extBuckets := collectOverflowBuckets(extRules, nil)
		extOrderedHeader := "ordered:" + strings.Join(extIDs, ",")

		for bi, b := range extBuckets {
			extHTTP, extWS := renderMatchEntries(b.specs)
			extMatches := append(slices.Clone(extWS), extHTTP...)
			suffix := fmt.Sprintf("-%d", bi)

			extHTTPRoute := map[string]any{
				"name":     baseName + "-ext-http" + suffix,
				"gateways": []string{"external-http"},
				"matches":  extMatches,
				"policies": map[string]any{
					"requestHeaderModifier": map[string]any{
						"set": map[string]string{
							"x-lampyr-route-id":      extOrderedHeader,
							"x-lampyr-external":      "1",
							"x-lampyr-external-http": "1",
						},
					},
				},
				"backends": []any{map[string]any{
					"weight": 1,
					"host":   opts.WebSocketAddr,
				}},
			}
			routes = appendRouteForHosts(routes, extHTTPRoute, b.hostSpec)

			if hasExternalTLS {
				extHTTPSRoute := map[string]any{
					"name":     baseName + "-ext-https" + suffix,
					"gateways": []string{"external-https"},
					"matches":  extMatches,
					"policies": map[string]any{
						"requestHeaderModifier": map[string]any{
							"set": map[string]string{
								"x-lampyr-route-id":      extOrderedHeader,
								"x-lampyr-external":      "1",
								"x-lampyr-external-http": "0",
							},
						},
					},
					"backends": []any{map[string]any{
						"weight": 1,
						"host":   opts.WebSocketAddr,
					}},
				}
				routes = appendRouteForHosts(routes, extHTTPSRoute, b.hostSpec)
			}
		}
	}

	allOrderedHeader := "ordered:" + strings.Join(allIDs, ",")
	for bi, b := range allBuckets {
		allHTTP, allWS := renderMatchEntries(b.specs)
		allMatches := append(slices.Clone(allWS), allHTTP...)
		intRoute := map[string]any{
			"name":     fmt.Sprintf("%s-%d", baseName, bi),
			"gateways": internalGWs,
			"matches":  allMatches,
			"policies": map[string]any{
				"requestHeaderModifier": map[string]any{
					"set": map[string]string{
						"x-lampyr-route-id":      allOrderedHeader,
						"x-lampyr-external":      "0",
						"x-lampyr-external-http": "0",
					},
				},
			},
			"backends": []any{map[string]any{
				"weight": 1,
				"host":   opts.WebSocketAddr,
			}},
		}
		routes = appendRouteForHosts(routes, intRoute, b.hostSpec)
	}
	return routes
}

// computeOrderedMatchSpecs synthesizes intersection match entries on earlier
// ordered rules within the same Ingress group whenever a later overlapping rule
// has a longer path prefix or more header constraints. Groups whose synthesized
// combinations exceed fastPathSynthesizedBudget fall back to O(N) ordered
// request evaluation in WebSocketHandler without failing or truncating.
func computeOrderedMatchSpecs(sorted []RouteRule, _, _ bool) ([][]orderedMatchSpec, map[string][]string) {
	out := make([][]orderedMatchSpec, len(sorted))
	overflow := map[string]bool{}
	for i := len(sorted) - 1; i >= 0; i-- {
		r := sorted[i]
		grp := ruleGroupKey(r)
		if overflow[grp] {
			continue
		}
		base := orderedMatchSpec{
			pathPrefix: normalizeRulePath(r.PathPrefix),
			headers:    normalizeHeaderPredicates(r.Headers),
		}
		specs := []orderedMatchSpec{base}
		seen := map[string]bool{matchSpecKey(base): true}
		if r.Order > 0 {
			for j := i + 1; j < len(sorted) && !overflow[grp]; j++ {
				later := sorted[j]
				if ruleGroupKey(later) != grp || later.Order <= r.Order || !rulesMayOverlapHosts(r, later) {
					continue
				}
				for _, ls := range out[j] {
					if !hasLiteralPrefix(base.pathPrefix, ls.pathPrefix) {
						continue
					}
					// In agentgateway v1.8.1, non-root regex path matches outrank root
					// pathPrefix("/") and longer regexes outrank shorter ones.
					laterPathMoreSpecific := (base.pathPrefix == "/" && ls.pathPrefix != "/") || len(ls.pathPrefix) > len(base.pathPrefix)
					if laterPathMoreSpecific || len(ls.headers) > len(base.headers) {
						merged := mergeHeaderPredicates(base.headers, ls.headers)
						cand := orderedMatchSpec{pathPrefix: ls.pathPrefix, headers: merged}
						key := matchSpecKey(cand)
						if !seen[key] {
							if len(specs) >= fastPathSynthesizedBudget {
								overflow[grp] = true
								break
							}
							seen[key] = true
							specs = append(specs, cand)
						}
					}
				}
			}
		}
		out[i] = specs
	}
	var overflowGroups map[string][]string
	if len(overflow) > 0 {
		overflowGroups = make(map[string][]string, len(overflow))
		for _, r := range sorted {
			grp := ruleGroupKey(r)
			if overflow[grp] {
				overflowGroups[grp] = append(overflowGroups[grp], r.ID)
			}
		}
	}
	return out, overflowGroups
}

func renderMatchEntries(specs []orderedMatchSpec) ([]any, []any) {
	httpMatches := make([]any, 0, len(specs))
	wsMatches := make([]any, 0, len(specs))
	for _, sp := range specs {
		hdrs := make([]any, 0, len(sp.headers))
		for _, h := range sp.headers {
			hdrs = append(hdrs, map[string]any{
				"name":  h.name,
				"value": map[string]any{"exact": h.exact},
			})
		}
		hm := map[string]any{
			"path": renderPathMatch(sp.pathPrefix),
		}
		if len(hdrs) > 0 {
			hm["headers"] = hdrs
		}
		httpMatches = append(httpMatches, hm)

		wsHdrs := slices.Clone(hdrs)
		wsHdrs = append(wsHdrs, map[string]any{
			"name":  "Upgrade",
			"value": map[string]any{"regex": "(?i)^websocket$"},
		})
		wsMatches = append(wsMatches, map[string]any{
			"path":    renderPathMatch(sp.pathPrefix),
			"headers": wsHdrs,
		})
	}
	return httpMatches, wsMatches
}
