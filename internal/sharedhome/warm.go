// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

// Package sharedhome holds what Lampyr runs beside a shared Home: the
// mirror that delivers its grants, and the question, put to the
// fiber-router, of which grants it holds warm.
package sharedhome

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// WarmPath is where the fiber-router answers which grants a shared Home
// holds warm, and DefaultRouterURL the router's address in the cluster.
const (
	WarmPath         = "/shared-home/warm"
	DefaultRouterURL = "http://fiber-router.lampyr-system.svc.cluster.local:18090"
)

// Warm is the router's answer about one shared Home: for each of its Pods
// the router hears from, by address, which of the grants asked about are
// admitted there, which fiberd does only once their template is warm.
type Warm struct {
	Homes map[string][]string `json:"homes"`
	// Unheard is the Home's other Pods, which may hold anything.
	Unheard []string `json:"unheard,omitempty"`
}

// Anywhere reports whether a Pod of the Home serves grant uid.
func (warm Warm) Anywhere(uid string) bool {
	for _, uids := range warm.Homes {
		if slices.Contains(uids, uid) {
			return true
		}
	}
	return false
}

// askTimeout bounds one question. The router answers from memory.
const askTimeout = 2 * time.Second

// Router asks the fiber-router about a shared Home. The router is the one
// to ask since fiberd shows a grant only to the caller it is bound to,
// which is the router, and since it is the router that has to reach it.
type Router struct {
	// URL is the router's admin address.
	URL string
	// HTTP overrides http.DefaultClient.
	HTTP *http.Client
}

// Warm asks which of the grants uids the Home named serverName serves. An
// error means the router does not know, not that nothing is warm.
func (router Router) Warm(ctx context.Context, serverName string, uids ...string) (Warm, error) {
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	query := url.Values{"home": {serverName}, "uid": uids}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(router.URL, "/")+WarmPath+"?"+query.Encode(), nil)
	if err != nil {
		return Warm{}, err
	}
	client := router.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return Warm{}, fmt.Errorf("ask the fiber-router about %s: %w", serverName, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return Warm{}, fmt.Errorf("read the fiber-router's answer about %s: %w", serverName, err)
	}
	if response.StatusCode != http.StatusOK {
		return Warm{}, fmt.Errorf("the fiber-router cannot tell about %s: %s: %s", serverName, response.Status, strings.TrimSpace(string(body)))
	}
	var warm Warm
	if err := json.Unmarshal(body, &warm); err != nil {
		return Warm{}, fmt.Errorf("decode the fiber-router's answer about %s: %w", serverName, err)
	}
	return warm, nil
}
