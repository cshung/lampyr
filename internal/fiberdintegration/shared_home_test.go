// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package fiberdintegration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hyperlight-dev/lampyr/internal/project"
)

const sharedServerName = "lampyr-home.lampyr-system.svc"

// sharedHomeGrants resolves every CapacityGrant of namespace default to the
// same Home Pods, each under the CapacityGrant's own UID, as the controller
// answers for grants that name a shared Home.
func sharedHomeGrants(t *testing.T, dials *atomic.Int32, addresses ...string) *CallerGrants {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		const prefix = "/apis/fiberd.io/v1alpha1/namespaces/default/capacitygrants/"
		w.Header().Set("Content-Type", "application/json")
		if name, ok := strings.CutPrefix(request.URL.Path, prefix); ok {
			fmt.Fprintf(w, `{"apiVersion":"fiberd.io/v1alpha1","kind":"CapacityGrant","metadata":{"name":%q,"namespace":"default"},"spec":{"fibers":{"max":4}}}`, name)
			return
		}
		var body map[string]string
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Errorf("decode the caller grant request: %v", err)
		}
		var homes []callerGrant
		for _, address := range addresses {
			homes = append(homes, testHome("uid-"+body["name"], address, "token-"+body["name"]))
		}
		json.NewEncoder(w).Encode(map[string]any{"serverName": sharedServerName, "grants": homes})
	}))
	t.Cleanup(server.Close)
	return &CallerGrants{
		API: apiAt(t, server.URL), Issuer: server.URL, HTTP: server.Client(),
		Dial: func(_ context.Context, address, serverName string) (FiberClient, error) {
			dials.Add(1)
			return dialledHome{address: address, serverName: serverName, closed: new(atomic.Bool), released: new(atomic.Int32)}, nil
		},
	}
}

func resolveDefault(t *testing.T, grants *CallerGrants, name string) HomeGrant {
	t.Helper()
	home, err := grants.Resolve(context.Background(), "default", name)
	if err != nil {
		t.Fatal(err)
	}
	return home
}

// Grants that share a Home Pod share its one connection, each presents its
// own token, and neither one's failure nor its end touches the other.
func TestTwoGrantsOnOneHomeShareItsConnectionAndNothingElse(t *testing.T) {
	var dials atomic.Int32
	grants := sharedHomeGrants(t, &dials, "10.0.0.1:8484")
	a, b := resolveDefault(t, grants, "svc-a"), resolveDefault(t, grants, "svc-b")
	if a.Client != b.Client || dials.Load() != 1 {
		t.Fatalf("two grants on one Home dialled it %d times, want one shared connection", dials.Load())
	}
	if a.UID != "uid-svc-a" || a.Token != "token-svc-a" || b.UID != "uid-svc-b" || b.Token != "token-svc-b" {
		t.Fatalf("grants = %q/%q and %q/%q, want each its own", a.UID, a.Token, b.UID, b.Token)
	}

	grants.Forget("default", "svc-a", a.homeKey())
	failed := func(name string) bool {
		cache := grants.cache("default/" + name)
		cache.mu.Lock()
		defer cache.mu.Unlock()
		return len(cache.failed) != 0
	}
	if !failed("svc-a") || failed("svc-b") {
		t.Fatal("a failure of one grant held back another grant on the same Home")
	}

	grants.Retain(map[string]bool{"default/svc-b": true})
	if dialled(b).closed.Load() {
		t.Fatal("dropping one grant closed the Home's connection under the other")
	}
	grants.Retain(nil)
	if !dialled(b).closed.Load() {
		t.Fatal("the Home's connection stayed open with no grant left on it")
	}
}

// Every Pod of a shared Home holds a grant under one UID, so a failed Pod is
// told from the other by its address.
func TestAFailedPodOfASharedHomeIsPassedOverForItsPeer(t *testing.T) {
	router, _, _ := routerFixture(t, project.ExecutionFresh)
	var dials atomic.Int32
	grants := sharedHomeGrants(t, &dials, "10.0.0.2:8484", "10.0.0.1:8484")
	first := resolveDefault(t, grants, "svc-a")
	if got := dialled(first).address; got != "10.0.0.1:8484" {
		t.Fatalf("first home = %s, want the lowest address whatever order the controller lists", got)
	}
	router.homes = grants
	router.forgetHome(context.Background(), "default", "svc-a", first, errors.New("the Pod is going away"))
	for range 2 {
		grants.Resolve(context.Background(), "default", "svc-a")
		cache := grants.cache("default/svc-a")
		cache.mu.Lock()
		asking := cache.asking
		cache.mu.Unlock()
		if asking != nil {
			<-asking
		}
	}
	if next := resolveDefault(t, grants, "svc-a"); dialled(next).address != "10.0.0.2:8484" || next.UID != first.UID {
		t.Fatalf("home after a failure = %s under %s, want the peer Pod under the same UID", dialled(next).address, next.UID)
	}
}
