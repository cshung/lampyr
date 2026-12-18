// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package fiberdintegration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hyperlight-dev/lampyr/internal/sharedhome"

	consumer "github.com/Azure/fiberd/sdk/go/client"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// DefaultSharedHome is the server name of the Home k8s/fiber-home.yaml
	// deploys, and of the headless Service that lists its Pods.
	DefaultSharedHome = "fiberd-lampyr-home.lampyr-home.svc"
	sharedHomePort    = "8484"
	// sharedHomeLookup is how often a Home's Pods are looked up, and how
	// long a lookup may take.
	sharedHomeLookup = 2 * time.Second
	// sharedHomeFresh is how long a Pod, or a grant on it, counts after it
	// was last heard of. fiberd repeats every status each second. A stream
	// that breaks is not news by itself: were its Pod's grants forgotten at
	// once, every Revision there would stop being Ready for a moment.
	sharedHomeFresh = 5 * time.Second
)

// SharedHomes follows which grants the Pods of shared Homes hold warm, and
// answers for them at sharedhome.WarmPath. fiberd lists a grant in Watch
// once it is admitted, which is once its template is warm, and only to the
// caller the grant is bound to. Every grant of the installation is bound
// to the router, so one Watch of a Pod tells about all of them.
type SharedHomes struct {
	grants *CallerGrants
	homes  map[string]*sharedHome
	// lookup overrides how a Home's Pods are found, for tests.
	lookup func(ctx context.Context, host string) ([]string, error)
}

type sharedHome struct {
	mu       sync.Mutex
	lookedUp bool
	// settled is set once every Pod of the first lookup was tried. Until
	// then an answer would report grants cold that nobody has asked about.
	settled bool
	pods    map[string]*sharedHomePod
}

type sharedHomePod struct {
	stop  context.CancelFunc
	tried bool
	heard time.Time
	// warm is when each grant was last in the Pod's Watch.
	warm map[string]time.Time
}

// NewSharedHomes follows the Homes named by serverNames, each the name on
// its Pods' certificates and of the headless Service that lists them. It
// presents grants' client certificate.
func NewSharedHomes(grants *CallerGrants, serverNames ...string) *SharedHomes {
	homes := &SharedHomes{grants: grants, homes: map[string]*sharedHome{}, lookup: net.DefaultResolver.LookupHost}
	for _, name := range serverNames {
		homes.homes[name] = &sharedHome{pods: map[string]*sharedHomePod{}}
	}
	return homes
}

// Run follows the Homes until ctx ends.
func (homes *SharedHomes) Run(ctx context.Context) {
	var running sync.WaitGroup
	defer running.Wait()
	for name, home := range homes.homes {
		running.Go(func() { homes.follow(ctx, &running, name, home) })
	}
}

// follow keeps one Watch on each Pod the Home's Service lists.
func (homes *SharedHomes) follow(ctx context.Context, running *sync.WaitGroup, serverName string, home *sharedHome) {
	// Absolute, so an installation without a shared Home costs one lookup
	// and not one for each search domain.
	host := serverName + "."
	if strings.HasSuffix(serverName, ".svc") {
		host = serverName + ".cluster.local."
	}
	tick := time.NewTicker(sharedHomeLookup)
	defer tick.Stop()
	for {
		lookupCtx, cancel := context.WithTimeout(ctx, sharedHomeLookup)
		addresses, err := homes.lookup(lookupCtx, host)
		cancel()
		var missing *net.DNSError
		if errors.As(err, &missing) && missing.IsNotFound {
			addresses, err = nil, nil
		}
		if err == nil {
			home.mu.Lock()
			home.lookedUp = true
			listed := map[string]bool{}
			for _, address := range addresses {
				listed[address] = true
				if home.pods[address] != nil {
					continue
				}
				podCtx, stop := context.WithCancel(ctx)
				pod := &sharedHomePod{stop: stop, warm: map[string]time.Time{}}
				home.pods[address] = pod
				running.Go(func() { homes.watch(podCtx, serverName, address, home, pod) })
			}
			for address, pod := range home.pods {
				if !listed[address] {
					pod.stop()
					delete(home.pods, address)
				}
			}
			home.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// watch records what one Pod's Watch lists until ctx ends. Like
// EnsureWatch it holds no stream for longer than watchStreamCycle, as
// fiberd waits for open ones when it stops.
func (homes *SharedHomes) watch(ctx context.Context, serverName, address string, home *sharedHome, pod *sharedHomePod) {
	dial := homes.grants.Dial
	if dial == nil {
		dial = homes.grants.dialTLS
	}
	var client FiberClient
	closeClient := func() {
		if closer, ok := client.(io.Closer); ok {
			_ = closer.Close()
		}
		client = nil
	}
	defer closeClient()
	var lastErr string
	for ctx.Err() == nil {
		// fiberd names its caller at the handshake, so a new key is seen
		// only by dialling again.
		if client != nil && homes.grants.presentsOldCert(client) {
			closeClient()
		}
		var err error
		if client == nil {
			client, err = dial(ctx, net.JoinHostPort(address, sharedHomePort), serverName)
		}
		full := false
		if err == nil {
			full, err = home.cycle(ctx, client, pod)
		}
		if ctx.Err() != nil {
			return
		}
		home.mu.Lock()
		pod.tried = true
		home.mu.Unlock()
		message := ""
		if err != nil {
			message = err.Error()
		}
		if message != lastErr && message != "" {
			log.Printf("watch shared Home %s at %s: %v", serverName, address, err)
		}
		lastErr = message
		if full {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// cycle is one Watch stream. It reports whether the stream ran its whole
// length. A Pod with no warm grant sends nothing, so a stream that did so
// on a live connection is how that Pod is heard from.
func (home *sharedHome) cycle(ctx context.Context, client FiberClient, pod *sharedHomePod) (bool, error) {
	watcher, ok := client.(statusWatcher)
	if !ok {
		return false, fmt.Errorf("a %T has no Watch", client)
	}
	cycle, cancel := context.WithTimeout(ctx, watchStreamCycle)
	defer cancel()
	err := watcher.Watch(cycle, func(grant consumer.Status) {
		now := time.Now()
		home.mu.Lock()
		defer home.mu.Unlock()
		pod.heard = now
		pod.warm[grant.GrantUID] = now
	})
	// fiberd gets the deadline too, and may be the one to end the stream at
	// it, a moment before this side does.
	ended := status.Code(err) == codes.DeadlineExceeded
	if err != nil && !ended {
		return false, err
	}
	// Watch also ends without an error when the deadline passes while it
	// still waits for a connection.
	if connected, ok := client.(interface{ Connected() bool }); ok && !connected.Connected() {
		return true, errors.New("not connected")
	}
	home.mu.Lock()
	pod.heard = time.Now()
	home.mu.Unlock()
	return !ended, nil
}

// presentsOldCert reports whether client's connection was made with
// another certificate than the router now has.
func (grants *CallerGrants) presentsOldCert(client FiberClient) bool {
	home, ok := client.(*homeClient)
	if !ok {
		return false
	}
	presented := home.presentedCert.Load()
	if presented == nil || len(presented.Certificate) == 0 {
		return false
	}
	current, err := grants.loadActiveClientCert()
	return err == nil && len(current.Certificate) > 0 && !bytes.Equal(presented.Certificate[0], current.Certificate[0])
}

// answer is which of uids each Pod of the Home holds warm, or false while
// the router has not heard from the Pods yet.
func (home *sharedHome) answer(uids []string, now time.Time) (sharedhome.Warm, bool) {
	home.mu.Lock()
	defer home.mu.Unlock()
	if !home.settled {
		if !home.lookedUp {
			return sharedhome.Warm{}, false
		}
		for _, pod := range home.pods {
			if !pod.tried {
				return sharedhome.Warm{}, false
			}
		}
		home.settled = true
	}
	warm := sharedhome.Warm{Homes: map[string][]string{}}
	for address, pod := range home.pods {
		if now.Sub(pod.heard) > sharedHomeFresh {
			warm.Unheard = append(warm.Unheard, address)
			continue
		}
		held := []string{}
		for _, uid := range uids {
			if seen, ok := pod.warm[uid]; ok && now.Sub(seen) <= sharedHomeFresh {
				held = append(held, uid)
			}
		}
		warm.Homes[address] = held
		for uid, seen := range pod.warm {
			if now.Sub(seen) > sharedHomeFresh {
				delete(pod.warm, uid)
			}
		}
	}
	return warm, true
}

// ServeHTTP answers sharedhome.Router. It tells only about the grants it
// is asked for by UID, so it does not list what the Home serves.
func (homes *SharedHomes) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		http.Error(w, "only GET is supported", http.StatusMethodNotAllowed)
		return
	}
	query := request.URL.Query()
	home := homes.homes[query.Get("home")]
	if home == nil {
		http.Error(w, "this router does not follow that Home; name it in -shared-homes", http.StatusNotFound)
		return
	}
	warm, ok := home.answer(query["uid"], time.Now())
	if !ok {
		http.Error(w, "the Home's Pods have not been heard from yet", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(warm)
}
