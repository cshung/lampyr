// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package fiberdintegration

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	grantv1 "github.com/Azure/fiberd/api/grant/v1"
	consumer "github.com/Azure/fiberd/sdk/go/client"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/hyperlight-dev/lampyr/internal/sharedhome"
)

// watchedFiberd is fiberd's Watch: every admitted grant at once and then
// every second, and nothing at all while there is none.
type watchedFiberd struct {
	grantv1.UnimplementedFibersServer
	mu     sync.Mutex
	grants []string
}

func (fiberd *watchedFiberd) admit(uids ...string) {
	fiberd.mu.Lock()
	defer fiberd.mu.Unlock()
	fiberd.grants = uids
}

func (fiberd *watchedFiberd) Watch(_ *emptypb.Empty, stream grantv1.Fibers_WatchServer) error {
	for {
		fiberd.mu.Lock()
		grants := slices.Clone(fiberd.grants)
		fiberd.mu.Unlock()
		for _, uid := range grants {
			if err := stream.Send(&grantv1.Status{GrantUid: uid}); err != nil {
				return err
			}
		}
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestSharedHomesReportsWhatEachPodHoldsWarm(t *testing.T) {
	fiberd := &watchedFiberd{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	grantv1.RegisterFibersServer(server, fiberd)
	go server.Serve(listener)
	t.Cleanup(server.Stop)

	const home = "fiberd-lampyr-home.lampyr-system.svc"
	grants := &CallerGrants{Dial: func(_ context.Context, address, serverName string) (FiberClient, error) {
		if serverName != home {
			t.Errorf("dialled %s as %s", address, serverName)
		}
		if address != "10.0.0.1:8484" {
			// Nothing listens where the second Pod would be.
			return dialHome("127.0.0.1:1", insecure.NewCredentials())
		}
		return dialHome(listener.Addr().String(), insecure.NewCredentials())
	}}
	homes := NewSharedHomes(grants, home)
	var gone atomic.Bool
	lookups := make(chan struct{})
	homes.lookup = func(_ context.Context, host string) ([]string, error) {
		if host != home+".cluster.local." {
			t.Errorf("looked up %s", host)
		}
		<-lookups
		if gone.Load() {
			return nil, &net.DNSError{IsNotFound: true}
		}
		return []string{"10.0.0.1", "10.0.0.2"}, nil
	}
	web := httptest.NewServer(homes)
	t.Cleanup(web.Close)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); homes.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })

	// The test's server answers at /, whatever the path.
	ask := func(uids ...string) (sharedhome.Warm, error) {
		return sharedhome.Router{URL: web.URL}.Warm(context.Background(), home, uids...)
	}
	until := func(what string, ok func(sharedhome.Warm, error) bool) {
		t.Helper()
		var warm sharedhome.Warm
		var err error
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if warm, err = ask("a", "b"); ok(warm, err) {
				return
			}
		}
		t.Fatalf("%s: last answer %+v, %v", what, warm, err)
	}
	if warm, err := ask("a"); err == nil {
		t.Fatalf("answered %+v before any Pod was looked up", warm)
	}
	close(lookups)
	// A live Pod that holds nothing is told from one nobody hears.
	until("an empty Home", func(warm sharedhome.Warm, err error) bool {
		held, heard := warm.Homes["10.0.0.1"]
		_, other := warm.Homes["10.0.0.2"]
		return err == nil && heard && len(held) == 0 && !other
	})
	fiberd.admit("a", "secret")
	until("a warm grant", func(warm sharedhome.Warm, err error) bool {
		return err == nil && slices.Equal(warm.Homes["10.0.0.1"], []string{"a"})
	})
	// Grants nobody asked about are not told of.
	if warm, err := ask("b"); err != nil || len(warm.Homes["10.0.0.1"]) != 0 {
		t.Errorf("asked about b, answered %+v, %v", warm, err)
	}
	fiberd.admit("b")
	until("a grant taken back", func(warm sharedhome.Warm, err error) bool {
		return err == nil && slices.Equal(warm.Homes["10.0.0.1"], []string{"b"})
	})
	// The router and a Pod that stops: nothing is warm there any more.
	server.Stop()
	until("a stopped Pod", func(warm sharedhome.Warm, err error) bool {
		return err == nil && len(warm.Homes) == 0 && len(warm.Unheard) == 2
	})
	gone.Store(true)
	until("no Pod", func(warm sharedhome.Warm, err error) bool { return err == nil && !warm.Anywhere("b") })

	if _, err := (sharedhome.Router{URL: web.URL}).Warm(context.Background(), "other.svc", "a"); err == nil {
		t.Error("answered for a Home it does not follow")
	}
}

// fiberd may end a stream at its deadline before the router does, or break
// it, and a grant it held warm before and after was warm throughout.
func TestSharedHomesKeepsAGrantBetweenStreams(t *testing.T) {
	var streams atomic.Int32
	homes := NewSharedHomes(&CallerGrants{Dial: func(context.Context, string, string) (FiberClient, error) {
		return &endingStreams{streams: &streams}, nil
	}}, "home.svc")
	homes.lookup = func(context.Context, string) ([]string, error) { return []string{"10.0.0.1"}, nil }
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); homes.Run(ctx) }()
	defer func() { stop(); <-done }()
	held := false
	for deadline := time.Now().Add(15 * time.Second); streams.Load() < 8; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the Pod is no longer watched")
		}
		warm, ok := homes.homes["home.svc"].answer([]string{"a"}, time.Now())
		if held && !(ok && warm.Anywhere("a")) {
			t.Fatalf("after %d streams the grant is gone: %+v", streams.Load(), warm)
		}
		held = held || ok && warm.Anywhere("a")
	}
	if !held {
		t.Fatal("the grant was never warm")
	}
}

// endingStreams is a fiberd whose streams end by themselves after one
// status, in turn at the deadline and broken.
type endingStreams struct {
	FiberClient
	streams *atomic.Int32
}

func (fiberd *endingStreams) Watch(_ context.Context, on func(consumer.Status)) error {
	on(consumer.Status{GrantUID: "a"})
	if fiberd.streams.Add(1)%2 == 0 {
		return status.Error(codes.Unavailable, "connection reset")
	}
	return status.Error(codes.DeadlineExceeded, "stream terminated by RST_STREAM with error code: CANCEL")
}

// A lookup that fails is no news of the Pods: those followed stay.
func TestSharedHomesKeepsItsPodsWhenALookupFails(t *testing.T) {
	var lookups atomic.Int32
	homes := NewSharedHomes(&CallerGrants{Dial: func(context.Context, string, string) (FiberClient, error) {
		return nil, errors.New("not dialled here")
	}}, "home.svc")
	homes.lookup = func(context.Context, string) ([]string, error) {
		if lookups.Add(1) > 1 {
			return nil, &net.DNSError{IsTimeout: true}
		}
		return []string{"10.0.0.1"}, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); homes.Run(ctx) }()
	defer func() { stop(); <-done }()
	for deadline := time.Now().Add(15 * time.Second); lookups.Load() < 3; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no second lookup")
		}
	}
	home := homes.homes["home.svc"]
	home.mu.Lock()
	defer home.mu.Unlock()
	if home.pods["10.0.0.1"] == nil {
		t.Error("a failed lookup dropped a Pod")
	}
}
