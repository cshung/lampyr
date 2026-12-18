// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"github.com/hyperlight-dev/lampyr/internal/sharedhome"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// mirrorGrantsCommand runs this binary as the shared Home's sidecar, which
// k8s/fiber-home.yaml starts beside fiberd.
const mirrorGrantsCommand = "mirror-grants"

type mirrorFlags struct {
	namespace, name, dir, address, home, router, listen string
	readyAfter                                          time.Duration
}

func parseMirrorFlags(args []string, output io.Writer) (mirrorFlags, error) {
	fs := flag.NewFlagSet("fiber-router "+mirrorGrantsCommand, flag.ContinueOnError)
	fs.SetOutput(output)
	var cfg mirrorFlags
	var secret string
	fs.StringVar(&secret, "secret", "", "the grants Secret to mirror, as NAMESPACE/NAME")
	fs.StringVar(&cfg.dir, "dir", "", "fiberd's -grants-dir, which nothing else may write")
	fs.StringVar(&cfg.address, "address", "", "this Pod's IP, by which the fiber-router tells its fiberd from another Pod's")
	fs.StringVar(&cfg.home, "home", fiberdintegration.DefaultSharedHome, "the server name of this Home")
	fs.StringVar(&cfg.router, "router", sharedhome.DefaultRouterURL, "the fiber-router's admin URL")
	fs.StringVar(&cfg.listen, "listen", ":18091", "where to answer /readyz, the Pod's readiness while it takes over the Home's grants")
	fs.DurationVar(&cfg.readyAfter, "ready-after", 5*time.Minute, "how long a grant that does not warm may keep the Pod from being ready")
	if err := fs.Parse(args); err != nil {
		return mirrorFlags{}, err
	}
	var ok bool
	if cfg.namespace, cfg.name, ok = strings.Cut(secret, "/"); !ok || cfg.namespace == "" || cfg.name == "" {
		return mirrorFlags{}, fmt.Errorf("-secret %q is not NAMESPACE/NAME", secret)
	}
	if cfg.dir == "" || cfg.address == "" {
		return mirrorFlags{}, errors.New("-dir and -address are required")
	}
	return cfg, nil
}

func mirrorGrants(ctx context.Context, args []string, output io.Writer) error {
	cfg, err := parseMirrorFlags(args, output)
	if err != nil {
		return err
	}
	// No Timeout, which would cut the watch short too.
	config, err := rest.InClusterConfig()
	if err != nil {
		return err
	}
	api, err := dynamic.NewForConfig(config)
	if err != nil {
		return err
	}
	mirror := &sharedhome.Mirror{
		API: api, Namespace: cfg.namespace, Name: cfg.name, Dir: cfg.dir,
		Address: cfg.address, ReadyAfter: cfg.readyAfter,
		Warm: func(ctx context.Context, uids ...string) (sharedhome.Warm, error) {
			return sharedhome.Router{URL: cfg.router}.Warm(ctx, cfg.home, uids...)
		},
	}
	listener, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: mirrorReadiness(mirror.Ready), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	mirror.Run(ctx)
	return nil
}

// mirrorReadiness answers the kubelet's readiness probe.
func mirrorReadiness(ready func() error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if err := ready(); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}
