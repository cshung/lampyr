// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/hyperlight-dev/lampyr/internal/agentgateway"
	"github.com/hyperlight-dev/lampyr/internal/fiberdintegration"
	"github.com/hyperlight-dev/lampyr/internal/sharedhome"
	"github.com/hyperlight-dev/lampyr/internal/telemetry"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"google.golang.org/grpc"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// fiberd-k8s-controller's issuer, and where k8s/fiber-router.yaml mounts
// the router's client certificate, whose key every grant is bound to, and
// the fiberd CA.
const (
	issuerURL      = "https://fiberd-k8s-controller.fiberd-system.svc:8443"
	callerCertFile = "/var/run/fiberd/tls/tls.crt"
	callerKeyFile  = "/var/run/fiberd/tls/tls.key"
	fiberdCAFile   = "/var/run/fiberd/tls/ca.crt"
)

// apiClient reads CapacityGrants with the Pod's service account. It does
// not throttle: the router reads a grant at most once per refresh of it.
func apiClient() (dynamic.Interface, error) {
	config, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}
	config.Timeout = 30 * time.Second
	config.QPS = -1
	return dynamic.NewForConfig(config)
}

type routerFlags struct {
	listen              string
	routes              string
	metrics             string
	acquireTimeout      time.Duration
	cacheReuseEndpoints bool
	probe               string
	probePort           int
	initConfig          string
	initResolv          string
	gatewayConfig       string
	gatewayCertsDir     string
	handoffTLSDir       string
	handoffDNSListen    string
	gatewayDefaultCert  string
	gatewayDefaultKey   string
	gatewayReadinessURL string
	gatewayProbeURL     string
	extProcListen       string
	wsListen            string
	sharedHomes         string
}

func parseFlags(args []string) (routerFlags, error) {
	return parseFlagsTo(args, os.Stderr)
}

func parseFlagsTo(args []string, output io.Writer) (routerFlags, error) {
	fs := flag.NewFlagSet("fiber-router", flag.ContinueOnError)
	fs.SetOutput(output)
	var cfg routerFlags
	fs.StringVar(&cfg.listen, "listen", ":8080", "HTTP admin/probe or route address")
	fs.StringVar(&cfg.routes, "routes-dir", "", "optional local directory of Revision route JSON files")
	fs.StringVar(&cfg.metrics, "metrics-listen", ":9090", "Prometheus metrics address; empty disables it")
	fs.DurationVar(&cfg.acquireTimeout, "acquire-timeout", fiberdintegration.DefaultAcquireTimeout, "how long a request waits for its grant's home, and then for the clone")
	fs.BoolVar(&cfg.cacheReuseEndpoints, "cache-reuse-endpoints", true, "reuse verified Fiber endpoints between requests without per-request Clone RPCs")
	fs.StringVar(&cfg.probe, "probe", "", "GET a path from the running local router")
	fs.IntVar(&cfg.probePort, "probe-port", 8080, "local router port for --probe")
	fs.StringVar(&cfg.initConfig, "init-config", "", "write bootstrap agentgateway configuration to this file and exit")
	fs.StringVar(&cfg.initResolv, "init-resolv", "", "write bootstrap agentgateway resolv.conf to this file and exit")
	fs.StringVar(&cfg.gatewayConfig, "gateway-config", "", "live agentgateway configuration file path")
	fs.StringVar(&cfg.gatewayCertsDir, "gateway-certs-dir", "/var/run/lampyr-gateway/certs", "directory for materialized SNI TLS secrets")
	fs.StringVar(&cfg.handoffTLSDir, "handoff-tls-dir", "", "directory for materialized HANDOFF mTLS client keypair and server roots")
	fs.StringVar(&cfg.handoffDNSListen, "handoff-dns-listen", "127.0.0.1:53", "local .fiberd DNS listen address for agentgateway; empty disables it")
	fs.StringVar(&cfg.gatewayDefaultCert, "gateway-default-cert", "", "optional default HTTPS certificate file")
	fs.StringVar(&cfg.gatewayDefaultKey, "gateway-default-key", "", "optional default HTTPS private key file")
	fs.StringVar(&cfg.gatewayReadinessURL, "gateway-readiness-url", "http://127.0.0.1:15021/healthz/ready", "agentgateway readiness URL")
	fs.StringVar(&cfg.gatewayProbeURL, "gateway-probe-url", "http://127.0.0.1:8090", "agentgateway internal listener URL for config generation probes")
	fs.StringVar(&cfg.extProcListen, "extproc-listen", "127.0.0.1:18080", "local gRPC ext_proc listen address for agentgateway")
	fs.StringVar(&cfg.wsListen, "ws-listen", "127.0.0.1:18081", "local WebSocket tunnel listen address for agentgateway")
	fs.StringVar(&cfg.sharedHomes, "shared-homes", fiberdintegration.DefaultSharedHome, "comma-separated server names of the shared Homes whose warm grants to follow; empty follows none")
	if err := fs.Parse(args); err != nil {
		return routerFlags{}, err
	}
	if (cfg.gatewayDefaultCert == "") != (cfg.gatewayDefaultKey == "") {
		return routerFlags{}, errors.New(
			"-gateway-default-cert and -gateway-default-key must be set together",
		)
	}
	routesExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "routes-dir" {
			routesExplicit = true
		}
	})
	if !routesExplicit && cfg.gatewayConfig == "" {
		cfg.routes = "/var/lib/lampyr/routes"
	}
	return cfg, nil
}

func flagExitCode(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == mirrorGrantsCommand {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := mirrorGrants(ctx, os.Args[2:], os.Stderr); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			log.Print(err)
			os.Exit(2)
		}
		return
	}
	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		os.Exit(flagExitCode(err))
	}
	if cfg.initConfig != "" || cfg.initResolv != "" {
		if cfg.initConfig != "" {
			rendered, err := agentgateway.RenderConfig(agentgateway.ConfigOptions{}, nil)
			if err != nil {
				log.Fatal(err)
			}
			if _, err := agentgateway.WriteAtomic(cfg.initConfig, rendered); err != nil {
				log.Fatal(err)
			}
		}
		if cfg.initResolv != "" {
			if cfg.handoffDNSListen == "" {
				raw, err := os.ReadFile("/etc/resolv.conf")
				if err != nil {
					log.Fatal(err)
				}
				if _, err := agentgateway.WriteAtomic(cfg.initResolv, raw); err != nil {
					log.Fatal(err)
				}
			} else {
				nsHost := "127.0.0.1"
				if h, _, splitErr := net.SplitHostPort(cfg.handoffDNSListen); splitErr == nil && h != "" {
					nsHost = h
				}
				if err := agentgateway.WriteAgentgatewayResolvConf("/etc/resolv.conf", cfg.initResolv, nsHost); err != nil {
					log.Fatal(err)
				}
			}
		}
		return
	}
	if cfg.probe != "" {
		if err := writeProbeResponse(cfg.probePort, cfg.probe, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	stopTracing, err := telemetry.ConfigureTracing(ctx, "lampyr-fiber-router")
	if err != nil {
		log.Fatalf("configure tracing: %v", err)
	}
	shutdownTracing := func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := stopTracing(shutdown); err != nil {
			log.Printf("stop tracing: %v", err)
		}
	}
	defer shutdownTracing()
	client, err := apiClient()
	if err != nil {
		log.Fatal(err)
	}
	callerGrants := &fiberdintegration.CallerGrants{
		API: client, Issuer: issuerURL, CertFile: callerCertFile, KeyFile: callerKeyFile, CAFile: fiberdCAFile,
	}
	router, err := fiberdintegration.NewRouter(callerGrants, cfg.routes)
	if err != nil {
		log.Fatal(err)
	}
	if cfg.acquireTimeout <= 0 {
		router.Close()
		log.Fatal("-acquire-timeout must be positive")
	}
	router.AcquireTimeout = cfg.acquireTimeout
	router.CacheReuseEndpoints = cfg.cacheReuseEndpoints

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	var agwDrain func()
	if cfg.gatewayConfig != "" {
		router.SetReady(false)
		table := agentgateway.NewTable()
		extLis, err := net.Listen("tcp", cfg.extProcListen)
		if err != nil {
			router.Close()
			log.Fatalf("ext_proc listener: %v", err)
		}
		wsLis, err := net.Listen("tcp", cfg.wsListen)
		if err != nil {
			extLis.Close()
			router.Close()
			log.Fatalf("websocket listener: %v", err)
		}
		handoffTLSDir := cfg.handoffTLSDir
		if handoffTLSDir == "" {
			handoffTLSDir = filepath.Join(filepath.Dir(cfg.gatewayConfig), "handoff-tls")
		}
		var handoffDNS *agentgateway.HandoffDNS
		if cfg.handoffDNSListen != "" {
			upstreams, parseErr := agentgateway.ParseResolvConfServers("/etc/resolv.conf")
			if parseErr != nil && !errors.Is(parseErr, os.ErrNotExist) {
				log.Printf("parse /etc/resolv.conf: %v", parseErr)
			}
			dns := agentgateway.NewHandoffDNS(upstreams, agentgateway.ParseResolvConfSearch("/etc/resolv.conf")...)
			if err := dns.Start(cfg.handoffDNSListen); err != nil {
				wsLis.Close()
				extLis.Close()
				router.Close()
				log.Fatalf("handoff DNS listener: %v", err)
			}
			handoffDNS = dns
		}
		var handoffTLS *agentgateway.HandoffTLSStore
		if handoffDNS != nil {
			if store, err := agentgateway.NewHandoffTLSStore(handoffTLSDir, callerCertFile, callerKeyFile); err != nil {
				log.Printf("zero-loopback HANDOFF disabled (TLS store): %v", err)
			} else {
				handoffTLS = store
				callerGrants.LoadClientCert = store.ConfirmedClientCertificate
				store.AttachRouter(router)
			}
		}
		probeAddr := cfg.listen
		if strings.HasPrefix(probeAddr, ":") {
			probeAddr = "127.0.0.1" + probeAddr
		}
		agwController := &agentgateway.Controller{
			API:               client,
			Router:            router,
			Table:             table,
			SyncRevisions:     cfg.routes == "",
			ConfigPath:        cfg.gatewayConfig,
			CertsDir:          cfg.gatewayCertsDir,
			DefaultCert:       cfg.gatewayDefaultCert,
			DefaultKey:        cfg.gatewayDefaultKey,
			HandoffTLS:        handoffTLS,
			HandoffDNSEnabled: handoffDNS != nil,
			Options: agentgateway.ConfigOptions{
				ExtProcAddr:     cfg.extProcListen,
				WebSocketAddr:   cfg.wsListen,
				RouterProbeAddr: probeAddr,
			},
			ReadinessURL:       cfg.gatewayReadinessURL,
			GenerationProbeURL: cfg.gatewayProbeURL,
		}
		if handoffTLS != nil {
			handoffTLS.OnReload = agwController.ReloadHandoffTLS
		}

		agwReqCtx, cancelAgwRequests := context.WithCancel(context.Background())
		grpcServer := grpc.NewServer(
			grpc.NumStreamWorkers(uint32(max(runtime.GOMAXPROCS(0)*4, 32))),
			grpc.MaxConcurrentStreams(4096),
			grpc.InitialWindowSize(1<<20),
			grpc.InitialConnWindowSize(1<<20),
		)
		extprocv3.RegisterExternalProcessorServer(grpcServer, &agentgateway.ExtProcServer{
			Router:     router,
			Table:      table,
			HandoffDNS: handoffDNS,
			HandoffTLS: handoffTLS,
			BaseCtx:    agwReqCtx,
		})
		go func() {
			if err := grpcServer.Serve(extLis); err != nil {
				log.Printf("ext_proc server: %v", err)
			}
		}()
		wsHandler := &agentgateway.WebSocketHandler{
			Router:  router,
			Table:   table,
			BaseCtx: agwReqCtx,
		}
		wsServer := &http.Server{
			Handler:           wsHandler,
			ReadHeaderTimeout: 5 * time.Second,
			Protocols:         protocols,
			BaseContext:       func(net.Listener) context.Context { return agwReqCtx },
		}
		go func() {
			if err := wsServer.Serve(wsLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("websocket server: %v", err)
			}
		}()
		go agwController.Run(ctx)
		baseDrain := newAgwDrain(router, wsHandler, wsServer, grpcServer, cancelAgwRequests)
		agwDrain = func() {
			baseDrain()
			if handoffDNS != nil {
				_ = handoffDNS.Close()
			}
			if handoffTLS != nil {
				_ = handoffTLS.Close()
			}
		}
	}
	if cfg.metrics != "" {
		metricsServer := &http.Server{Addr: cfg.metrics, Handler: fiberdintegration.MetricsHandler(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("metrics listener: %v", err)
			}
		}()
		go func() {
			<-ctx.Done()
			metricsServer.Close()
		}()
	}
	var handler http.Handler
	if cfg.gatewayConfig != "" {
		// In agentgateway mode, -listen only answers readiness/health probes
		// and which grants a shared Home holds warm;
		// all workload routing goes through agentgateway and ext_proc/ws.
		admin := http.NewServeMux()
		admin.Handle("/", router.ProbeHandler())
		if names := splitNames(cfg.sharedHomes); len(names) > 0 {
			homes := fiberdintegration.NewSharedHomes(callerGrants, names...)
			go homes.Run(ctx)
			admin.Handle(sharedhome.WarmPath, homes)
		}
		handler = admin
	} else {
		handler = traceRouterHandler(router.Handler())
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, Protocols: protocols}
	listener, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		router.Close()
		log.Fatal(err)
	}
	log.Printf("Lampyr protocol consumer on %s", cfg.listen)
	if err := serveWithDrain(ctx, listener, server, router, agwDrain); err != nil {
		shutdownTracing()
		log.Println(err)
		os.Exit(1)
	}
}

func traceRouterHandler(handler http.Handler) http.Handler {
	return otelhttp.NewHandler(
		handler,
		"lampyr.router.request",
		otelhttp.WithFilter(traceRouterRequest),
		otelhttp.WithSpanNameFormatter(func(string, *http.Request) string {
			return "lampyr.router.request"
		}),
	)
}

func traceRouterRequest(request *http.Request) bool {
	if request.Header.Get("Knative-Serving-Namespace") != "" ||
		request.Header.Get("Knative-Serving-Revision") != "" {
		return true
	}
	return request.URL.Path != "/healthz" && request.URL.Path != "/readyz"
}

// drainTimeout is how long a shutdown lets requests, streams and WebSockets
// finish, within the Pod's terminationGracePeriodSeconds of 30 so their
// fibers are still released before the kubelet kills the router.
var drainTimeout = 20 * time.Second

func newAgwDrain(
	router *fiberdintegration.Router,
	wsHandler *agentgateway.WebSocketHandler,
	wsServer *http.Server,
	grpcServer *grpc.Server,
	cancelAgwRequests context.CancelFunc,
) func() {
	return func() {
		router.StopRequests()
		if wsHandler != nil {
			wsHandler.StopAccepting()
		}
		drainCtx, cancelDrain := context.WithTimeout(context.Background(), drainTimeout)
		defer cancelDrain()
		wsShutdownDone := make(chan struct{})
		go func() {
			defer close(wsShutdownDone)
			_ = wsServer.Shutdown(drainCtx)
		}()
		go grpcServer.GracefulStop()
		router.WaitRequests(drainCtx)
		if wsHandler != nil {
			_ = wsHandler.Wait(drainCtx)
		}
		<-wsShutdownDone
		cancelAgwRequests()
		grpcServer.Stop()
		_ = wsServer.Close()
	}
}

type routerLoop interface {
	Run(context.Context)
	Close() error
}

// serve runs router and server until ctx ends or the listener fails. Serve
// returns as soon as Shutdown starts, so it waits for the drain and then for
// the router's reload loop to stop before closing the router, which no
// request or sweep may use once it is closed. At the drain deadline, or at
// once if the listener failed, every request's context ends, which Shutdown
// alone does not do for streams and hijacked WebSockets, so their fibers are
// released before Close returns.
func serve(ctx context.Context, listener net.Listener, server *http.Server, router routerLoop) error {
	return serveWithDrain(ctx, listener, server, router, nil)
}

func serveWithDrain(ctx context.Context, listener net.Listener, server *http.Server, router routerLoop, extraDrain func()) error {
	base, endRequests := context.WithCancel(context.Background())
	defer endRequests()
	server.BaseContext = func(net.Listener) context.Context { return base }
	loop, stopLoop := context.WithCancel(context.Background())
	looped := make(chan struct{})
	go func() {
		defer close(looped)
		router.Run(loop)
	}()
	// drainTimer is written only by the drain goroutine, and the deferred
	// Stop runs after <-drained.
	var drainTimer *time.Timer
	defer func() {
		if drainTimer != nil {
			drainTimer.Stop()
		}
	}()
	drained := make(chan struct{})
	failed := make(chan struct{})
	go func() {
		defer close(drained)
		select {
		case <-ctx.Done():
		case <-failed:
			if extraDrain != nil {
				extraDrain()
			}
			// Nothing is left to drain, and waiting on ctx would outlive
			// serve.
			return
		}
		var wg sync.WaitGroup
		if extraDrain != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				extraDrain()
			}()
		}
		drainTimer = time.AfterFunc(drainTimeout, endRequests)
		closeCtx, cancel := context.WithTimeout(context.Background(), drainTimeout)
		defer cancel()
		if err := server.Shutdown(closeCtx); err != nil {
			log.Printf("router shutdown: %v", err)
			endRequests()
			server.Close()
		}
		wg.Wait()
	}()
	err := server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	} else {
		// The listener failed with no shutdown to drain, so nothing else
		// would end the requests in flight, and Router.Close waits for
		// each of their fibers' release.
		close(failed)
		endRequests()
		server.Close()
	}
	<-drained
	stopLoop()
	<-looped
	if closeErr := router.Close(); err == nil {
		err = closeErr
	}
	return err
}

func writeProbeResponse(port int, path string, output io.Writer) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("probe port must be between 1 and 65535")
	}
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\r\n") {
		return fmt.Errorf("probe path must be an absolute HTTP path")
	}
	response, err := (&http.Client{Timeout: 5 * time.Second}).Get(
		fmt.Sprintf("http://127.0.0.1:%d%s", port, path),
	)
	if err != nil {
		return fmt.Errorf("probe local router: %w", err)
	}
	defer response.Body.Close()
	var encoded bytes.Buffer
	if err := response.Write(&encoded); err != nil {
		return fmt.Errorf("encode probe response: %w", err)
	}
	if _, err := io.Copy(output, &encoded); err != nil {
		return fmt.Errorf("write probe response: %w", err)
	}
	return nil
}

// splitNames reads a comma-separated list, without its empty items.
func splitNames(list string) []string {
	var names []string
	for _, name := range strings.Split(list, ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return names
}
