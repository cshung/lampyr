// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

// This helper runs inside an explicitly selected disposable Kind node.
package main

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type payload struct {
	Workload   string `json:"workload"`
	ID         string `json:"id"`
	Instance   string `json:"instance"`
	Connection int    `json:"connection"`
	Sequence   int    `json:"sequence"`
}

func event(name string, data any) {
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"event": name, "time": time.Now().UTC(), "data": data,
	})
}

func checkPayload(data []byte, marker, id string) (payload, error) {
	var p payload
	if err := json.Unmarshal(data, &p); err != nil {
		return p, err
	}
	if p.Workload != marker || p.ID != id {
		return p, fmt.Errorf("wrong payload: %s", data)
	}
	return p, nil
}

func request(client *http.Client, base, namespace, revision, path string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Host = revision + "." + namespace + ".svc.cluster.local"
	return client.Do(req)
}

func sockets(root string, port int) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(root), "net/tcp"))
	if err != nil {
		return nil, err
	}
	var rows []string
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		_, hexPort, _ := strings.Cut(fields[1], ":")
		p, err := strconv.ParseInt(hexPort, 16, 32)
		if err != nil {
			return nil, err
		}
		if int(p) == port || (port == 0 && p >= 30000 && p <= 32767) {
			rows = append(rows, line)
		}
	}
	return rows, nil
}

func relayOpen(rows []string) bool {
	for _, row := range rows {
		state := strings.Fields(row)[3]
		// CLOSE_WAIT still owns a server socket after the peer sends FIN.
		if state == "01" || state == "0A" || state == "08" {
			return true
		}
	}
	return false
}

var errCloseFrame = errors.New("WebSocket close frame")

func frame(reader *bufio.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if header[0]&15 == 8 {
		return nil, errCloseFrame
	}
	if header[0] != 0x81 || header[1]&0x80 != 0 {
		return nil, fmt.Errorf("unexpected frame %x", header)
	}
	size := int(header[1] & 127)
	switch size {
	case 126:
		var extra [2]byte
		if _, err := io.ReadFull(reader, extra[:]); err != nil {
			return nil, err
		}
		size = int(binary.BigEndian.Uint16(extra[:]))
	case 127:
		return nil, fmt.Errorf("unexpected 64-bit frame")
	}
	if size > 4096 {
		return nil, fmt.Errorf("frame too large: %d", size)
	}
	data := make([]byte, size)
	_, err := io.ReadFull(reader, data)
	return data, err
}

func held(base, namespace, revision, marker, mode string) (func(), <-chan error, error) {
	var reader *bufio.Reader
	var closeClient func()
	client := &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{}}
	if mode == "stream" {
		res, err := request(client, base, namespace, revision, "/stream?id=held-stream")
		if err != nil {
			return nil, nil, err
		}
		closeClient = func() { _ = res.Body.Close(); client.CloseIdleConnections() }
		if res.StatusCode != 200 {
			closeClient()
			return nil, nil, fmt.Errorf("stream HTTP %d", res.StatusCode)
		}
		reader = bufio.NewReader(res.Body)
	} else {
		u, err := url.Parse(base)
		if err != nil {
			return nil, nil, err
		}
		conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
		if err != nil {
			return nil, nil, err
		}
		closeClient = func() { _ = conn.Close() }
		_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
		req, _ := http.NewRequest(http.MethodGet, base+"/ws?id=held-websocket", nil)
		key := "cm91dGVyLWUyZS1wcm9iZQ=="
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", key)
		req.Host = revision + "." + namespace + ".svc.cluster.local"
		if err := req.Write(conn); err != nil {
			closeClient()
			return nil, nil, err
		}
		reader = bufio.NewReader(conn)
		res, err := http.ReadResponse(reader, req)
		if err != nil {
			closeClient()
			return nil, nil, err
		}
		digest := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		if res.StatusCode != 101 || res.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(digest[:]) {
			closeClient()
			return nil, nil, fmt.Errorf("invalid WebSocket upgrade: HTTP %d", res.StatusCode)
		}
	}
	read := func(sequence int) error {
		var data []byte
		var err error
		if mode == "stream" {
			data, err = reader.ReadBytes('\n')
		} else {
			data, err = frame(reader)
		}
		if err != nil {
			return err
		}
		p, err := checkPayload(data, marker, "held-"+mode)
		if err == nil && p.Sequence != sequence {
			err = fmt.Errorf("sequence = %d, want %d", p.Sequence, sequence)
		}
		if err == nil {
			event("held-payload", p)
		}
		return err
	}
	for i := 0; i < 3; i++ {
		if err := read(i); err != nil {
			closeClient()
			return nil, nil, err
		}
	}
	ended := make(chan error, 1)
	go func() {
		for i := 3; ; i++ {
			if err := read(i); err != nil {
				event("held-peer-ended", err.Error())
				ended <- err
				return
			}
		}
	}()
	return closeClient, ended, nil
}

func revoked(root, uid string, audit *os.File) error {
	reader := bufio.NewReader(audit)
	denySeen, auditSeen := false, false
	pending := ""
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		data, err := os.ReadFile(filepath.Join(root, "var/lib/fiberd/private/revoked.json"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil && !denySeen {
			var entries map[string]time.Time
			if err := json.Unmarshal(data, &entries); err != nil {
				return err
			}
			if _, ok := entries[uid]; ok {
				denySeen = true
				event("deny-list-observed", uid)
			}
		}
		for {
			line, err := reader.ReadString('\n')
			pending += line
			if err != nil {
				if err != io.EOF {
					return err
				}
				break
			}
			var rec struct {
				Event string                    `json:"event"`
				Fence struct{ GrantUID string } `json:"fence"`
			}
			if err := json.Unmarshal([]byte(pending), &rec); err != nil {
				return err
			}
			if rec.Fence.GrantUID == uid {
				event("audit-observed", json.RawMessage(pending))
				if rec.Event == "revoke" {
					auditSeen = true
				}
				if rec.Event == "redeliver" {
					return fmt.Errorf("grant redelivered")
				}
			}
			pending = ""
		}
		if denySeen && auditSeen {
			return nil
		}
		time.Sleep(time.Millisecond)
	}
	return fmt.Errorf("missing revoke evidence: deny=%t audit=%t", denySeen, auditSeen)
}

func revoke(root string, beforeUnlink func() error) error {
	if root == "" {
		return fmt.Errorf("revoke requires -root")
	}
	grants, err := filepath.Glob(filepath.Join(root, "run/fiberd/grants/*.jwt"))
	if err != nil || len(grants) != 1 {
		return fmt.Errorf("expected one grant: %v (%v)", grants, err)
	}
	uid := strings.TrimSuffix(filepath.Base(grants[0]), ".jwt")
	audit, err := os.Open(filepath.Join(root, "var/lib/fiberd/private/audit.jsonl"))
	if err != nil {
		return err
	}
	defer audit.Close()
	if _, err := audit.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	if beforeUnlink != nil {
		if err := beforeUnlink(); err != nil {
			return err
		}
	}
	event("grant-unlink-start", uid)
	if err := os.Remove(grants[0]); err != nil {
		return err
	}
	event("grant-unlink-returned", uid)
	return revoked(root, uid, audit)
}

func connection(root, base, namespace, revision, marker, mode string) error {
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
	defer client.CloseIdleConnections()
	var previous payload
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("warm-%d", i)
		res, err := request(client, base, namespace, revision, "/?id="+id)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil {
			return err
		}
		if res.StatusCode != 200 {
			return fmt.Errorf("warm HTTP %d: %s", res.StatusCode, data)
		}
		p, err := checkPayload(data, marker, id)
		if err != nil {
			return err
		}
		event("warm", p)
		if i == 11 && (p.Instance == "" || p.Connection == 0 || p.Instance != previous.Instance || p.Connection != previous.Connection) {
			return fmt.Errorf("upstream keep-alive not established: %+v then %+v", previous, p)
		}
		previous = p
		time.Sleep(100 * time.Millisecond)
	}
	var ended <-chan error
	var closeClient func()
	if mode != "idle" {
		var err error
		heldMode := strings.TrimSuffix(mode, "-half-open")
		closeClient, ended, err = held(base, namespace, revision, marker, heldMode)
		if err != nil {
			return err
		}
		defer closeClient()
	}
	rows, err := sockets(root, 0)
	if err != nil {
		return err
	}
	port := 0
	for _, row := range rows {
		fields := strings.Fields(row)
		if fields[3] == "01" {
			_, hexPort, _ := strings.Cut(fields[1], ":")
			p, _ := strconv.ParseInt(hexPort, 16, 32)
			if port != 0 && port != int(p) {
				return fmt.Errorf("ambiguous relay: %v", rows)
			}
			port = int(p)
		}
	}
	if port == 0 {
		return fmt.Errorf("no established upstream relay: %v", rows)
	}
	event("relay-before", rows)
	if err := revoke(root, func() error {
		select {
		case err := <-ended:
			return fmt.Errorf("held relay closed before revoke: %w", err)
		default:
			return nil
		}
	}); err != nil {
		return err
	}
	if ended != nil {
		select {
		case err := <-ended:
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) &&
				!errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, errCloseFrame) {
				return fmt.Errorf("not a peer closure: %w", err)
			}
		case <-time.After(3 * time.Second):
			return fmt.Errorf("held relay did not close")
		}
	}
	for deadline := time.Now().Add(3 * time.Second); ; {
		rows, err = sockets(root, port)
		if err != nil {
			return err
		}
		if !relayOpen(rows) {
			event("relay-closed", rows)
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("relay still owns an open server socket: %v", rows)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if closeClient != nil {
		if mode == "websocket-half-open" {
			diagnostic := &http.Client{Timeout: time.Second}
			res, err := request(diagnostic, base, namespace, revision, "/?id=half-open-diagnostic")
			if err != nil {
				event("half-open-diagnostic", map[string]any{"error": err.Error()})
				if !errors.Is(err, context.DeadlineExceeded) {
					return err
				}
			} else {
				data, readErr := io.ReadAll(res.Body)
				_ = res.Body.Close()
				event("half-open-diagnostic", map[string]any{"status": res.StatusCode, "body": string(data)})
				if readErr != nil || res.StatusCode != 503 || string(data) != "no Fiber is available for this Revision\n" {
					return fmt.Errorf("half-open diagnostic HTTP %d: %s (%v)", res.StatusCode, data, readErr)
				}
			}
			diagnostic.CloseIdleConnections()
		}
		// Check server sockets before client closure can cause their teardown.
		// Then release the half-open WebSocket before checking availability.
		closeClient()
		event("held-client-closed", nil)
	}
	for i := 0; i < 10; i++ {
		res, err := request(client, base, namespace, revision, fmt.Sprintf("/?id=post-revoke-%d", i))
		if err != nil {
			return err
		}
		data, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		event("post-revoke", map[string]any{"status": res.StatusCode, "body": string(data)})
		if err != nil || res.StatusCode != 503 || string(data) != "no Fiber is available for this Revision\n" {
			return fmt.Errorf("post-revoke HTTP %d: %s (%v)", res.StatusCode, data, err)
		}
	}
	return nil
}

func proxy(listen, upstream string) error {
	target, err := url.Parse(upstream)
	if err != nil {
		return err
	}
	var listener net.Listener
	for deadline := time.Now().Add(20 * time.Second); ; {
		listener, err = net.Listen("tcp4", listen)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
	event("bound", listen)
	p := httputil.NewSingleHostReverseProxy(target)
	return http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		event("received", map[string]string{
			"remote": r.RemoteAddr, "method": r.Method, "path": r.URL.RequestURI(),
		})
		p.ServeHTTP(w, r)
	}))
}

type trafficSample struct {
	Phase    string `json:"phase"`
	ID       string `json:"id"`
	Status   int    `json:"status,omitempty"`
	Instance string `json:"instance,omitempty"`
	Error    string `json:"error,omitempty"`
}

func unavailableNetwork(err error) bool {
	var netErr net.Error
	return (errors.As(err, &netErr) && netErr.Timeout()) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET)
}

func sampleTraffic(client *http.Client, base, namespace, revision, marker, phase, id string, allowUnavailable, allowRevisionUnready bool) (sample trafficSample, err error) {
	sample = trafficSample{Phase: phase, ID: id}
	defer func() {
		if err != nil {
			sample.Error = err.Error()
		}
	}()
	permitted := allowUnavailable && phase != "warm"
	res, err := request(client, base, namespace, revision, "/?id="+url.QueryEscape(id))
	if err != nil {
		if permitted && unavailableNetwork(err) {
			sample.Error = err.Error()
			return sample, nil
		}
		return sample, err
	}
	defer res.Body.Close()
	sample.Status = res.StatusCode
	if res.StatusCode != http.StatusOK && !(permitted && (res.StatusCode == http.StatusBadGateway || res.StatusCode == http.StatusServiceUnavailable)) {
		return sample, fmt.Errorf("unexpected HTTP %d", res.StatusCode)
	}
	data, err := io.ReadAll(res.Body)
	if err != nil {
		if permitted && res.StatusCode != http.StatusServiceUnavailable && unavailableNetwork(err) {
			sample.Error = err.Error()
			return sample, nil
		}
		return sample, err
	}
	switch res.StatusCode {
	case http.StatusServiceUnavailable:
		revisionUnreadyOK := allowRevisionUnready && (phase == "fault" || phase == "recovery")
		if string(data) != "no Fiber is available for this Revision\n" &&
			!(revisionUnreadyOK && string(data) == "Knative Revision is not ready\n") {
			return sample, fmt.Errorf("unexpected HTTP 503 body: %q", data)
		}
		sample.Error = strings.TrimSuffix(string(data), "\n")
	case http.StatusBadGateway:
		sample.Error = "HTTP 502 Bad Gateway"
	default:
		p, err := checkPayload(data, marker, id)
		if err != nil {
			return sample, err
		}
		sample.Instance = p.Instance
		if p.Instance == "" {
			return sample, fmt.Errorf("missing instance")
		}
	}
	return sample, nil
}

func traffic(base, namespace, revision, marker, phaseFile, stopFile string, allowUnavailable, allowRevisionUnready bool) error {
	if base == "" || namespace == "" || revision == "" || marker == "" || phaseFile == "" || stopFile == "" {
		return fmt.Errorf("traffic requires -router, -namespace, -revision, -marker, -phase-file and -stop-file")
	}
	client := &http.Client{
		Timeout: time.Second, Transport: &http.Transport{},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	prefix := fmt.Sprintf("traffic-%d-%d", os.Getpid(), time.Now().UnixNano())
	for i := uint64(0); ; i++ {
		if _, err := os.Stat(stopFile); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stop file: %w", err)
		}
		data, err := os.ReadFile(phaseFile)
		if err != nil {
			return fmt.Errorf("phase file: %w", err)
		}
		phase := strings.TrimSpace(string(data))
		switch phase {
		case "warm", "fault", "blocked", "recovery":
		default:
			return fmt.Errorf("invalid traffic phase %q", phase)
		}
		sample, err := sampleTraffic(client, base, namespace, revision, marker, phase, fmt.Sprintf("%s-%d", prefix, i), allowUnavailable, allowRevisionUnready)
		event("sample", sample)
		if err != nil {
			return err
		}
		<-ticker.C
	}
}

func control(address string, blocked bool, dial func(string, string, time.Duration) (net.Conn, error)) error {
	conn, err := dial("tcp", address, 2*time.Second)
	if err != nil {
		var netErr net.Error
		if blocked && errors.As(err, &netErr) && netErr.Timeout() {
			event("control-blocked", map[string]string{"address": address, "error": err.Error()})
			return nil
		}
		return err
	}
	if blocked {
		_ = conn.Close()
		return fmt.Errorf("control %s reachable, expected TCP dial timeout", address)
	}
	event("control-reachable", map[string]string{
		"local": conn.LocalAddr().String(), "remote": conn.RemoteAddr().String(),
	})
	return conn.Close()
}

func main() {
	mode := flag.String("mode", "", "idle, stream, websocket, websocket-half-open, proxy, control, control-blocked, traffic, or revoke")
	root := flag.String("root", "", "fiberd /proc/PID/root")
	base := flag.String("router", "", "router HTTP URL")
	namespace := flag.String("namespace", "", "Serving namespace")
	revision := flag.String("revision", "", "Serving revision")
	marker := flag.String("marker", "", "expected workload marker")
	listen := flag.String("listen", "", "proxy listen address")
	upstream := flag.String("upstream", "", "replacement real revision relay URL")
	address := flag.String("address", "", "control TCP address to probe")
	phaseFile := flag.String("phase-file", "", "traffic phase file: warm, fault, blocked, or recovery")
	stopFile := flag.String("stop-file", "", "stop traffic when this file exists")
	allowUnavailable := flag.Bool("allow-unavailable", false, "permit no-Fiber 503, HTTP 502, and timeout/EOF/reset outside the warm traffic phase")
	allowRevisionUnready := flag.Bool("allow-revision-unready", false, "permit Knative Revision not-ready 503s during fault and recovery phases")
	flag.Parse()
	var err error
	switch *mode {
	case "idle", "stream", "websocket", "websocket-half-open":
		err = connection(*root, *base, *namespace, *revision, *marker, *mode)
	case "proxy":
		err = proxy(*listen, *upstream)
	case "traffic":
		err = traffic(*base, *namespace, *revision, *marker, *phaseFile, *stopFile, *allowUnavailable, *allowRevisionUnready)
	case "revoke":
		err = revoke(*root, nil)
	case "control", "control-blocked":
		err = control(*address, *mode == "control-blocked", net.DialTimeout)
	default:
		err = fmt.Errorf("invalid mode %q", *mode)
	}
	if err != nil {
		event("failed", err.Error())
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *mode == "websocket-half-open" {
		event("diagnostic-complete", *mode)
	} else {
		event("passed", *mode)
	}
}
