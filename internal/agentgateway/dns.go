// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Hyperlight Authors.

package agentgateway

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Azure/fiberd/pkg/handoff"
)

const (
	dnsHeaderLen = 12
	dnsTypeA     = 1
	dnsTypeAAAA  = 28
	dnsTypeANY   = 255
	dnsClassIN   = 1
	dnsClassANY  = 255

	dnsRcodeNoError  = 0
	dnsRcodeFormErr  = 1
	dnsRcodeServFail = 2
	dnsRcodeNXDomain = 3
	dnsRcodeNotImpl  = 4

	handoffDNSTTLSeconds    = 5
	minHandoffRouteHold     = 5 * time.Minute
	handoffDNSSweepInterval = 5 * time.Second
	upstreamDNSForwardWait  = 2 * time.Second
)

type handoffDNSEntry struct {
	addr      netip.Addr
	expiresAt time.Time
}

// HandoffDNS resolves `<routing_key>.fiberd` queries to active Home Pod IPs on
// UDP and TCP (127.0.0.1:53 inside the gateway Pod) and forwards all other DNS
// queries to upstream cluster nameservers.
type HandoffDNS struct {
	mu             sync.RWMutex
	routes         map[string]handoffDNSEntry
	nextSweep      time.Time
	upstreams      []string
	searchSuffixes []string
	now            func() time.Time

	udpConn net.PacketConn
	tcpLis  net.Listener
	wg      sync.WaitGroup
}

// NewHandoffDNS constructs a HandoffDNS responder forwarding non-`.fiberd`
// queries to upstreams (`host:port`, typically parsed from `/etc/resolv.conf`).
func NewHandoffDNS(upstreams []string, searchDomains ...string) *HandoffDNS {
	suffixes := []string{".svc.cluster.local", ".cluster.local"}
	for _, s := range searchDomains {
		clean := strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
		if clean != "" {
			suffixes = append(suffixes, "."+clean)
		}
	}
	return &HandoffDNS{
		routes:         make(map[string]handoffDNSEntry),
		upstreams:      append([]string(nil), upstreams...),
		searchSuffixes: suffixes,
		now:            time.Now,
	}
}

// Start binds UDP and TCP DNS listeners on listenAddr (for example
// `127.0.0.1:53` or `127.0.0.1:0` in tests).
func (d *HandoffDNS) Start(listenAddr string) error {
	tcpLis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen handoff DNS TCP %s: %w", listenAddr, err)
	}
	actualAddr := tcpLis.Addr().String()
	udpConn, err := net.ListenPacket("udp", actualAddr)
	if err != nil {
		_ = tcpLis.Close()
		return fmt.Errorf("listen handoff DNS UDP %s: %w", actualAddr, err)
	}
	d.tcpLis = tcpLis
	d.udpConn = udpConn
	d.wg.Add(2)
	go func() {
		defer d.wg.Done()
		d.serveUDP()
	}()
	go func() {
		defer d.wg.Done()
		d.serveTCP()
	}()
	return nil
}

// Addr returns the bound `host:port` once Start has succeeded.
func (d *HandoffDNS) Addr() string {
	if d == nil || d.tcpLis == nil {
		return ""
	}
	return d.tcpLis.Addr().String()
}

// Close stops both UDP and TCP listeners and waits for workers to exit.
func (d *HandoffDNS) Close() error {
	if d == nil {
		return nil
	}
	var errs []error
	if d.udpConn != nil {
		errs = append(errs, d.udpConn.Close())
	}
	if d.tcpLis != nil {
		errs = append(errs, d.tcpLis.Close())
	}
	d.wg.Wait()
	return errors.Join(errs...)
}

// Register maps `<routingKey>.fiberd` to hostIP until at least until.
func (d *HandoffDNS) Register(routingKey, hostIP string, until time.Time) error {
	if d == nil {
		return nil
	}
	key := strings.ToLower(strings.TrimSpace(routingKey))
	if key == "" || strings.ContainsRune(key, '.') {
		return fmt.Errorf("invalid handoff routing key %q", routingKey)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(hostIP))
	if err != nil {
		return fmt.Errorf("parse handoff host IP %q: %w", hostIP, err)
	}
	addr = addr.Unmap()

	now := d.currentTime()
	minExp := now.Add(minHandoffRouteHold)
	if until.Before(minExp) {
		until = minExp
	}

	d.mu.Lock()
	d.routes[key] = handoffDNSEntry{addr: addr, expiresAt: until}
	if d.nextSweep.IsZero() {
		d.nextSweep = now.Add(handoffDNSSweepInterval)
	} else if !now.Before(d.nextSweep) {
		for k, entry := range d.routes {
			if !now.Before(entry.expiresAt) {
				delete(d.routes, k)
			}
		}
		d.nextSweep = now.Add(handoffDNSSweepInterval)
	}
	d.mu.Unlock()
	return nil
}

func (d *HandoffDNS) lookup(routingKey string) (netip.Addr, bool) {
	now := d.currentTime()
	d.mu.RLock()
	entry, ok := d.routes[routingKey]
	d.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return netip.Addr{}, false
	}
	return entry.addr, true
}

func (d *HandoffDNS) currentTime() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

func (d *HandoffDNS) serveUDP() {
	buf := make([]byte, 4096)
	for {
		n, peerAddr, err := d.udpConn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func(query []byte, addr net.Addr) {
			if resp := d.handleQuery(query, false); len(resp) > 0 {
				_, _ = d.udpConn.WriteTo(resp, addr)
			}
		}(pkt, peerAddr)
	}
}

func (d *HandoffDNS) serveTCP() {
	for {
		conn, err := d.tcpLis.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go d.handleTCPConn(conn)
	}
}

func (d *HandoffDNS) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	var lenBuf [2]byte
	for {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 {
			return
		}
		query := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		resp := d.handleQuery(query, true)
		if len(resp) == 0 || len(resp) > 0xffff {
			return
		}
		out := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
		copy(out[2:], resp)
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

func (d *HandoffDNS) handleQuery(query []byte, overTCP bool) []byte {
	if len(query) < dnsHeaderLen {
		return nil
	}
	id := binary.BigEndian.Uint16(query[0:2])
	flags := binary.BigEndian.Uint16(query[2:4])
	if flags&0x8000 != 0 {
		// Ignore response packets sent to our listener.
		return nil
	}
	opcode := (flags >> 11) & 0x0f
	rd := flags & 0x0100
	qdCount := binary.BigEndian.Uint16(query[4:6])
	if opcode != 0 || qdCount == 0 {
		return buildDNSError(id, rd, nil, dnsRcodeNotImpl)
	}

	qname, qEnd, ok := readDNSQuestionName(query, dnsHeaderLen)
	if !ok || qEnd+4 > len(query) {
		return buildDNSError(id, rd, nil, dnsRcodeFormErr)
	}
	qtype := binary.BigEndian.Uint16(query[qEnd : qEnd+2])
	qclass := binary.BigEndian.Uint16(query[qEnd+2 : qEnd+4])
	questionBytes := query[dnsHeaderLen : qEnd+4]

	lowerName := strings.ToLower(strings.TrimSuffix(qname, "."))
	if lowerName == "fiberd" || strings.HasSuffix(lowerName, handoff.Suffix) {
		rk, hasPrefix := strings.CutSuffix(lowerName, handoff.Suffix)
		if !hasPrefix || rk == "" || strings.ContainsRune(rk, '.') {
			return buildDNSError(id, rd, questionBytes, dnsRcodeNXDomain)
		}
		addr, found := d.lookup(rk)
		if !found {
			return buildDNSError(id, rd, questionBytes, dnsRcodeNXDomain)
		}
		if qclass != dnsClassIN && qclass != dnsClassANY {
			return buildDNSAnswer(id, rd, questionBytes, 0, nil)
		}
		switch {
		case addr.Is4() && (qtype == dnsTypeA || qtype == dnsTypeANY):
			v4 := addr.As4()
			return buildDNSAnswer(id, rd, questionBytes, dnsTypeA, v4[:])
		case addr.Is6() && (qtype == dnsTypeAAAA || qtype == dnsTypeANY):
			v6 := addr.As16()
			return buildDNSAnswer(id, rd, questionBytes, dnsTypeAAAA, v6[:])
		default:
			// RFC 2308 NODATA (NOERROR + 0 answers) so dual-stack resolvers
			// asking A and AAAA concurrently never fail the matching family.
			return buildDNSAnswer(id, rd, questionBytes, 0, nil)
		}
	}
	if isFiberdSearchDomainQuery(lowerName, d.searchSuffixes) {
		// Short-circuit resolv.conf search-domain expansions of `<rk>.fiberd`
		// locally without forwarding per-Fiber queries to CoreDNS, while still
		// forwarding legitimate public domains such as `api.fiberd.io`.
		return buildDNSError(id, rd, questionBytes, dnsRcodeNXDomain)
	}

	return d.forwardUpstream(query, id, rd, questionBytes, overTCP)
}

func (d *HandoffDNS) forwardUpstream(query []byte, id, rd uint16, questionBytes []byte, overTCP bool) []byte {
	for _, upstream := range d.upstreams {
		ctx, cancel := context.WithTimeout(context.Background(), upstreamDNSForwardWait)
		var resp []byte
		var err error
		if overTCP {
			resp, err = exchangeDNSTCP(ctx, upstream, query)
		} else {
			// Relay UDP replies (including TC=1 truncation flags) unchanged so
			// clients retry over TCP within their own buffer/EDNS limits.
			resp, err = exchangeDNSUDP(ctx, upstream, query)
		}
		cancel()
		if err == nil && len(resp) >= dnsHeaderLen {
			return resp
		}
	}
	return buildDNSError(id, rd, questionBytes, dnsRcodeServFail)
}

func exchangeDNSUDP(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func exchangeDNSTCP(ctx context.Context, upstream string, query []byte) ([]byte, error) {
	if len(query) > 0xffff {
		return nil, errors.New("DNS query too large for TCP")
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	out := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(out[:2], uint16(len(query)))
	copy(out[2:], query)
	if _, err := conn.Write(out); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func readDNSQuestionName(pkt []byte, offset int) (string, int, bool) {
	var labels []string
	pos := offset
	totalLen := 0
	for {
		if pos >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[pos])
		pos++
		if l == 0 {
			return strings.Join(labels, "."), pos, true
		}
		// Reject compression pointers or extended labels in the first question.
		if l&0xc0 != 0 || l > 63 || pos+l > len(pkt) {
			return "", 0, false
		}
		totalLen += l + 1
		if totalLen > 255 {
			return "", 0, false
		}
		labels = append(labels, string(pkt[pos:pos+l]))
		pos += l
	}
}

func buildDNSError(id, rd uint16, question []byte, rcode uint16) []byte {
	out := make([]byte, dnsHeaderLen+len(question))
	binary.BigEndian.PutUint16(out[0:2], id)
	// QR=1, AA=1, RA=1 + RD + RCODE.
	binary.BigEndian.PutUint16(out[2:4], 0x8480|rd|(rcode&0x0f))
	if len(question) > 0 {
		binary.BigEndian.PutUint16(out[4:6], 1)
		copy(out[dnsHeaderLen:], question)
	}
	return out
}

func buildDNSAnswer(id, rd uint16, question []byte, rrType uint16, rdata []byte) []byte {
	ansLen := 0
	if len(rdata) > 0 {
		ansLen = 12 + len(rdata)
	}
	out := make([]byte, dnsHeaderLen+len(question)+ansLen)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x8480|rd)
	binary.BigEndian.PutUint16(out[4:6], 1)
	if len(rdata) > 0 {
		binary.BigEndian.PutUint16(out[6:8], 1)
	}
	copy(out[dnsHeaderLen:], question)
	if len(rdata) > 0 {
		ans := out[dnsHeaderLen+len(question):]
		// Pointer to QNAME at byte 12 (0xc00c).
		binary.BigEndian.PutUint16(ans[0:2], 0xc00c)
		binary.BigEndian.PutUint16(ans[2:4], rrType)
		binary.BigEndian.PutUint16(ans[4:6], dnsClassIN)
		binary.BigEndian.PutUint32(ans[6:10], handoffDNSTTLSeconds)
		binary.BigEndian.PutUint16(ans[10:12], uint16(len(rdata)))
		copy(ans[12:], rdata)
	}
	return out
}

// ParseResolvConfServers extracts non-loopback `host:53` nameservers from a
// resolv.conf file so HandoffDNS never forwards queries back to itself.
func ParseResolvConfServers(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var servers []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		servers = append(servers, net.JoinHostPort(addr.Unmap().String(), "53"))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return servers, nil
}

func isFiberdSearchDomainQuery(lowerName string, suffixes []string) bool {
	rk, rest, ok := strings.Cut(lowerName, ".fiberd.")
	if !ok || rk == "" || strings.ContainsRune(rk, '.') || rest == "" {
		return false
	}
	if rest == "cluster.local" || strings.HasSuffix(rest, ".cluster.local") {
		return true
	}
	for _, suf := range suffixes {
		if "."+rest == suf {
			return true
		}
	}
	return false
}

// ParseResolvConfSearch extracts `search` domains from a resolv.conf file.
func ParseResolvConfSearch(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "search" {
			out = append(out, fields[1:]...)
		}
	}
	return out
}

// WriteAgentgatewayResolvConf writes a resolv.conf file pointing primarily at
// nameserverIP (for example `127.0.0.1`), retaining up to two non-loopback
// upstream fallback nameservers and `search` directives from srcPath, and
// setting `ndots:1` so multi-label `<rk>.fiberd` and `*.svc.cluster.local`
// names resolve directly without search-suffix queries.
func WriteAgentgatewayResolvConf(srcPath, dstPath, nameserverIP string) error {
	var fallbackNS []string
	var searchLines []string
	var extraOpts []string
	if data, err := os.ReadFile(srcPath); err == nil {
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if i := strings.IndexAny(line, "#;"); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			switch fields[0] {
			case "nameserver":
				if len(fallbackNS) < 2 {
					if addr, aErr := netip.ParseAddr(fields[1]); aErr == nil && !addr.IsLoopback() && !addr.IsUnspecified() {
						fallbackNS = append(fallbackNS, addr.Unmap().String())
					}
				}
			case "search":
				searchLines = append(searchLines, line)
			case "options":
				for _, opt := range fields[1:] {
					if !strings.HasPrefix(opt, "ndots:") {
						extraOpts = append(extraOpts, opt)
					}
				}
			}
		}
	}
	var b strings.Builder
	b.WriteString("nameserver ")
	b.WriteString(strings.TrimSpace(nameserverIP))
	b.WriteByte('\n')
	for _, ns := range fallbackNS {
		b.WriteString("nameserver ")
		b.WriteString(ns)
		b.WriteByte('\n')
	}
	for _, line := range searchLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString("options ndots:1")
	for _, opt := range extraOpts {
		b.WriteByte(' ')
		b.WriteString(opt)
	}
	b.WriteByte('\n')
	_, err := WriteAtomic(dstPath, []byte(b.String()))
	return err
}
