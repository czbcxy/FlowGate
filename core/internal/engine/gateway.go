// Gear 1: Unprivileged Local Mixed Gateway (HTTP CONNECT + Plain HTTP + SOCKS5 RFC 1928)
// sharing the exact same ProcessLookup, Policy Engine, Explain tracer, Dialer Registry,
// and TrafficTracker as Gear 2 (utun_tun).
package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/dialer"
	"flowgate.local/core/internal/dns"
	"flowgate.local/core/internal/platform"
	"flowgate.local/core/internal/policy"
)

const (
	gatewayHeaderReadTimeout = 15 * time.Second
)

// LocalGateway implements Gear 1 (local_gateway): mixed HTTP/HTTPS + SOCKS5 listener.
type LocalGateway struct {
	engine   *Engine
	ln       net.Listener
	addr     string
	allowLAN bool

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// StartLocalGateway binds listenAddr (loopback-only by default) and starts serving mixed traffic.
func StartLocalGateway(eng *Engine, listenAddr string) (*LocalGateway, error) {
	return StartLocalGatewayWithOptions(eng, listenAddr, false)
}

// StartLocalGatewayWithOptions binds listenAddr with explicit allowLAN enforcement.
func StartLocalGatewayWithOptions(eng *Engine, listenAddr string, allowLAN bool) (*LocalGateway, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:7890"
	}
	if !allowLAN {
		host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
		if err != nil {
			return nil, fmt.Errorf("local_gateway invalid listen_addr %q: %w", listenAddr, err)
		}
		if host == "" {
			return nil, fmt.Errorf("local_gateway refuses wildcard bind %q when allow_lan is false", listenAddr)
		}
		if !strings.EqualFold(host, "localhost") {
			ip, perr := netip.ParseAddr(host)
			if perr != nil || !ip.Unmap().IsLoopback() {
				return nil, fmt.Errorf("local_gateway refuses non-loopback bind %q when allow_lan is false", listenAddr)
			}
		}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("local_gateway listen %s: %w", listenAddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	gw := &LocalGateway{
		engine:   eng,
		ln:       ln,
		addr:     ln.Addr().String(),
		allowLAN: allowLAN,
		ctx:      ctx,
		cancel:   cancel,
		conns:    make(map[net.Conn]struct{}, 32),
	}
	gw.wg.Add(1)
	go gw.acceptLoop()
	return gw, nil
}

// Addr returns the bound listener address (e.g. "127.0.0.1:7890").
func (g *LocalGateway) Addr() string { return g.addr }

// Close stops accepting new connections, closes active inbound sockets, cancels dials,
// and waits for active handler goroutines to exit cleanly.
func (g *LocalGateway) Close() error {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil
	}
	g.closed = true
	active := make([]net.Conn, 0, len(g.conns))
	for c := range g.conns {
		active = append(active, c)
	}
	g.mu.Unlock()

	g.cancel()
	err := g.ln.Close()
	for _, c := range active {
		_ = c.Close()
	}
	g.wg.Wait()
	return err
}

func (g *LocalGateway) acceptLoop() {
	defer g.wg.Done()
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			g.mu.Lock()
			closed := g.closed
			g.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		// Defense-in-depth (P1-3): enforce loopback-only peers when allow_lan is false.
		if !g.isPeerAllowed(conn.RemoteAddr()) {
			_ = conn.Close()
			continue
		}
		g.mu.Lock()
		if g.closed {
			g.mu.Unlock()
			_ = conn.Close()
			return
		}
		g.conns[conn] = struct{}{}
		g.mu.Unlock()

		g.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				g.mu.Lock()
				delete(g.conns, c)
				g.mu.Unlock()
				g.wg.Done()
			}()
			g.handleConn(c)
		}(conn)
	}
}

func (g *LocalGateway) isPeerAllowed(remote net.Addr) bool {
	if g.allowLAN {
		return true
	}
	ap, err := parseNetAddrPort(remote)
	if err != nil {
		return false
	}
	return ap.Addr().Unmap().IsLoopback()
}

func (g *LocalGateway) handleConn(conn net.Conn) {
	defer conn.Close()

	// Perform 1 kernel pcblist_n process lookup on connection arrival while the client socket is live.
	var proc *platform.ProcessInfo
	if srcAP, err := parseNetAddrPort(conn.RemoteAddr()); err == nil {
		if dstAP, err2 := parseNetAddrPort(conn.LocalAddr()); err2 == nil {
			if p, lerr := g.engine.LookupProcess("tcp", srcAP, dstAP); lerr == nil {
				proc = p
			}
		}
	}

	br := bufio.NewReaderSize(conn, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(gatewayHeaderReadTimeout))
	first, err := br.Peek(1)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if first[0] == 0x05 {
		g.handleSOCKS5(conn, br, proc)
		return
	}
	g.handleHTTP(conn, br, proc)
}

// handleSOCKS5 implements a clean-room RFC 1928 SOCKS5 inbound proxy on the local gateway.
func (g *LocalGateway) handleSOCKS5(conn net.Conn, br *bufio.Reader, proc *platform.ProcessInfo) {
	// Greeting: VER(1) NMETHODS(1) METHODS(N)
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Accept NO AUTHENTICATION REQUIRED (0x00) on local loopback gateway.
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT
	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil || reqHdr[0] != 0x05 {
		return
	}
	target, err := readInboundSOCKS5Addr(br, reqHdr[3])
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	switch reqHdr[1] {
	case 0x01: // CONNECT
		target, domain, domainSrc := g.engine.ResolveTargetDomain(target)
		flow := policy.FlowMetadata{
			Protocol:     "tcp",
			Domain:       domain,
			DomainSource: domainSrc,
			DestIP:       addrIPString(target),
			DestPort:     target.Port,
			Process:      proc,
		}
		exp := g.engine.Explain(flow)
		tc := g.engine.Tracker().Register(config.ModeLocalGateway, "tcp", conn.RemoteAddr().String(), domainOrHost(domain, target), addrIPString(target), target.Port, proc, exp)

		ctx, cancel := context.WithTimeout(g.ctx, 10*time.Second)
		upstream, derr := g.engine.DialTCP(ctx, exp.FinalTarget, target)
		cancel()
		if derr != nil {
			if errors.Is(derr, dialer.ErrRejected) {
				_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				g.engine.Tracker().Finish(tc, "rejected", derr)
				return
			}
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			g.engine.Tracker().Finish(tc, "error", derr)
			return
		}

		// Reply success (RFC 1928 Section 6).
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			_ = upstream.Close()
			g.engine.Tracker().Finish(tc, "error", err)
			return
		}

		clientConn := wrapBufferedReader(conn, br)
		relErr := relayBidirectional(clientConn, upstream, tc)
		if relErr != nil {
			g.engine.Tracker().Finish(tc, "closed", relErr)
		} else {
			g.engine.Tracker().Finish(tc, "closed", nil)
		}

	case 0x03: // UDP ASSOCIATE
		g.handleSOCKS5UDPAssociate(conn, proc)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (g *LocalGateway) handleSOCKS5UDPAssociate(ctrlConn net.Conn, proc *platform.ProcessInfo) {
	udpLn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_, _ = ctrlConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpLn.Close()

	ua := udpLn.LocalAddr().(*net.UDPAddr)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(reply[8:10], uint16(ua.Port))
	if _, err := ctrlConn.Write(reply); err != nil {
		return
	}

	// Tie UDP relay lifetime to the TCP control connection per RFC 1928 Section 7.
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 32)
		for {
			if _, err := ctrlConn.Read(buf); err != nil {
				_ = udpLn.Close()
				return
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := udpLn.ReadFrom(buf)
		if err != nil {
			break
		}
		if n < 10 || buf[2] != 0x00 {
			continue
		}
		target, hdrLen, err := parseSOCKS5UDPHeader(buf[3:n])
		if err != nil {
			continue
		}
		payload := append([]byte(nil), buf[3+hdrLen:n]...)
		target, domain, domainSrc := g.engine.ResolveTargetDomain(target)
		if domain == "" {
			if sn := dns.SniffUDP(payload, g.engine.SniffOptions()); sn.Domain != "" {
				domain = sn.Domain
				domainSrc = policy.DomainSourceSNIQUIC
			}
		}

		flow := policy.FlowMetadata{
			Protocol:     "udp",
			Domain:       domain,
			DomainSource: domainSrc,
			DestIP:       addrIPString(target),
			DestPort:     target.Port,
			Process:      proc,
		}
		exp := g.engine.Explain(flow)
		tc := g.engine.Tracker().Register(config.ModeLocalGateway, "udp", clientAddr.String(), domainOrHost(domain, target), addrIPString(target), target.Port, proc, exp)

		ctx, cancel := context.WithTimeout(g.ctx, 5*time.Second)
		uconn, uerr := g.engine.DialUDP(ctx, exp.FinalTarget, target)
		cancel()
		if uerr != nil {
			status := "error"
			if errors.Is(uerr, dialer.ErrRejected) || errors.Is(uerr, dialer.ErrQUICFastRejected) {
				status = "rejected"
			}
			g.engine.Tracker().Finish(tc, status, uerr)
			continue
		}

		tc.AddTx(uint64(len(payload)))
		if _, err := uconn.WriteToAddr(payload, target); err == nil {
			_ = uconn.SetDeadline(time.Now().Add(3 * time.Second))
			rbuf := make([]byte, 65535)
			if rn, src, rerr := uconn.ReadFromAddr(rbuf); rerr == nil && rn > 0 {
				tc.AddRx(uint64(rn))
				if hdr := encodeInboundSOCKS5UDPHeader(src); len(hdr) > 0 {
					out := append(hdr, rbuf[:rn]...)
					_, _ = udpLn.WriteTo(out, clientAddr)
				}
			}
		}
		_ = uconn.Close()
		g.engine.Tracker().Finish(tc, "closed", nil)
	}
	<-done
}

// handleHTTP implements RFC 9110 HTTP CONNECT tunneling and plain HTTP request forwarding.
func (g *LocalGateway) handleHTTP(conn net.Conn, br *bufio.Reader, proc *platform.ProcessInfo) {
	// P2-7: bound HTTP request header read to prevent slow-loris / stalled client goroutine leaks.
	_ = conn.SetReadDeadline(time.Now().Add(gatewayHeaderReadTimeout))
	req, err := http.ReadRequest(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		hostport := req.Host
		if !strings.Contains(hostport, ":") {
			hostport = net.JoinHostPort(hostport, "443")
		}
		target, err := dialer.ParseAddr(hostport)
		if err != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		target, domain, domainSrc := g.engine.ResolveTargetDomain(target)
		flow := policy.FlowMetadata{
			Protocol:     "tcp",
			Domain:       domain,
			DomainSource: domainSrc,
			DestIP:       addrIPString(target),
			DestPort:     target.Port,
			Process:      proc,
		}
		exp := g.engine.Explain(flow)
		tc := g.engine.Tracker().Register(config.ModeLocalGateway, "tcp", conn.RemoteAddr().String(), domainOrHost(domain, target), addrIPString(target), target.Port, proc, exp)

		ctx, cancel := context.WithTimeout(g.ctx, 10*time.Second)
		upstream, derr := g.engine.DialTCP(ctx, exp.FinalTarget, target)
		cancel()
		if derr != nil {
			if errors.Is(derr, dialer.ErrRejected) {
				_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
				g.engine.Tracker().Finish(tc, "rejected", derr)
				return
			}
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			g.engine.Tracker().Finish(tc, "error", derr)
			return
		}

		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			_ = upstream.Close()
			g.engine.Tracker().Finish(tc, "error", err)
			return
		}

		clientConn := wrapBufferedReader(conn, br)
		relErr := relayBidirectional(clientConn, upstream, tc)
		g.engine.Tracker().Finish(tc, "closed", relErr)
		return
	}

	// Plain HTTP proxy request (e.g. GET http://example.com/path HTTP/1.1).
	hostport := req.Host
	if hostport == "" && req.URL != nil {
		hostport = req.URL.Host
	}
	if !strings.Contains(hostport, ":") {
		hostport = net.JoinHostPort(hostport, "80")
	}
	target, err := dialer.ParseAddr(hostport)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	target, domain, domainSrc := g.engine.ResolveTargetDomain(target)
	flow := policy.FlowMetadata{
		Protocol:     "tcp",
		Domain:       domain,
		DomainSource: domainSrc,
		DestIP:       addrIPString(target),
		DestPort:     target.Port,
		Process:      proc,
	}
	exp := g.engine.Explain(flow)
	tc := g.engine.Tracker().Register(config.ModeLocalGateway, "tcp", conn.RemoteAddr().String(), domainOrHost(domain, target), addrIPString(target), target.Port, proc, exp)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	upstream, derr := g.engine.DialTCP(ctx, exp.FinalTarget, target)
	cancel()
	if derr != nil {
		if errors.Is(derr, dialer.ErrRejected) {
			_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
			g.engine.Tracker().Finish(tc, "rejected", derr)
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		g.engine.Tracker().Finish(tc, "error", derr)
		return
	}
	defer upstream.Close()
	tc.SetCancel(func() {
		_ = conn.Close()
		_ = upstream.Close()
	})

	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.RequestURI = ""
	if err := req.Write(upstream); err != nil {
		g.engine.Tracker().Finish(tc, "error", err)
		return
	}
	// Copy response back to client while counting bytes.
	if err := copyCounting(conn, upstream, tc.AddRx); err != nil && !isBenignCloseErr(err) {
		g.engine.Tracker().Finish(tc, "error", err)
		return
	}
	g.engine.Tracker().Finish(tc, "closed", nil)
}

func readInboundSOCKS5Addr(r io.Reader, atyp byte) (dialer.Addr, error) {
	switch atyp {
	case 0x01:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return dialer.Addr{}, err
		}
		var a4 [4]byte
		copy(a4[:], buf[:4])
		ip := netip.AddrFrom4(a4)
		return dialer.Addr{Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(buf[4:6])}, nil
	case 0x04:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return dialer.Addr{}, err
		}
		var a16 [16]byte
		copy(a16[:], buf[:16])
		ip := netip.AddrFrom16(a16).Unmap()
		return dialer.Addr{Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(buf[16:18])}, nil
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return dialer.Addr{}, err
		}
		buf := make([]byte, int(lb[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return dialer.Addr{}, err
		}
		host := string(buf[:lb[0]])
		out := dialer.Addr{Host: host, Port: binary.BigEndian.Uint16(buf[lb[0]:])}
		if ip, err := netip.ParseAddr(host); err == nil {
			out.IP = ip.Unmap()
		}
		return out, nil
	default:
		return dialer.Addr{}, fmt.Errorf("unsupported socks5 atyp 0x%02x", atyp)
	}
}

func parseSOCKS5UDPHeader(b []byte) (dialer.Addr, int, error) {
	if len(b) < 1 {
		return dialer.Addr{}, 0, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return dialer.Addr{}, 0, io.ErrUnexpectedEOF
		}
		var a4 [4]byte
		copy(a4[:], b[1:5])
		ip := netip.AddrFrom4(a4)
		return dialer.Addr{Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(b[5:7])}, 7, nil
	case 0x03:
		if len(b) < 2 {
			return dialer.Addr{}, 0, io.ErrUnexpectedEOF
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return dialer.Addr{}, 0, io.ErrUnexpectedEOF
		}
		host := string(b[2 : 2+l])
		port := binary.BigEndian.Uint16(b[2+l : 4+l])
		out := dialer.Addr{Host: host, Port: port}
		if ip, err := netip.ParseAddr(host); err == nil {
			out.IP = ip.Unmap()
		}
		return out, 4 + l, nil
	default:
		return dialer.Addr{}, 0, fmt.Errorf("unsupported socks5 udp atyp 0x%02x", b[0])
	}
}

func encodeInboundSOCKS5UDPHeader(src dialer.Addr) []byte {
	if src.IP.IsValid() && src.IP.Unmap().Is4() {
		a4 := src.IP.Unmap().As4()
		out := make([]byte, 10)
		out[3] = 0x01
		copy(out[4:8], a4[:])
		binary.BigEndian.PutUint16(out[8:10], src.Port)
		return out
	}
	if len(src.Host) > 0 && len(src.Host) <= 255 {
		out := make([]byte, 3+1+1+len(src.Host)+2)
		out[3] = 0x03
		out[4] = byte(len(src.Host))
		copy(out[5:5+len(src.Host)], src.Host)
		binary.BigEndian.PutUint16(out[5+len(src.Host):], src.Port)
		return out
	}
	return nil
}

func parseNetAddrPort(addr net.Addr) (netip.AddrPort, error) {
	if addr == nil {
		return netip.AddrPort{}, errors.New("nil net.Addr")
	}
	return netip.ParseAddrPort(addr.String())
}

func wrapBufferedReader(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	peeked, _ := br.Peek(br.Buffered())
	return dns.NewBufferedConn(conn, peeked)
}

func addrIPString(a dialer.Addr) string {
	if a.IP.IsValid() {
		return a.IP.Unmap().String()
	}
	return ""
}

func domainOrHost(domain string, target dialer.Addr) string {
	if domain != "" {
		return domain
	}
	if target.Host != "" {
		return target.Host
	}
	if target.IP.IsValid() {
		return target.IP.String()
	}
	return strconv.Itoa(int(target.Port))
}
