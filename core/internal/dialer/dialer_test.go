package dialer

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flowgate.local/core/internal/config"
)

// startEchoTCPServer starts a local TCP server that prefixes every line with "ECHO:".
func startEchoTCPServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(append([]byte("ECHO:"), buf[:n]...))
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// startMockSOCKS5 starts a clean-room test SOCKS5 server supporting RFC 1929 auth + CONNECT + UDP ASSOCIATE.
func startMockSOCKS5(t *testing.T, wantUser, wantPass string) (string, *atomic.Int64, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	var hits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSOCKS5(c, wantUser, wantPass, &hits)
		}
	}()
	return ln.Addr().String(), &hits, func() { _ = ln.Close() }
}

func handleMockSOCKS5(conn net.Conn, wantUser, wantPass string, hits *atomic.Int64) {
	defer conn.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if wantUser != "" || wantPass != "" {
		hasUP := false
		for _, m := range methods {
			if m == socks5AuthUserPass {
				hasUP = true
			}
		}
		if !hasUP {
			_, _ = conn.Write([]byte{0x05, 0xff})
			return
		}
		_, _ = conn.Write([]byte{0x05, socks5AuthUserPass})
		var verLen [2]byte
		if _, err := io.ReadFull(conn, verLen[:]); err != nil {
			return
		}
		u := make([]byte, verLen[1])
		if _, err := io.ReadFull(conn, u); err != nil {
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(conn, plen[:]); err != nil {
			return
		}
		p := make([]byte, plen[0])
		if _, err := io.ReadFull(conn, p); err != nil {
			return
		}
		if string(u) != wantUser || string(p) != wantPass {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = conn.Write([]byte{0x01, 0x00})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x00})
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	target, err := readSOCKS5Addr(conn, req[3])
	if err != nil {
		return
	}
	if req[1] == socks5CmdConnect {
		up, err := net.DialTimeout("tcp", target.String(), 2*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		hits.Add(1)
		_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
		go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
		<-done
	} else if req[1] == socks5CmdUDPAssoc {
		udpRelay, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer udpRelay.Close()
		ua := udpRelay.LocalAddr().(*net.UDPAddr)
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:10], uint16(ua.Port))
		_, _ = conn.Write(reply)
		hits.Add(1)
		buf := make([]byte, 2048)
		_ = udpRelay.SetDeadline(time.Now().Add(2 * time.Second))
		n, clientAddr, err := udpRelay.ReadFrom(buf)
		if err != nil || n < 10 {
			return
		}
		dst, hlen, err := decodeSOCKS5AddrSlice(buf[3:n])
		if err != nil {
			return
		}
		payload := buf[3+hlen : n]
		// Forward to destination UDP echo server and relay back wrapped in RFC 1928 UDP header.
		dstConn, err := net.DialTimeout("udp4", dst.String(), time.Second)
		if err != nil {
			return
		}
		defer dstConn.Close()
		_, _ = dstConn.Write(payload)
		rbuf := make([]byte, 2048)
		_ = dstConn.SetReadDeadline(time.Now().Add(time.Second))
		rn, err := dstConn.Read(rbuf)
		if err != nil {
			return
		}
		ab, _ := encodeSOCKS5Addr(dst)
		resp := make([]byte, 3+len(ab)+rn)
		copy(resp[3:], ab)
		copy(resp[3+len(ab):], rbuf[:rn])
		_, _ = udpRelay.WriteTo(resp, clientAddr)
	}
}

// startMockHTTPConnect starts a clean-room test HTTP CONNECT proxy with optional Basic auth.
func startMockHTTPConnect(t *testing.T, wantUser, wantPass string) (string, *atomic.Int64, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http proxy: %v", err)
	}
	var hits atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if wantUser != "" || wantPass != "" {
					want := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
					if req.Header.Get("Proxy-Authorization") != want {
						_, _ = conn.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"))
						return
					}
				}
				up, err := net.DialTimeout("tcp", req.Host, 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				defer up.Close()
				hits.Add(1)
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &hits, func() { _ = ln.Close() }
}

func TestTwoHopChainSOCKS5ToHTTPConnectAndAuth(t *testing.T) {
	echoAddr, stopEcho := startEchoTCPServer(t)
	defer stopEcho()
	s5Addr, s5Hits, stopS5 := startMockSOCKS5(t, "alice", "secret")
	defer stopS5()
	httpAddr, httpHits, stopHTTP := startMockHTTPConnect(t, "bob", "token123")
	defer stopHTTP()

	cfg := config.DefaultConfig()
	cfg.Tunnels = []config.Tunnel{
		{ID: "hop-s5", Name: "SOCKS5 Hop", Type: config.TunnelTypeSOCKS5, Address: s5Addr, Username: "alice", Password: "secret", UDPEnabled: true},
		{ID: "hop-http", Name: "HTTP Hop", Type: config.TunnelTypeHTTP, Address: httpAddr, Username: "bob", Password: "token123"},
		{ID: "chain-2hop", Name: "2-Hop Chain", Type: config.TunnelTypeChain, Chain: []string{"hop-s5", "hop-http"}, QUICFastReject: true},
		{ID: "bad-s5", Name: "Bad Auth S5", Type: config.TunnelTypeSOCKS5, Address: s5Addr, Username: "alice", Password: "wrong"},
		{ID: "bad-http", Name: "Bad Auth HTTP", Type: config.TunnelTypeHTTP, Address: httpAddr, Username: "bob", Password: "wrong"},
	}
	cfg.ApplyDefaults()

	reg, err := NewRegistry(cfg, nil)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	defer reg.Close()

	target, _ := ParseAddr(echoAddr)

	// 1. 2-Hop Chain (SOCKS5 -> HTTP CONNECT -> Echo Server)
	chainD, ok := reg.Get("chain-2hop")
	if !ok {
		t.Fatal("missing chain-2hop")
	}
	conn, err := chainD.DialTCP(context.Background(), target)
	if err != nil {
		t.Fatalf("2-hop DialTCP failed: %v", err)
	}
	_, _ = conn.Write([]byte("hello-chain"))
	resp := make([]byte, 64)
	n, err := conn.Read(resp)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read chain echo: %v", err)
	}
	if string(resp[:n]) != "ECHO:hello-chain" {
		t.Fatalf("unexpected echo payload %q", string(resp[:n]))
	}
	if s5Hits.Load() < 1 || httpHits.Load() < 1 {
		t.Fatalf("expected both hops to be traversed, got s5=%d http=%d", s5Hits.Load(), httpHits.Load())
	}

	// 2. QUIC fast-reject on UDP/443 over 2-hop TCP chain.
	if _, err := chainD.DialUDP(context.Background(), Addr{Host: "example.com", Port: 443}); !errors.Is(err, ErrQUICFastRejected) {
		t.Fatalf("expected ErrQUICFastRejected, got %v", err)
	}

	// 3. Wrong passwords trigger ErrAuthFailed.
	badS5, _ := reg.Get("bad-s5")
	if _, err := badS5.DialTCP(context.Background(), target); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed from bad-s5, got %v", err)
	}
	badHTTP, _ := reg.Get("bad-http")
	if _, err := badHTTP.DialTCP(context.Background(), target); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed from bad-http, got %v", err)
	}

	// 4. REJECT dialer returns ErrRejected immediately.
	rej, _ := reg.Get(config.TargetReject)
	if _, err := rej.DialTCP(context.Background(), target); !errors.Is(err, ErrRejected) {
		t.Fatalf("expected ErrRejected, got %v", err)
	}
}

func TestSOCKS5UDPAssociate(t *testing.T) {
	udpEcho, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := udpEcho.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteTo(append([]byte("UDP:"), buf[:n]...), addr)
		}
	}()

	s5Addr, _, stopS5 := startMockSOCKS5(t, "", "")
	defer stopS5()

	direct := NewDirectDialer("DIRECT", nil, 2*time.Second)
	s5 := NewSOCKS5Dialer("s5-udp", s5Addr, "", "", true, false, 2*time.Second, direct)

	dst, _ := ParseAddr(udpEcho.LocalAddr().String())
	uconn, err := s5.DialUDP(context.Background(), dst)
	if err != nil {
		t.Fatalf("SOCKS5 DialUDP: %v", err)
	}
	defer uconn.Close()

	if _, err := uconn.WriteToAddr([]byte("ping"), dst); err != nil {
		t.Fatalf("WriteToAddr: %v", err)
	}
	buf := make([]byte, 128)
	_ = uconn.SetDeadline(time.Now().Add(2 * time.Second))
	n, src, err := uconn.ReadFromAddr(buf)
	if err != nil {
		t.Fatalf("ReadFromAddr: %v", err)
	}
	if string(buf[:n]) != "UDP:ping" {
		t.Fatalf("unexpected UDP echo %q from %s", string(buf[:n]), src.String())
	}
}

func TestSOCKS4aHandshake(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks4a: %v", err)
	}
	defer ln.Close()

	gotDomain := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [8]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		br := bufio.NewReader(c)
		_, _ = br.ReadString(0) // userID\0
		dom, _ := br.ReadString(0)
		gotDomain <- strings.TrimSuffix(dom, "\x00")
		_, _ = c.Write([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0})
		_, _ = c.Write([]byte("OK4A"))
	}()

	direct := NewDirectDialer("DIRECT", nil, 2*time.Second)
	s4a := NewSOCKS4Dialer("s4a", ln.Addr().String(), "fg", true, true, 2*time.Second, direct)
	conn, err := s4a.DialTCP(context.Background(), Addr{Host: "api.example.com", Port: 443})
	if err != nil {
		t.Fatalf("SOCKS4a DialTCP: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 16)
	n, _ := conn.Read(buf)
	if string(buf[:n]) != "OK4A" {
		t.Fatalf("unexpected SOCKS4a reply %q", string(buf[:n]))
	}
	if dom := <-gotDomain; dom != "api.example.com" {
		t.Fatalf("expected SOCKS4a domain api.example.com, got %q", dom)
	}
}

func TestTunnelGroupFailoverLowestRTTAndConsistentHash(t *testing.T) {
	echoAddr, stopEcho := startEchoTCPServer(t)
	defer stopEcho()
	goodAddr, goodHits, stopGood := startMockHTTPConnect(t, "", "")
	defer stopGood()

	// Allocate and immediately close a TCP port to guarantee fast connection refused for dead primary.
	deadLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	direct := NewDirectDialer("DIRECT", nil, time.Second)
	deadNode := NewHTTPConnectDialer("node-dead", deadAddr, "", "", config.TLSConfig{}, true, 500*time.Millisecond, direct)
	goodNode := NewHTTPConnectDialer("node-good", goodAddr, "", "", config.TLSConfig{}, true, 2*time.Second, direct)

	// 1. Failover group automatically switches from dead primary to healthy backup.
	fg, err := NewGroupDialer(config.TunnelGroup{
		ID:            "grp-failover",
		Name:          "Failover",
		Strategy:      config.StrategyFailover,
		Members:       []string{"node-dead", "node-good"},
		FailThreshold: 1,
		CooldownSec:   30,
	}, []Dialer{deadNode, goodNode})
	if err != nil {
		t.Fatalf("NewGroupDialer failover: %v", err)
	}
	defer fg.Close()

	target, _ := ParseAddr(echoAddr)
	conn, err := fg.DialTCP(context.Background(), target)
	if err != nil {
		t.Fatalf("Failover DialTCP failed: %v", err)
	}
	_, _ = conn.Write([]byte("failover-ok"))
	buf := make([]byte, 64)
	n, _ := conn.Read(buf)
	_ = conn.Close()
	if string(buf[:n]) != "ECHO:failover-ok" || goodHits.Load() < 1 {
		t.Fatalf("failover did not reach healthy node: %q hits=%d", string(buf[:n]), goodHits.Load())
	}
	// Because failThreshold=1, node-dead circuit is now open so node-good is immediately first.
	if top := fg.SelectMemberID(target); top != "node-good" {
		t.Fatalf("expected circuit breaker to promote node-good, got %q", top)
	}

	// 2. Lowest-RTT EWMA selection.
	lg, err := NewGroupDialer(config.TunnelGroup{
		ID:       "grp-rtt",
		Name:     "LowestRTT",
		Strategy: config.StrategyLowestRTT,
		Members:  []string{"node-dead", "node-good"},
	}, []Dialer{deadNode, goodNode})
	if err != nil {
		t.Fatalf("NewGroupDialer lowest_rtt: %v", err)
	}
	defer lg.Close()
	lg.RecordRTT("node-dead", 180*time.Millisecond)
	lg.RecordRTT("node-good", 25*time.Millisecond)
	if top := lg.SelectMemberID(target); top != "node-good" {
		t.Fatalf("expected lowest EWMA RTT node-good, got %q", top)
	}

	// 3. ConsistentHash on eTLD+1 keeps all subdomains of a site pinned to the same tunnel.
	n1 := NewDirectDialer("us-west-1", nil, time.Second)
	n2 := NewDirectDialer("jp-tokyo-1", nil, time.Second)
	n3 := NewDirectDialer("sg-edge-1", nil, time.Second)
	cg, err := NewGroupDialer(config.TunnelGroup{
		ID:       "grp-hash",
		Name:     "ConsistentHash",
		Strategy: config.StrategyConsistentHash,
		Members:  []string{"us-west-1", "jp-tokyo-1", "sg-edge-1"},
	}, []Dialer{n1, n2, n3})
	if err != nil {
		t.Fatalf("NewGroupDialer consistent_hash: %v", err)
	}
	defer cg.Close()

	m1 := cg.SelectMemberID(Addr{Host: "api.openai.com", Port: 443})
	m2 := cg.SelectMemberID(Addr{Host: "chat.openai.com", Port: 443})
	m3 := cg.SelectMemberID(Addr{Host: "cdn.assets.openai.com", Port: 443})
	if m1 != m2 || m2 != m3 {
		t.Fatalf("eTLD+1 consistent hash drifted across subdomains: %q, %q, %q", m1, m2, m3)
	}
	if key := ConsistentHashKey(Addr{Host: "sub.example.co.uk", Port: 443}); key != "example.co.uk" {
		t.Fatalf("expected eTLD+1 example.co.uk, got %q", key)
	}
	if key := ConsistentHashKey(Addr{IP: netip.MustParseAddr("1.1.1.1"), Port: 443}); key != "1.1.1.1" {
		t.Fatalf("expected IP hash key 1.1.1.1, got %q", key)
	}
}
