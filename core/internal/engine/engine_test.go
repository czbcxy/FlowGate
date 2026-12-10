package engine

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
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/dialer"
	"flowgate.local/core/internal/platform"
)

func startTestEcho(t *testing.T) (string, func()) {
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

func startTestSOCKS5Proxy(t *testing.T, wantUser, wantPass string) (string, *atomic.Int64, func()) {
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
			go func(conn net.Conn) {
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
					_, _ = conn.Write([]byte{0x05, 0x02})
					var vl [2]byte
					if _, err := io.ReadFull(conn, vl[:]); err != nil {
						return
					}
					u := make([]byte, vl[1])
					if _, err := io.ReadFull(conn, u); err != nil {
						return
					}
					var pl [1]byte
					if _, err := io.ReadFull(conn, pl[:]); err != nil {
						return
					}
					p := make([]byte, pl[0])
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
				dst, err := readInboundSOCKS5Addr(conn, req[3])
				if err != nil {
					return
				}
				up, err := net.DialTimeout("tcp", dst.String(), 2*time.Second)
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
			}(c)
		}
	}()
	return ln.Addr().String(), &hits, func() { _ = ln.Close() }
}

func startTestHTTPProxy(t *testing.T, wantUser, wantPass string) (string, *atomic.Int64, func()) {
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

func TestLocalGatewayEndToEndTwoHopRejectAndTelemetry(t *testing.T) {
	echoAddr, stopEcho := startTestEcho(t)
	defer stopEcho()
	s5Addr, s5Hits, stopS5 := startTestSOCKS5Proxy(t, "u1", "p1")
	defer stopS5()
	httpAddr, httpHits, stopHTTP := startTestHTTPProxy(t, "u2", "p2")
	defer stopHTTP()

	echoParsed, _ := dialer.ParseAddr(echoAddr)

	cfg := config.DefaultConfig()
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Tunnels = []config.Tunnel{
		{ID: "hop-s5", Name: "SOCKS5 Hop", Type: config.TunnelTypeSOCKS5, Address: s5Addr, Username: "u1", Password: "p1"},
		{ID: "hop-http", Name: "HTTP Hop", Type: config.TunnelTypeHTTP, Address: httpAddr, Username: "u2", Password: "p2"},
		{ID: "chain-2hop", Name: "2-Hop Chain", Type: config.TunnelTypeChain, Chain: []string{"hop-s5", "hop-http"}, QUICFastReject: true},
	}
	cfg.Policies = []config.Policy{
		{
			ID:      "p-reject-blocked",
			Name:    "拦截黑名单域名",
			Enabled: true,
			Match:   config.PolicyMatch{DomainSuffixes: []string{"blocked.test"}},
			Target:  config.TargetReject,
		},
		{
			ID:      "p-echo-chain",
			Name:    "测试端口走 2 跳代理链",
			Enabled: true,
			Match:   config.PolicyMatch{Ports: []string{strings.Split(echoAddr, ":")[1]}},
			Target:  "chain-2hop",
		},
	}
	cfg.DefaultTarget = config.TargetDirect
	cfg.ApplyDefaults()

	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer eng.Close()

	gwAddr := eng.GatewayAddr()
	if gwAddr == "" {
		t.Fatal("expected non-empty gateway listen address")
	}

	// 1. Send traffic through Gear 1 via SOCKS5 -> hits p-echo-chain -> 2-hop chain -> Echo Server.
	direct := dialer.NewDirectDialer("DIRECT", nil, 2*time.Second)
	gwS5Client := dialer.NewSOCKS5Dialer("gw-client", gwAddr, "", "", false, true, 2*time.Second, direct)
	conn, err := gwS5Client.DialTCP(context.Background(), echoParsed)
	if err != nil {
		t.Fatalf("LocalGateway SOCKS5 DialTCP failed: %v", err)
	}
	_, _ = conn.Write([]byte("gear1-socks5"))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	_ = conn.Close()
	if err != nil || string(buf[:n]) != "ECHO:gear1-socks5" {
		t.Fatalf("unexpected SOCKS5 gateway response: %q err=%v", string(buf[:n]), err)
	}

	// 2. Send traffic through Gear 1 via HTTP CONNECT on the SAME mixed port!
	gwHTTPClient := dialer.NewHTTPConnectDialer("gw-http", gwAddr, "", "", config.TLSConfig{}, true, 2*time.Second, direct)
	conn2, err := gwHTTPClient.DialTCP(context.Background(), echoParsed)
	if err != nil {
		t.Fatalf("LocalGateway HTTP CONNECT DialTCP failed: %v", err)
	}
	_, _ = conn2.Write([]byte("gear1-http"))
	n2, err := conn2.Read(buf)
	_ = conn2.Close()
	if err != nil || string(buf[:n2]) != "ECHO:gear1-http" {
		t.Fatalf("unexpected HTTP CONNECT gateway response: %q err=%v", string(buf[:n2]), err)
	}

	if s5Hits.Load() < 2 || httpHits.Load() < 2 {
		t.Fatalf("expected >=2 hits on both chain hops, got s5=%d http=%d", s5Hits.Load(), httpHits.Load())
	}

	// 3. Send traffic to blocked.test via HTTP CONNECT -> must be rejected (HTTP 403).
	if _, err := gwHTTPClient.DialTCP(context.Background(), dialer.Addr{Host: "ads.blocked.test", Port: 443}); err == nil {
		t.Fatal("expected blocked.test to be rejected by LocalGateway")
	}

	// Allow async connection finish bookkeeping to settle.
	time.Sleep(50 * time.Millisecond)

	// 4. Verify live monitoring records, Explain traces, byte counters, and macOS process attribution!
	conns := eng.Tracker().ListConnections(true)
	if len(conns) < 3 {
		t.Fatalf("expected >=3 recorded connections, got %d", len(conns))
	}
	wantPID := int32(os.Getpid())
	foundChain := false
	foundReject := false
	for _, c := range conns {
		if c.MatchedPolicyID == "p-echo-chain" && c.Target == "chain-2hop" {
			foundChain = true
			if c.TxBytes == 0 || c.RxBytes == 0 {
				t.Errorf("expected non-zero Tx/Rx bytes on chain conn, got tx=%d rx=%d", c.TxBytes, c.RxBytes)
			}
			if len(c.Explain.Steps) < 2 {
				t.Errorf("expected Explain trace steps, got %+v", c.Explain)
			}
			if c.Process == nil || c.Process.PID != wantPID {
				t.Errorf("expected macOS pcblist_n attribution PID=%d, got %+v", wantPID, c.Process)
			}
		}
		if c.MatchedPolicyID == "p-reject-blocked" && c.Status == "rejected" {
			foundReject = true
		}
	}
	if !foundChain || !foundReject {
		t.Fatalf("missing expected telemetry records: foundChain=%v foundReject=%v conns=%+v", foundChain, foundReject, conns)
	}
}

func TestDiagnoseTunnelStagedReport(t *testing.T) {
	echoAddr, stopEcho := startTestEcho(t)
	defer stopEcho()
	s5Addr, _, stopS5 := startTestSOCKS5Proxy(t, "admin", "goodpass")
	defer stopS5()

	deadLn, _ := net.Listen("tcp4", "127.0.0.1:0")
	deadAddr := deadLn.Addr().String()
	_ = deadLn.Close()

	cfg := config.DefaultConfig()
	cfg.Tunnels = []config.Tunnel{
		{ID: "good-s5", Name: "正常 SOCKS5 通道", Type: config.TunnelTypeSOCKS5, Address: s5Addr, Username: "admin", Password: "goodpass"},
		{ID: "bad-auth", Name: "错误密码通道", Type: config.TunnelTypeSOCKS5, Address: s5Addr, Username: "admin", Password: "wrongpass"},
		{ID: "dead-port", Name: "不可达端口通道", Type: config.TunnelTypeSOCKS5, Address: deadAddr, DialTimeoutMS: 500},
	}
	cfg.ApplyDefaults()

	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	// 1. Healthy tunnel -> all 4 stages OK.
	repOK := eng.DiagnoseTunnel(context.Background(), "good-s5", echoAddr)
	if !repOK.Healthy || len(repOK.Stages) != 4 {
		t.Fatalf("expected healthy 4-stage report, got %+v", repOK)
	}
	for _, st := range repOK.Stages {
		if st.Status != StageStatusOK {
			t.Errorf("expected stage %s ok, got %+v", st.Key, st)
		}
	}

	// 2. Bad password -> DNS ok, TCP ok, Auth failed ("代理认证失败"), Egress skipped.
	repAuth := eng.DiagnoseTunnel(context.Background(), "bad-auth", echoAddr)
	if repAuth.Healthy || repAuth.Stages[0].Status != StageStatusOK || repAuth.Stages[1].Status != StageStatusOK ||
		repAuth.Stages[2].Status != StageStatusFailed || !strings.Contains(repAuth.Stages[2].Error, "代理认证失败") {
		t.Fatalf("expected auth failure diagnosis, got %+v", repAuth)
	}

	// 3. Unreachable port -> DNS ok, TCP failed ("TCP 握手失败"), Auth & Egress skipped.
	repTCP := eng.DiagnoseTunnel(context.Background(), "dead-port", echoAddr)
	if repTCP.Healthy || repTCP.Stages[0].Status != StageStatusOK ||
		repTCP.Stages[1].Status != StageStatusFailed || !strings.Contains(repTCP.Stages[1].Error, "TCP 握手失败") {
		t.Fatalf("expected TCP handshake failure diagnosis, got %+v", repTCP)
	}
}

// mockTunDevice is an in-memory platform.TunDevice for testing Gear 2 (gVisor utun stack)
// without requiring root privileges.
type mockTunDevice struct {
	name   string
	mtu    int
	inCh   chan []byte
	outCh  chan []byte
	mu     sync.Mutex
	closed bool
}

func newMockTunDevice() *mockTunDevice {
	return &mockTunDevice{
		name:  "utun99",
		mtu:   1500,
		inCh:  make(chan []byte, 32),
		outCh: make(chan []byte, 32),
	}
}

func (m *mockTunDevice) Name() string { return m.name }
func (m *mockTunDevice) MTU() int     { return m.mtu }
func (m *mockTunDevice) ReadPacket(buf []byte) (int, error) {
	pkt, ok := <-m.inCh
	if !ok {
		return 0, errors.New("mock tun closed")
	}
	return copy(buf, pkt), nil
}
func (m *mockTunDevice) WritePacket(pkt []byte) (int, error) {
	cp := append([]byte(nil), pkt...)
	select {
	case m.outCh <- cp:
	default:
	}
	return len(pkt), nil
}
func (m *mockTunDevice) ConfigureRoutes(cfg platform.TunConfig) error { return nil }
func (m *mockTunDevice) CleanupRoutes() error                         { return nil }
func (m *mockTunDevice) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		close(m.inCh)
	}
	return nil
}

// buildIPv4UDPPacket crafts a valid raw IPv4 + UDP packet (with checksums) for gVisor stack injection.
func buildIPv4UDPPacket(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)

	// IPv4 header
	pkt[0] = 0x45 // version 4, IHL 5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP[:])
	copy(pkt[16:20], dstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))

	// UDP header (checksum 0 is valid for IPv4 UDP per RFC 768)
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	copy(pkt[28:], payload)
	return pkt
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func TestGear2UtunGVisorDNSInterceptionAndModeSwitch(t *testing.T) {
	mockTun := newMockTunDevice()
	cfg := config.DefaultConfig()
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.DNS.FakeIP.Enabled = true
	cfg.ApplyDefaults()

	eng, err := New(cfg, WithTunDevice(mockTun))
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer eng.Close()

	// Switch from Gear 1 (local_gateway) -> Gear 2 (utun_tun) dynamically!
	if err := eng.SwitchMode(config.ModeUtunTun); err != nil {
		t.Fatalf("SwitchMode(utun_tun): %v", err)
	}
	st := eng.Status()
	if st.Mode != config.ModeUtunTun || st.UtunInterface != "utun99" {
		t.Fatalf("expected utun_tun mode on utun99, got %+v", st)
	}

	// Inject a raw IPv4 UDP/53 DNS query for "api.openai.com." into gVisor stack.
	q := new(mdns.Msg)
	q.SetQuestion("api.openai.com.", mdns.TypeA)
	rawQ, _ := q.Pack()
	rawPkt := buildIPv4UDPPacket([4]byte{198, 18, 0, 1}, [4]byte{8, 8, 8, 8}, 54321, 53, rawQ)
	mockTun.inCh <- rawPkt

	select {
	case respPkt := <-mockTun.outCh:
		if len(respPkt) < 28 || respPkt[9] != 17 {
			t.Fatalf("expected IPv4 UDP DNS reply packet, got len=%d proto=%d", len(respPkt), respPkt[9])
		}
		var resp mdns.Msg
		if err := resp.Unpack(respPkt[28:]); err != nil {
			t.Fatalf("unpack intercepted DNS reply: %v", err)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("expected 1 Fake-IP answer, got %d", len(resp.Answer))
		}
		gotIP, ok := netip.AddrFromSlice(resp.Answer[0].(*mdns.A).A.To4())
		if !ok || !eng.DNSRouter().Pool().Contains(gotIP) {
			t.Fatalf("expected Fake-IP in 198.18.0.0/15, got %v", gotIP)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for intercepted DNS response from gVisor utun stack")
	}

	// Switch back to Gear 1 cleanly!
	if err := eng.SwitchMode(config.ModeLocalGateway); err != nil {
		t.Fatalf("SwitchMode(local_gateway): %v", err)
	}
	if eng.Status().Mode != config.ModeLocalGateway {
		t.Fatalf("expected mode local_gateway after switch back")
	}
}
