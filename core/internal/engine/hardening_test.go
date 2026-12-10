package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/dialer"
	"flowgate.local/core/internal/platform"
	"flowgate.local/core/internal/policy"
)

type stubTunForSwitch struct {
	ch chan struct{}
}

func newStubTunForSwitch() *stubTunForSwitch {
	return &stubTunForSwitch{ch: make(chan struct{})}
}

func (s *stubTunForSwitch) Name() string                      { return "utun99" }
func (s *stubTunForSwitch) MTU() int                          { return 1500 }
func (s *stubTunForSwitch) WritePacket(pkt []byte) (int, error) { return len(pkt), nil }
func (s *stubTunForSwitch) ConfigureRoutes(cfg platform.TunConfig) error { return nil }
func (s *stubTunForSwitch) CleanupRoutes() error              { return nil }
func (s *stubTunForSwitch) ReadPacket(buf []byte) (int, error) {
	<-s.ch
	return 0, net.ErrClosed
}
func (s *stubTunForSwitch) Close() error {
	select {
	case <-s.ch:
	default:
		close(s.ch)
	}
	return nil
}

func startHoldBackend(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hold backend: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 128)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// P0-1 regression test: Engine.Close() must NOT deadlock when active long-lived
// connections are blocked inside relayBidirectional/copyCounting.
func TestEngineCloseWithActiveRelayDoesNotDeadlock(t *testing.T) {
	backendAddr, stopBackend := startHoldBackend(t)
	defer stopBackend()

	cfg := config.DefaultConfig()
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.DefaultTarget = config.TargetDirect

	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	direct := dialer.NewDirectDialer("DIRECT", nil, 2*time.Second)
	gwClient := dialer.NewHTTPConnectDialer("gw", eng.GatewayAddr(), "", "", config.TLSConfig{}, true, 2*time.Second, direct)
	dst, _ := dialer.ParseAddr(backendAddr)
	liveConn, err := gwClient.DialTCP(context.Background(), dst)
	if err != nil {
		t.Fatalf("open active relayed conn: %v", err)
	}
	defer liveConn.Close()
	_, _ = liveConn.Write([]byte("hold-open"))

	// Wait until connection is registered as active.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if len(eng.Tracker().ListConnections(false)) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(eng.Tracker().ListConnections(false)) == 0 {
		t.Fatal("expected at least 1 active connection before Close")
	}

	done := make(chan error, 1)
	go func() {
		done <- eng.Close()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Engine.Close returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: Engine.Close() hung for >2s with an active relayed connection")
	}
}

// P0-1 regression test: Engine.SwitchMode() must NOT deadlock when active connections exist.
func TestEngineSwitchModeWithActiveRelayDoesNotDeadlock(t *testing.T) {
	backendAddr, stopBackend := startHoldBackend(t)
	defer stopBackend()

	cfg := config.DefaultConfig()
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.DefaultTarget = config.TargetDirect

	eng, err := New(cfg, WithTunDevice(newStubTunForSwitch()))
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer eng.Close()

	direct := dialer.NewDirectDialer("DIRECT", nil, 2*time.Second)
	gwClient := dialer.NewHTTPConnectDialer("gw", eng.GatewayAddr(), "", "", config.TLSConfig{}, true, 2*time.Second, direct)
	dst, _ := dialer.ParseAddr(backendAddr)
	liveConn, err := gwClient.DialTCP(context.Background(), dst)
	if err != nil {
		t.Fatalf("open active relayed conn: %v", err)
	}
	defer liveConn.Close()
	_, _ = liveConn.Write([]byte("hold-open"))

	done := make(chan error, 1)
	go func() {
		done <- eng.SwitchMode(config.ModeUtunTun)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SwitchMode(utun_tun) failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: Engine.SwitchMode() hung for >2s with an active relayed connection")
	}

	if got := eng.Status().Mode; got != config.ModeUtunTun {
		t.Fatalf("expected mode %q after SwitchMode, got %q", config.ModeUtunTun, got)
	}
}

// P1-3 regression test: LocalGateway enforces allow_lan=false on listen address AND peer IP.
func TestLocalGatewayAllowLANEnforcement(t *testing.T) {
	cfg := config.DefaultConfig()
	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer eng.Close()

	// Must reject wildcard/non-loopback bind when allowLAN=false.
	if _, err := StartLocalGatewayWithOptions(eng, "0.0.0.0:0", false); err == nil {
		t.Fatal("expected StartLocalGatewayWithOptions(0.0.0.0:0, false) to fail")
	}
	if _, err := StartLocalGatewayWithOptions(eng, ":0", false); err == nil {
		t.Fatal("expected StartLocalGatewayWithOptions(:0, false) to fail")
	}

	gw, err := StartLocalGatewayWithOptions(eng, "127.0.0.1:0", false)
	if err != nil {
		t.Fatalf("StartLocalGatewayWithOptions(127.0.0.1:0, false): %v", err)
	}
	defer gw.Close()

	if !gw.isPeerAllowed(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 54321}) {
		t.Fatal("expected loopback IPv4 peer to be allowed when allowLAN=false")
	}
	if !gw.isPeerAllowed(&net.TCPAddr{IP: net.ParseIP("::1"), Port: 54321}) {
		t.Fatal("expected loopback IPv6 peer to be allowed when allowLAN=false")
	}
	if gw.isPeerAllowed(&net.TCPAddr{IP: net.ParseIP("192.168.1.50"), Port: 54321}) {
		t.Fatal("expected LAN peer 192.168.1.50 to be rejected when allowLAN=false")
	}
	if gw.isPeerAllowed(&net.TCPAddr{IP: net.ParseIP("10.0.0.22"), Port: 54321}) {
		t.Fatal("expected LAN peer 10.0.0.22 to be rejected when allowLAN=false")
	}
}

// P2-7 regression test: TrafficTracker enforces bounded LRU capacity on procs map
// while never evicting processes that still have active connections.
func TestTrafficTrackerProcessStatsLRUEviction(t *testing.T) {
	tr := NewTrafficTrackerWithCap(4)
	defer tr.Close()

	// Register 1 active process that stays open.
	activeProc := &platform.ProcessInfo{PID: 100, Name: "active-app", Path: "/Applications/Active.app/Contents/MacOS/Active"}
	activeTC := tr.Register("local_gateway", "tcp", "127.0.0.1:1000", "example.com", "1.1.1.1", 443, activeProc, engExplainStub())
	defer tr.Finish(activeTC, "closed", nil)

	// Register and immediately finish 8 idle processes.
	for i := 0; i < 8; i++ {
		p := &platform.ProcessInfo{
			PID:  int32(200 + i),
			Name: fmt.Sprintf("idle-%d", i),
			Path: fmt.Sprintf("/usr/bin/idle-%d", i),
		}
		tc := tr.Register("local_gateway", "tcp", "127.0.0.1:2000", "example.com", "1.1.1.1", 443, p, engExplainStub())
		tr.Finish(tc, "closed", nil)
		time.Sleep(time.Millisecond)
	}

	summary := tr.Summary()
	if len(summary.ByProcess) > 4 {
		t.Fatalf("expected bounded process stats <= 4, got %d", len(summary.ByProcess))
	}
	foundActive := false
	for _, ps := range summary.ByProcess {
		if ps.ProcessPath == activeProc.Path {
			foundActive = true
		}
	}
	if !foundActive {
		t.Fatal("expected active process not to be evicted by idle LRU eviction")
	}
}

// P1-5 regression test: CollectTunnelServerBypassCIDRs extracts IPv4 /32 & IPv6 /128 bypasses.
func TestCollectTunnelServerBypassCIDRs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Tunnels = []config.Tunnel{
		{ID: "t1", Name: "IPv4 Proxy", Type: config.TunnelTypeSOCKS5, Address: "203.0.113.10:1080"},
		{ID: "t2", Name: "IPv6 Proxy", Type: config.TunnelTypeHTTPS, Address: "[2001:db8::42]:8443"},
		{ID: "t3", Name: "Loopback Proxy", Type: config.TunnelTypeSOCKS5, Address: "127.0.0.1:1080"},
		{ID: "t4", Name: "Domain Proxy", Type: config.TunnelTypeHTTP, Address: "proxy.example.com:8080"},
	}

	got := CollectTunnelServerBypassCIDRs(cfg)
	want := map[string]bool{
		"203.0.113.10/32":  true,
		"2001:db8::42/128": true,
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d bypass CIDRs (%v), got %v", len(want), want, got)
	}
	for _, c := range got {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("invalid prefix %q: %v", c, err)
		}
		if !want[pfx.String()] {
			t.Fatalf("unexpected bypass CIDR %q", c)
		}
	}
}

func engExplainStub() policy.ExplainResult {
	return policy.ExplainResult{FinalTarget: config.TargetDirect, UsedDefault: true, DomainSource: policy.DomainSourceNone}
}
