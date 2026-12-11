//go:build !windows

// These tests exercise the Unix Domain Socket transport, which does not exist
// on Windows; the Windows Named Pipe transport and cross-process peer auth are
// covered by rpc_windows_test.go.
package rpc

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/dialer"
	"flowgate.local/core/internal/engine"
	"flowgate.local/core/internal/platform"
	"flowgate.local/core/internal/policy"
	"flowgate.local/core/internal/subscription"
)

func TestUnixSocketRPCControlPlaneLifecycle(t *testing.T) {
	// Start a slow backend so we can verify disconnect_connection on an active connection.
	slowLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen slow backend: %v", err)
	}
	defer slowLn.Close()
	go func() {
		for {
			c, err := slowLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 128)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()

	// Keep the socket dir short under /tmp so AF_UNIX sun_path stays under its limit
	// (t.TempDir() under TMPDIR exceeds it on macOS).
	sockDir, err := os.MkdirTemp("/tmp", "fg-rpc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "flowgated.sock")
	cfg := config.DefaultConfig()
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Engine.RPC.SocketPath = sockPath
	cfg.Engine.RPC.SocketMode = "0660"
	cfg.ApplyDefaults()

	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer eng.Close()

	var shutdownCalled atomic.Bool
	srv, err := NewServer(eng, sockPath, "0660", func() {
		shutdownCalled.Store(true)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	// 1. Verify exact 0660 socket permissions.
	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if fi.Mode().Perm() != 0660 {
		t.Fatalf("expected socket mode 0660, got %04o", fi.Mode().Perm())
	}

	client, err := Dial(sockPath)
	if err != nil {
		t.Fatalf("rpc.Dial: %v", err)
	}
	defer client.Close()

	// 2. Query status.
	var st engine.StatusSnapshot
	if err := client.Call("status", nil, &st); err != nil {
		t.Fatalf("Call(status): %v", err)
	}
	if !st.Running || st.Mode != config.ModeLocalGateway || st.GatewayAddr == "" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 3. List & apply scenario template via RPC.
	var templates []config.TemplateInfo
	if err := client.Call("list_templates", nil, &templates); err != nil {
		t.Fatalf("Call(list_templates): %v", err)
	}
	if len(templates) != 6 {
		t.Fatalf("expected 6 templates, got %d", len(templates))
	}

	var appliedCfg config.Config
	if err := client.Call("apply_template", map[string]any{
		"template_id": config.TemplateAIToolsRouting,
		"options":     map[string]any{"proxy_address": "127.0.0.1:1080"},
	}, &appliedCfg); err != nil {
		t.Fatalf("Call(apply_template): %v", err)
	}
	if appliedCfg.ProfileName != "AI 工具分流" {
		t.Fatalf("unexpected applied profile: %q", appliedCfg.ProfileName)
	}

	// 4. Explain simulated flow via RPC.
	var exp policy.ExplainResult
	if err := client.Call("explain", policy.FlowMetadata{
		Protocol:     "tcp",
		Domain:       "api.openai.com",
		DomainSource: policy.DomainSourceSNITLS,
		DestPort:     443,
	}, &exp); err != nil {
		t.Fatalf("Call(explain): %v", err)
	}
	if exp.MatchedPolicyID != "ai-domains" || exp.FinalTarget != "primary-proxy" {
		t.Fatalf("unexpected explain result: %+v", exp)
	}

	// 5. Hot-reload config via RPC.
	hotCfg := eng.Config()
	hotCfg.ProfileName = "Hot Reloaded"
	hotCfg.Policies = []config.Policy{
		{
			ID:      "p-direct-all",
			Name:    "全部直连测试",
			Enabled: true,
			Match:   config.PolicyMatch{Protocols: []string{"tcp"}},
			Target:  config.TargetDirect,
		},
	}
	var stAfter engine.StatusSnapshot
	if err := client.Call("reload_config", hotCfg, &stAfter); err != nil {
		t.Fatalf("Call(reload_config): %v", err)
	}
	if stAfter.ProfileName != "Hot Reloaded" || stAfter.PolicyCount != 1 {
		t.Fatalf("unexpected status after reload: %+v", stAfter)
	}

	// 6. Open a live connection through LocalGateway, inspect it via list_connections, and disconnect it via RPC!
	direct := dialer.NewDirectDialer("DIRECT", nil, 2*time.Second)
	gwClient := dialer.NewHTTPConnectDialer("gw", stAfter.GatewayAddr, "", "", config.TLSConfig{}, true, 2*time.Second, direct)
	slowTarget, _ := dialer.ParseAddr(slowLn.Addr().String())
	liveConn, err := gwClient.DialTCP(context.Background(), slowTarget)
	if err != nil {
		t.Fatalf("open live conn through gateway: %v", err)
	}
	defer liveConn.Close()

	var conns []engine.ConnectionSnapshot
	if err := client.Call("list_connections", map[string]bool{"include_closed": false}, &conns); err != nil {
		t.Fatalf("Call(list_connections): %v", err)
	}
	if len(conns) == 0 {
		t.Fatal("expected at least 1 active connection")
	}

	var discRes map[string]bool
	if err := client.Call("disconnect_connection", map[string]string{"id": conns[0].ID}, &discRes); err != nil {
		t.Fatalf("Call(disconnect_connection): %v", err)
	}
	if !discRes["disconnected"] {
		t.Fatalf("expected disconnected=true, got %+v", discRes)
	}

	// Verify liveConn sees EOF/close quickly after RPC disconnect.
	_ = liveConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 8)
	if _, err := liveConn.Read(buf); err == nil {
		t.Fatal("expected liveConn to close after RPC disconnect_connection")
	}

	// 7. Invoke shutdown RPC and verify callback fires and Close removes socket file.
	var shutRes map[string]string
	if err := client.Call("shutdown", nil, &shutRes); err != nil {
		t.Fatalf("Call(shutdown): %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if !shutdownCalled.Load() {
		t.Fatal("expected shutdown callback to be triggered")
	}
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected socket file to be removed on Close, stat err=%v", err)
	}
}

// Regression test: Start must reject socket paths longer than AF_UNIX sun_path
// with a readable Chinese error (aligned with the Swift client), before bind.
func TestRPCServerRejectsTooLongSocketPath(t *testing.T) {
	// 10 bytes over the limit: bind would fail with EINVAL without the guard.
	longDir := filepath.Join("/tmp", "fg-"+strings.Repeat("a", maxUnixSocketPathLen))
	longPath := filepath.Join(longDir, "s.sock")
	if len(longPath) <= maxUnixSocketPathLen {
		t.Fatalf("test setup: path %d bytes, want > %d", len(longPath), maxUnixSocketPathLen)
	}
	srv, err := NewServer(nil, longPath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	err = srv.Start()
	if err == nil {
		_ = srv.Close()
		t.Fatal("expected Start to reject over-long socket path")
	}
	if !strings.Contains(err.Error(), "路径过长") || !strings.Contains(err.Error(), longPath) {
		t.Fatalf("expected readable Chinese path-too-long error, got: %v", err)
	}
	if _, statErr := os.Stat(longDir); !os.IsNotExist(statErr) {
		t.Fatalf("guard must reject before creating socket dir, stat err=%v", statErr)
	}

	// Boundary: a path exactly at the limit must still bind.
	exactDir := filepath.Join("/tmp", "fg-"+strings.Repeat("b", maxUnixSocketPathLen-len("/tmp/fg-")-len("/s.sock")))
	exactPath := filepath.Join(exactDir, "s.sock")
	if len(exactPath) != maxUnixSocketPathLen {
		t.Fatalf("test setup: path %d bytes, want %d", len(exactPath), maxUnixSocketPathLen)
	}
	t.Cleanup(func() { _ = os.RemoveAll(exactDir) })
	srvOK, err := NewServer(nil, exactPath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srvOK.Start(); err != nil {
		t.Fatalf("Start at exact limit should succeed: %v", err)
	}
	if err := srvOK.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// P0-1 & P2-6 regression test: RPC shutdown with an active relayed connection must not deadlock,
// and a stalled client that never reads responses must be reclaimed via write deadline without blocking Close.
func TestRPCShutdownWithActiveFlowAndStalledClientWriteTimeout(t *testing.T) {
	holdLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hold backend: %v", err)
	}
	defer holdLn.Close()
	go func() {
		for {
			c, err := holdLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				for {
					if _, err := conn.Read(buf); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	sockDir, err := os.MkdirTemp("/tmp", "fg-rpc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s.sock")
	cfg := config.DefaultConfig()
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Engine.RPC.SocketPath = sockPath
	cfg.ApplyDefaults()

	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}

	shutdownCh := make(chan struct{}, 1)
	srv, err := NewServer(eng, sockPath, "0660", func() {
		select {
		case shutdownCh <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.SetWriteTimeout(150 * time.Millisecond)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	// Open a live long-running proxy connection through local_gateway (stays open across shutdown).
	direct := dialer.NewDirectDialer("DIRECT", nil, 2*time.Second)
	gwClient := dialer.NewHTTPConnectDialer("gw", eng.GatewayAddr(), "", "", config.TLSConfig{}, true, 2*time.Second, direct)
	holdTarget, _ := dialer.ParseAddr(holdLn.Addr().String())
	liveConn, err := gwClient.DialTCP(context.Background(), holdTarget)
	if err != nil {
		t.Fatalf("open live conn: %v", err)
	}
	defer liveConn.Close()

	// Connect a stalled RPC client that subscribes to stream_traffic and NEVER reads from its socket.
	stalledConn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial stalled unix conn: %v", err)
	}
	defer stalledConn.Close()
	_, _ = stalledConn.Write([]byte(`{"id":"stalled","method":"stream_traffic","params":{"interval_ms":200}}` + "\n"))

	// Trigger RPC shutdown via a separate healthy client.
	client, err := Dial(sockPath)
	if err != nil {
		t.Fatalf("Dial healthy client: %v", err)
	}
	defer client.Close()

	var shutRes map[string]string
	if err := client.Call("shutdown", nil, &shutRes); err != nil {
		t.Fatalf("Call(shutdown): %v", err)
	}
	select {
	case <-shutdownCh:
	case <-time.After(time.Second):
		t.Fatal("shutdown callback not triggered")
	}

	// Closing RPC server + Engine while both stalled RPC client AND active proxy flow exist must finish in <2s.
	done := make(chan struct{})
	go func() {
		_ = srv.Close()
		_ = eng.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: srv.Close() + eng.Close() hung >2s with active flow and stalled RPC client")
	}
}

func TestRPCSubscriptionImportRefreshDeleteProbeAndDiagnoseAll(t *testing.T) {
	// Start a real local mock SOCKS5 server so probe_local_proxies detects it.
	mockSocksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer mockSocksLn.Close()
	go func() {
		for {
			c, err := mockSocksLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 16)
				if n, err := conn.Read(buf); err == nil && n >= 2 && buf[0] == 0x05 {
					_, _ = conn.Write([]byte{0x05, 0x00})
				}
			}(c)
		}
	}()
	mockSocksPort := mockSocksLn.Addr().(*net.TCPAddr).Port

	// Serve a dynamic YAML subscription over local HTTP.
	var refreshCount atomic.Int32
	subServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := refreshCount.Add(1)
		w.Header().Set("Content-Disposition", `attachment; filename="FastCloud.yaml"`)
		w.Header().Set("Profile-Update-Interval", "24")
		if n == 1 {
			w.Header().Set("Subscription-Userinfo", "upload=6549825126; download=42949672960; total=322122547200; expire=1798761600")
			_, _ = w.Write([]byte(`
proxies:
  - name: "香港 SS 01"
    type: ss
    server: 127.0.0.1
    port: 18388
    cipher: aes-256-gcm
    password: "secret"
  - name: "新加坡 Trojan"
    type: trojan
    server: 127.0.0.1
    port: 18443
    password: "tr-secret"
    sni: sg.example.com
  - name: "日本 VLESS"
    type: vless
    server: 127.0.0.1
    port: 18444
    uuid: 12345678-9abc-def0-1234-56789abcdef0
    tls: true
  - name: "极速 Hysteria2"
    type: hysteria2
    server: hy.example.com
    port: 443
    password: "hy"
`))
			return
		}
		// Second fetch (refresh): updated usage & 2 nodes.
		w.Header().Set("Subscription-Userinfo", "upload=10000000000; download=50000000000; total=322122547200; expire=1798761600")
		_, _ = w.Write([]byte(`
proxies:
  - name: "香港 SS 01 (Refreshed)"
    type: ss
    server: 127.0.0.1
    port: 18388
    cipher: chacha20-poly1305
    password: "secret"
  - name: "美国 VMess"
    type: vmess
    server: 127.0.0.1
    port: 18445
    uuid: a1b2c3d4-e5f6-4789-abcd-ef0123456789
    cipher: aes-128-gcm
`))
	}))
	defer subServer.Close()

	sockDir, err := os.MkdirTemp("/tmp", "fg-sub-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "fg.sock")

	cfg := config.DefaultConfig()
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Engine.RPC.SocketPath = sockPath
	cfg.ApplyDefaults()

	testSubFetcher := func(ctx context.Context, rawURL string, _ platform.SocketBinder, _ string) (*subscription.FetchResult, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := subServer.Client().Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		parsed, err := subscription.ParseContent(body)
		if err != nil {
			return nil, err
		}
		suggestedName := subscription.ParseContentDispositionName(resp.Header.Get("Content-Disposition"))
		if suggestedName == "" {
			if u, perr := url.Parse(rawURL); perr == nil {
				suggestedName = u.Hostname()
			}
		}
		return &subscription.FetchResult{
			URL:               rawURL,
			SuggestedName:     suggestedName,
			UserInfo:          subscription.ParseUserInfoHeader(resp.Header.Get("Subscription-Userinfo")),
			UpdateIntervalHrs: subscription.ParseUpdateIntervalHeader(resp.Header.Get("Profile-Update-Interval")),
			Parsed:            parsed,
		}, nil
	}

	eng, err := engine.New(cfg, engine.WithSubscriptionFetcher(testSubFetcher))
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer eng.Close()

	srv, err := NewServer(eng, sockPath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := Dial(sockPath)
	if err != nil {
		t.Fatalf("rpc.Dial: %v", err)
	}
	defer client.Close()

	// 1. import_subscription
	var importRes engine.SubscriptionImportResult
	if err := client.Call("import_subscription", map[string]any{
		"url":            subServer.URL,
		"set_as_default": true,
	}, &importRes); err != nil {
		t.Fatalf("Call(import_subscription): %v", err)
	}
	if importRes.Subscription.Name != "FastCloud" {
		t.Fatalf("expected name FastCloud, got %q", importRes.Subscription.Name)
	}
	if importRes.Subscription.UsedBytes != 6549825126+42949672960 || importRes.Subscription.TotalBytes != 322122547200 {
		t.Fatalf("unexpected traffic stats: %+v", importRes.Subscription)
	}
	if importRes.Subscription.SupportedCount != 3 || importRes.Subscription.UnsupportedCount != 1 {
		t.Fatalf("unexpected counts: %+v", importRes.Subscription)
	}
	if importRes.Group == nil || importRes.Group.Name != "订阅优选 (FastCloud)" || len(importRes.Group.Members) != 3 {
		t.Fatalf("unexpected generated group: %+v", importRes.Group)
	}
	if importRes.Config.DefaultTarget != importRes.Group.ID {
		t.Fatalf("expected default_target=%q, got %q", importRes.Group.ID, importRes.Config.DefaultTarget)
	}

	// 2. refresh_subscription
	var refreshRes engine.SubscriptionImportResult
	if err := client.Call("refresh_subscription", map[string]string{
		"id": importRes.Subscription.ID,
	}, &refreshRes); err != nil {
		t.Fatalf("Call(refresh_subscription): %v", err)
	}
	if refreshRes.Subscription.SupportedCount != 2 || refreshRes.Subscription.UsedBytes != 60000000000 {
		t.Fatalf("unexpected refreshed subscription: %+v", refreshRes.Subscription)
	}
	if refreshRes.Group == nil || len(refreshRes.Group.Members) != 2 {
		t.Fatalf("unexpected refreshed group: %+v", refreshRes.Group)
	}

	// 3. diagnose_all
	var reports []engine.DiagnosticReport
	if err := client.Call("diagnose_all", map[string]any{
		"tunnel_ids":   []string{"DIRECT", refreshRes.ImportedTunnels[0].ID},
		"probe_target": mockSocksLn.Addr().String(),
		"timeout_ms":   1500,
	}, &reports); err != nil {
		t.Fatalf("Call(diagnose_all): %v", err)
	}
	if len(reports) != 2 || !reports[0].Healthy || reports[1].Healthy {
		t.Fatalf("unexpected diagnose_all reports: %+v", reports)
	}

	// 4. probe_local_proxies
	var candidates []subscription.LocalProxyCandidate
	if err := client.Call("probe_local_proxies", map[string]any{
		"ports": []int{mockSocksPort},
	}, &candidates); err != nil {
		t.Fatalf("Call(probe_local_proxies): %v", err)
	}
	if len(candidates) != 1 || candidates[0].Port != mockSocksPort || candidates[0].Protocol != "socks5" {
		t.Fatalf("unexpected probe_local_proxies candidates: %+v", candidates)
	}

	// 5. delete_subscription
	var afterDel config.Config
	if err := client.Call("delete_subscription", map[string]string{
		"id": importRes.Subscription.ID,
	}, &afterDel); err != nil {
		t.Fatalf("Call(delete_subscription): %v", err)
	}
	if len(afterDel.Subscriptions) != 0 || len(afterDel.Tunnels) != 0 || len(afterDel.TunnelGroups) != 0 {
		t.Fatalf("expected clean deletion, got subs=%d tunnels=%d groups=%d",
			len(afterDel.Subscriptions), len(afterDel.Tunnels), len(afterDel.TunnelGroups))
	}
	if afterDel.DefaultTarget != config.TargetDirect {
		t.Fatalf("expected default_target reset to DIRECT after deletion, got %q", afterDel.DefaultTarget)
	}
}

// Covers the config-level write surface added for the MCP bridge: the set_enabled
// master switch (engine stop/start without daemon shutdown), set_default_target,
// and upsert_policy / delete_policy.
func TestRPCSetEnabledDefaultTargetAndPolicyManagement(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "fg-ctl-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "fg.sock")

	cfg := config.DefaultConfig()
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Engine.RPC.SocketPath = sockPath
	cfg.Tunnels = []config.Tunnel{
		{ID: "t-alt", Name: "备用", Type: config.TunnelTypeSOCKS5, Address: "127.0.0.1:11080"},
	}
	cfg.ApplyDefaults()

	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer eng.Close()

	srv, err := NewServer(eng, sockPath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := Dial(sockPath)
	if err != nil {
		t.Fatalf("rpc.Dial: %v", err)
	}
	defer client.Close()

	// 1. set_enabled=false stops the gear but keeps the daemon + RPC alive.
	var stOff engine.StatusSnapshot
	if err := client.Call("set_enabled", map[string]bool{"enabled": false}, &stOff); err != nil {
		t.Fatalf("Call(set_enabled false): %v", err)
	}
	if stOff.Running || stOff.GatewayAddr != "" {
		t.Fatalf("expected engine stopped with gateway released, got %+v", stOff)
	}
	// RPC control plane must still answer after the gear is down.
	if err := client.Call("status", nil, &stOff); err != nil {
		t.Fatalf("Call(status) after stop: %v", err)
	}

	// 2. set_enabled=true re-engages the gear.
	var stOn engine.StatusSnapshot
	if err := client.Call("set_enabled", map[string]bool{"enabled": true}, &stOn); err != nil {
		t.Fatalf("Call(set_enabled true): %v", err)
	}
	if !stOn.Running || stOn.GatewayAddr == "" {
		t.Fatalf("expected engine running with gateway bound, got %+v", stOn)
	}

	// 3. set_default_target accepts a real tunnel id and rejects unknown ones.
	var stT engine.StatusSnapshot
	if err := client.Call("set_default_target", map[string]string{"target": "t-alt"}, &stT); err != nil {
		t.Fatalf("Call(set_default_target t-alt): %v", err)
	}
	if got := eng.Config().DefaultTarget; got != "t-alt" {
		t.Fatalf("expected default_target=t-alt, got %q", got)
	}
	if err := client.Call("set_default_target", map[string]string{"target": "no-such"}, nil); err == nil {
		t.Fatal("expected set_default_target to reject unknown target")
	}
	if err := client.Call("set_default_target", map[string]string{"target": config.TargetDirect}, nil); err != nil {
		t.Fatalf("Call(set_default_target DIRECT): %v", err)
	}

	// 4. upsert_policy inserts, then replaces by id; delete_policy removes it.
	var afterUpsert config.Config
	if err := client.Call("upsert_policy", map[string]any{
		"policy": map[string]any{
			"id":      "p-1",
			"name":    "拦截广告域",
			"enabled": true,
			"match":   map[string]any{"domain_suffixes": []string{"ads.example.com"}},
			"target":  config.TargetReject,
		},
		"prepend": true,
	}, &afterUpsert); err != nil {
		t.Fatalf("Call(upsert_policy insert): %v", err)
	}
	if len(afterUpsert.Policies) != 1 || afterUpsert.Policies[0].ID != "p-1" {
		t.Fatalf("expected p-1 inserted, got %+v", afterUpsert.Policies)
	}
	if err := client.Call("upsert_policy", map[string]any{
		"policy": map[string]any{
			"id":      "p-1",
			"name":    "拦截广告域v2",
			"enabled": false,
			"target":  config.TargetDirect,
		},
	}, &afterUpsert); err != nil {
		t.Fatalf("Call(upsert_policy replace): %v", err)
	}
	if len(afterUpsert.Policies) != 1 || afterUpsert.Policies[0].Name != "拦截广告域v2" || afterUpsert.Policies[0].Enabled {
		t.Fatalf("expected p-1 replaced in place, got %+v", afterUpsert.Policies[0])
	}
	if err := client.Call("upsert_policy", map[string]any{
		"policy": map[string]any{"id": "p-bad", "target": "ghost"},
	}, nil); err == nil {
		t.Fatal("expected upsert_policy to reject unknown target")
	}

	var afterDelete config.Config
	if err := client.Call("delete_policy", map[string]string{"id": "p-1"}, &afterDelete); err != nil {
		t.Fatalf("Call(delete_policy): %v", err)
	}
	if len(afterDelete.Policies) != 0 {
		t.Fatalf("expected empty policies after delete, got %+v", afterDelete.Policies)
	}
	if err := client.Call("delete_policy", map[string]string{"id": "p-1"}, nil); err == nil || !strings.Contains(err.Error(), "未找到策略") {
		t.Fatalf("expected Chinese not-found error, got %v", err)
	}
}

func TestRPCCapsOnProbePortsAndDiagnoseIDs(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "fg-caps-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "fg.sock")

	cfg := config.DefaultConfig()
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Engine.RPC.SocketPath = sockPath
	cfg.ApplyDefaults()

	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer eng.Close()

	srv, err := NewServer(eng, sockPath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := Dial(sockPath)
	if err != nil {
		t.Fatalf("rpc.Dial: %v", err)
	}
	defer client.Close()

	// probe_local_proxies: >256 ports rejected.
	bigPorts := make([]int, 300)
	for i := range bigPorts {
		bigPorts[i] = 10000 + i
	}
	if err := client.Call("probe_local_proxies", map[string]any{"ports": bigPorts}, nil); err == nil || !strings.Contains(err.Error(), "最多 256") {
		t.Fatalf("probe_local_proxies with 300 ports: err=%v", err)
	}

	// diagnose_all: >256 tunnel IDs rejected.
	bigIDs := make([]string, 300)
	for i := range bigIDs {
		bigIDs[i] = "n"
	}
	if err := client.Call("diagnose_all", map[string]any{"tunnel_ids": bigIDs}, nil); err == nil || !strings.Contains(err.Error(), "最多 256") {
		t.Fatalf("diagnose_all with 300 ids: err=%v", err)
	}
}
