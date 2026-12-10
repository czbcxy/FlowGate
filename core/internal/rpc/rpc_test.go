package rpc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/dialer"
	"flowgate.local/core/internal/engine"
	"flowgate.local/core/internal/policy"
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

	sockPath := filepath.Join(t.TempDir(), "flowgated.sock")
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
