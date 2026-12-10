//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"

	"flowgate.local/core/internal/rpc"
)

type fakeServiceRuntime struct {
	startErr    error
	closeErr    error
	shutdownCh  chan struct{}
	startCalled atomic.Bool
	closeCalled atomic.Bool
}

func newFakeServiceRuntime() *fakeServiceRuntime {
	return &fakeServiceRuntime{shutdownCh: make(chan struct{}, 1)}
}

func (f *fakeServiceRuntime) Start() error {
	f.startCalled.Store(true)
	return f.startErr
}

func (f *fakeServiceRuntime) ShutdownCh() <-chan struct{} {
	return f.shutdownCh
}

func (f *fakeServiceRuntime) Close() error {
	f.closeCalled.Store(true)
	return f.closeErr
}

func (f *fakeServiceRuntime) Summary() string {
	return "fake flowgated service"
}

func TestPrepareDaemonConfigServiceModePipeAndAllowedSID(t *testing.T) {
	t.Cleanup(func() { _ = rpc.SetAllowedPeerSIDs(nil) })
	t.Setenv("FLOWGATE_RPC_ALLOWED_SID", "")

	const userSID = "S-1-5-21-3623811015-3361044348-30300820-1013"

	// 1. -service -allowed-sid <UserSID> without -socket must bind to \\.\pipe\FlowGate-<UserSID>
	cfg, err := prepareDaemonConfig(daemonOptions{AllowedSID: userSID}, true)
	if err != nil {
		t.Fatalf("prepareDaemonConfig service mode: %v", err)
	}
	wantPipe := `\\.\pipe\FlowGate-` + userSID
	if cfg.Engine.RPC.SocketPath != wantPipe {
		t.Fatalf("service pipe path = %q, want %q", cfg.Engine.RPC.SocketPath, wantPipe)
	}
	if gotEnv := os.Getenv("FLOWGATE_RPC_ALLOWED_SID"); gotEnv != userSID {
		t.Fatalf("FLOWGATE_RPC_ALLOWED_SID = %q, want %q", gotEnv, userSID)
	}

	// 2. Explicit -socket overrides default per-SID pipe path.
	customPipe := `\\.\pipe\FlowGate-CustomTest`
	cfgCustom, err := prepareDaemonConfig(daemonOptions{
		AllowedSID: userSID,
		SocketPath: customPipe,
	}, true)
	if err != nil {
		t.Fatalf("prepareDaemonConfig custom socket: %v", err)
	}
	if cfgCustom.Engine.RPC.SocketPath != customPipe {
		t.Fatalf("explicit -socket not respected: got %q, want %q", cfgCustom.Engine.RPC.SocketPath, customPipe)
	}

	// 3. Config file omitting socket_path still binds to \\.\pipe\FlowGate-<UserSID> under -service.
	tmpDir := t.TempDir()
	cfgFile := filepath.Join(tmpDir, "config.json")
	rawCfg := `{
		"schema_version": "1.0",
		"profile_name": "Service File Test",
		"engine": { "mode": "local_gateway" },
		"dns": { "fake_ip": { "enabled": true }, "upstream_proxy": {}, "sniffing": {} },
		"tunnels": [],
		"policies": [],
		"default_target": "DIRECT"
	}`
	if err := os.WriteFile(cfgFile, []byte(rawCfg), 0600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	cfgFromFile, err := prepareDaemonConfig(daemonOptions{
		ConfigPath: cfgFile,
		AllowedSID: userSID,
	}, true)
	if err != nil {
		t.Fatalf("prepareDaemonConfig from file: %v", err)
	}
	if cfgFromFile.Engine.RPC.SocketPath != wantPipe {
		t.Fatalf("config file without socket_path in service mode = %q, want %q", cfgFromFile.Engine.RPC.SocketPath, wantPipe)
	}

	// 4. Invalid / wildcard / injection / broad SIDs must fail fast.
	for _, badSID := range []string{"*", "WD", "S-1-1-0", "S-1-5-11", "S-1-5-21-1)(A;;GA;;;WD", "not-a-sid"} {
		if _, err := prepareDaemonConfig(daemonOptions{AllowedSID: badSID}, true); err == nil {
			t.Errorf("prepareDaemonConfig expected error for invalid -allowed-sid %q", badSID)
		}
	}
}

func TestServiceHandlerLifecycleStopAndInterrogate(t *testing.T) {
	rt := newFakeServiceRuntime()
	h := &flowgateServiceHandler{runtime: rt}

	reqCh := make(chan svc.ChangeRequest, 4)
	statusCh := make(chan svc.Status, 8)

	done := make(chan uint32, 1)
	go func() {
		_, errno := h.Execute(nil, reqCh, statusCh)
		done <- errno
	}()

	// Expect StartPending -> Running
	st1 := <-statusCh
	if st1.State != svc.StartPending {
		t.Fatalf("first state = %v, want StartPending", st1.State)
	}
	st2 := <-statusCh
	if st2.State != svc.Running || st2.Accepts != (svc.AcceptStop|svc.AcceptShutdown) {
		t.Fatalf("second state = %+v, want Running with AcceptStop|AcceptShutdown", st2)
	}
	if !rt.startCalled.Load() {
		t.Fatal("expected runtime.Start() to be called")
	}

	// Interrogate should echo CurrentStatus
	reqCh <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: st2}
	stInter := <-statusCh
	if stInter.State != svc.Running {
		t.Fatalf("interrogate response = %+v, want Running", stInter)
	}

	// Send Stop -> expect StopPending and Close()
	reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
	stStop := <-statusCh
	if stStop.State != svc.StopPending {
		t.Fatalf("stop state = %v, want StopPending", stStop.State)
	}

	select {
	case errno := <-done:
		if errno != 0 {
			t.Fatalf("Execute returned errno %d, want 0", errno)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Execute to exit on svc.Stop")
	}
	if !rt.closeCalled.Load() {
		t.Fatal("expected runtime.Close() to be called on Stop")
	}
}

func TestServiceHandlerRPCShutdownAndStartFailure(t *testing.T) {
	t.Run("RPC shutdown exits service cleanly", func(t *testing.T) {
		rt := newFakeServiceRuntime()
		h := &flowgateServiceHandler{runtime: rt}
		reqCh := make(chan svc.ChangeRequest, 2)
		statusCh := make(chan svc.Status, 8)

		done := make(chan uint32, 1)
		go func() {
			_, errno := h.Execute(nil, reqCh, statusCh)
			done <- errno
		}()

		<-statusCh // StartPending
		<-statusCh // Running

		rt.shutdownCh <- struct{}{}
		stStop := <-statusCh
		if stStop.State != svc.StopPending {
			t.Fatalf("expected StopPending after RPC shutdown, got %v", stStop.State)
		}
		if errno := <-done; errno != 0 {
			t.Fatalf("expected errno 0, got %d", errno)
		}
		if !rt.closeCalled.Load() {
			t.Fatal("expected runtime.Close() on RPC shutdown")
		}
	})

	t.Run("Start error returns non-zero errno without hanging", func(t *testing.T) {
		rt := newFakeServiceRuntime()
		rt.startErr = errors.New("bind failed")
		h := &flowgateServiceHandler{runtime: rt}
		reqCh := make(chan svc.ChangeRequest, 1)
		statusCh := make(chan svc.Status, 4)

		_, errno := h.Execute(nil, reqCh, statusCh)
		if errno == 0 {
			t.Fatal("expected non-zero errno on Start failure")
		}
		st1 := <-statusCh
		if st1.State != svc.StartPending {
			t.Fatalf("expected StartPending before failure, got %v", st1.State)
		}
	})
}

func TestResolveWindowsAllowedSIDEnvFallback(t *testing.T) {
	sid, err := resolveWindowsAllowedSID("", "invalid; S-1-5-21-10-20-30-1001", true)
	if err != nil {
		t.Fatalf("resolveWindowsAllowedSID env fallback: %v", err)
	}
	if !strings.EqualFold(sid, "S-1-5-21-10-20-30-1001") {
		t.Fatalf("got %q, want S-1-5-21-10-20-30-1001", sid)
	}
}
