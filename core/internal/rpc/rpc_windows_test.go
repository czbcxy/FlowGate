//go:build windows

// Windows Named Pipe RPC end-to-end & cross-process integration tests:
//   - listenEndpoint (restricted SDDL DACL) + dialEndpoint + verifyPeerAuth
//     (GetNamedPipeClientProcessId + go-winio Fd() + OpenProcess + TokenUser)
//   - Full NDJSON RPC lifecycle (status, get_config, reload_config, set_enabled,
//     set_default_target, upsert_policy, delete_policy, explain, stream_traffic,
//     shutdown)
//   - Real cross-process handshake via os/exec child process connecting to the
//     parent Named Pipe server, verifying peer PID/SID across distinct processes.
package rpc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/engine"
	"flowgate.local/core/internal/policy"
)

var pipeSeq atomic.Uint64

func uniqueTestPipePath(prefix string) string {
	n := pipeSeq.Add(1)
	return fmt.Sprintf(`\\.\pipe\FlowGate-%s-%d-%d`, prefix, os.Getpid(), n)
}

func TestWindowsNamedPipeRejectsInvalidPath(t *testing.T) {
	invalidPaths := []string{
		`/tmp/not-a-pipe.sock`,
		`\\.\pipe\`,
		`\\remote-host\pipe\FlowGate`,
		`C:\Temp\flowgate.sock`,
		`FlowGate-no-prefix`,
	}
	for _, path := range invalidPaths {
		srv, err := NewServer(nil, path, "0660", nil)
		if err != nil {
			t.Fatalf("NewServer(%q): %v", path, err)
		}
		if err := srv.Start(); err == nil {
			_ = srv.Close()
			t.Fatalf("expected Start to reject invalid pipe path %q on Windows", path)
		}
	}
}

func TestWindowsAllowedSIDEnvLogsInvalidEntriesAndKeepsValid(t *testing.T) {
	t.Cleanup(func() { _ = SetAllowedPeerSIDs(nil) })

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	const (
		valid1 = "S-1-5-21-100-200-300-1001"
		valid2 = "S-1-5-21-100-200-300-1002"
	)
	badEntries := []string{
		"not-a-sid",
		"WD",
		"S-1-1-0",
		"S-1-5-11",
		"S-1-5-21-1)(A)",
	}
	t.Setenv("FLOWGATE_RPC_ALLOWED_SID", strings.Join([]string{
		valid1,
		badEntries[0],
		badEntries[1],
		badEntries[2],
		badEntries[3],
		badEntries[4],
		"S-1-5-21-9)(A;;GA;;;WD",
		valid2,
		"   ",
	}, "; "))

	sddl := pipeSecurityDescriptor()
	if !strings.Contains(sddl, "(A;;GA;;;"+valid1+")") || !strings.Contains(sddl, "(A;;GA;;;"+valid2+")") {
		t.Fatalf("expected valid SIDs in SDDL, got: %q", sddl)
	}
	for _, bad := range badEntries {
		if strings.Contains(sddl, bad) {
			t.Fatalf("invalid SID %q leaked into SDDL: %q", bad, sddl)
		}
	}
	if strings.Contains(sddl, "S-1-5-21-9") {
		t.Fatalf("injected SDDL fragment leaked into SDDL: %q", sddl)
	}
	if !allowedPeerSID(valid1) || !allowedPeerSID(valid2) {
		t.Fatalf("expected valid SIDs to remain authorized despite mixed invalid entries")
	}

	logged := logBuf.String()
	for _, bad := range append(append([]string(nil), badEntries...), "S-1-5-21-9)(A") {
		if !strings.Contains(logged, bad) {
			t.Errorf("expected log.Printf warning naming invalid FLOWGATE_RPC_ALLOWED_SID entry %q, got log:\n%s", bad, logged)
		}
	}

	// Verify validateWindowsAllowedSID exercises Win32 ConvertStringSidToSidW directly.
	if got, err := validateWindowsAllowedSID(" " + strings.ToLower(valid1) + " "); err != nil || got != valid1 {
		t.Fatalf("validateWindowsAllowedSID valid failed: got=%q err=%v", got, err)
	}
	for _, bad := range badEntries {
		if _, err := validateWindowsAllowedSID(bad); err == nil {
			t.Errorf("validateWindowsAllowedSID(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestWindowsAuthorizePeerSIDRejectsUnauthorized(t *testing.T) {
	t.Cleanup(func() { _ = SetAllowedPeerSIDs(nil) })
	t.Setenv("FLOWGATE_RPC_ALLOWED_SID", "")

	const (
		daemonSID  = "S-1-5-21-111-222-333-1001"
		allowedSID = "S-1-5-21-111-222-333-1002"
		otherSID   = "S-1-5-21-999-888-777-1099"
	)
	if !authorizePeerSID(daemonSID, daemonSID) {
		t.Fatal("daemon's own SID must be authorized")
	}
	if !authorizePeerSID(localSystemSID, daemonSID) {
		t.Fatal("LocalSystem SID must be authorized")
	}
	if authorizePeerSID(otherSID, daemonSID) {
		t.Fatal("unrelated user SID must be rejected")
	}
	if authorizePeerSID("S-1-1-0", daemonSID) {
		t.Fatal("Everyone SID must be rejected")
	}
	if err := SetAllowedPeerSIDs([]string{allowedSID}); err != nil {
		t.Fatalf("SetAllowedPeerSIDs: %v", err)
	}
	if !authorizePeerSID(allowedSID, daemonSID) {
		t.Fatal("explicitly allowlisted SID must be authorized")
	}
	if authorizePeerSID(otherSID, daemonSID) {
		t.Fatal("non-allowlisted SID must remain rejected")
	}
}

func TestWindowsPipeSecurityDescriptorAndAllowlist(t *testing.T) {
	t.Cleanup(func() { _ = SetAllowedPeerSIDs(nil) })

	t.Setenv("FLOWGATE_RPC_ALLOWED_SID", "S-1-5-21-100-200-300-1001; S-1-5-21-100-200-300-1002,WD;S-1-1-0;S-1-5-21-1)(A;;GA;;;WD")
	sddl := pipeSecurityDescriptor()
	if !strings.HasPrefix(sddl, "D:P(A;;GA;;;OW)(A;;GA;;;SY)") {
		t.Fatalf("unexpected base SDDL: %q", sddl)
	}
	if !strings.Contains(sddl, "(A;;GA;;;S-1-5-21-100-200-300-1001)") ||
		!strings.Contains(sddl, "(A;;GA;;;S-1-5-21-100-200-300-1002)") {
		t.Fatalf("missing allowlisted SIDs in SDDL: %q", sddl)
	}
	if strings.Contains(sddl, "WD") || strings.Contains(sddl, "S-1-1-0") {
		t.Fatalf("malformed or broad SID leaked into SDDL: %q", sddl)
	}
	if !allowedPeerSID("s-1-5-21-100-200-300-1001") {
		t.Fatal("expected case-insensitive match for allowlisted SID")
	}
	if allowedPeerSID("S-1-5-21-999-999-999-1001") {
		t.Fatal("unexpected match for non-allowlisted SID")
	}

	// In-process SetAllowedPeerSIDs (used by -service -allowed-sid) must validate strictly.
	t.Setenv("FLOWGATE_RPC_ALLOWED_SID", "")
	if err := SetAllowedPeerSIDs([]string{"S-1-5-21-555-666-777-1001"}); err != nil {
		t.Fatalf("SetAllowedPeerSIDs valid SID failed: %v", err)
	}
	gotSDDL := pipeSecurityDescriptor()
	wantSDDL := "D:P(A;;GA;;;OW)(A;;GA;;;SY)(A;;GA;;;S-1-5-21-555-666-777-1001)"
	if gotSDDL != wantSDDL {
		t.Fatalf("pipeSecurityDescriptor() = %q, want %q", gotSDDL, wantSDDL)
	}
	if !allowedPeerSID("S-1-5-21-555-666-777-1001") {
		t.Fatal("expected in-process allowed SID to be authorized")
	}
	for _, bad := range []string{"", "*", "WD", "S-1-1-0", "S-1-5-11", "S-1-5-21-1)(A;;GA;;;WD"} {
		if err := SetAllowedPeerSIDs([]string{bad}); err == nil {
			t.Errorf("SetAllowedPeerSIDs(%q) expected error, got nil", bad)
		}
	}
}

func TestWindowsNamedPipeDirectPeerAuth(t *testing.T) {
	pipePath := uniqueTestPipePath("peerauth")
	srv, err := NewServer(nil, pipePath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := srv.listenEndpoint()
	if err != nil {
		t.Fatalf("listenEndpoint: %v", err)
	}
	defer ln.Close()

	mySID, err := currentUserSID()
	if err != nil || mySID == "" {
		t.Fatalf("currentUserSID failed: sid=%q err=%v", mySID, err)
	}

	type authResult struct {
		cred PeerCred
		err  error
	}
	resCh := make(chan authResult, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			resCh <- authResult{err: aerr}
			return
		}
		defer conn.Close()
		cred, verr := verifyPeerAuth(conn)
		resCh <- authResult{cred: cred, err: verr}
	}()

	c, err := dialEndpoint(pipePath, 3*time.Second)
	if err != nil {
		t.Fatalf("dialEndpoint: %v", err)
	}
	defer c.Close()

	res := <-resCh
	if res.err != nil {
		t.Fatalf("verifyPeerAuth failed on real Named Pipe: %v", res.err)
	}
	if res.cred.SID != mySID {
		t.Fatalf("peer SID mismatch: got %q, want %q", res.cred.SID, mySID)
	}
}

// TestWindowsNamedPipeImpersonatePeerAuthAfterRead verifies that once a byte is
// read from the Named Pipe, verifyPeerAuthAfterRead extracts the client's
// security token SID directly via ImpersonateNamedPipeClient + OpenThreadToken +
// TokenUser + RevertToSelf — both for standard DialPipe clients and for
// SECURITY_IDENTIFICATION clients (matching .NET NamedPipeClientStream with
// TokenImpersonationLevel.Identification).
func TestWindowsNamedPipeImpersonatePeerAuthAfterRead(t *testing.T) {
	mySID, err := currentUserSID()
	if err != nil || mySID == "" {
		t.Fatalf("currentUserSID failed: sid=%q err=%v", mySID, err)
	}

	runCase := func(t *testing.T, name string, expectDirectImpersonation bool, dialAndWrite func(pipePath string) (io.Closer, error)) {
		t.Run(name, func(t *testing.T) {
			pipePath := uniqueTestPipePath("impersonate-" + name)
			srv, err := NewServer(nil, pipePath, "0660", nil)
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			ln, err := srv.listenEndpoint()
			if err != nil {
				t.Fatalf("listenEndpoint: %v", err)
			}
			defer ln.Close()

			type result struct {
				preCred  PeerCred
				postCred PeerCred
				directID string
				err      error
			}
			acceptReady := make(chan struct{})
			resCh := make(chan result, 1)
			go func() {
				close(acceptReady)
				conn, aerr := ln.Accept()
				if aerr != nil {
					resCh <- result{err: aerr}
					return
				}
				defer conn.Close()
				preCred, perr := verifyPeerAuth(conn)
				if perr != nil {
					resCh <- result{err: fmt.Errorf("pre-read verifyPeerAuth: %w", perr)}
					return
				}
				buf := make([]byte, 1)
				if _, rerr := io.ReadFull(conn, buf); rerr != nil {
					resCh <- result{err: fmt.Errorf("read first byte: %w", rerr)}
					return
				}
				var directID string
				if expectDirectImpersonation {
					fc, ok := conn.(interface{ Fd() uintptr })
					if !ok {
						resCh <- result{err: errors.New("conn missing Fd()")}
						return
					}
					sid, ierr := impersonatePipeClientSID(fc.Fd())
					if ierr != nil {
						resCh <- result{err: fmt.Errorf("direct impersonatePipeClientSID failed: %w", ierr)}
						return
					}
					directID = sid
				}
				postCred, aerr2 := verifyPeerAuthAfterRead(conn)
				if aerr2 != nil {
					resCh <- result{err: fmt.Errorf("post-read verifyPeerAuthAfterRead: %w", aerr2)}
					return
				}
				resCh <- result{preCred: preCred, postCred: postCred, directID: directID}
			}()
			<-acceptReady

			closer, err := dialAndWrite(pipePath)
			if err != nil {
				t.Fatalf("dialAndWrite: %v", err)
			}
			defer closer.Close()

			res := <-resCh
			if res.err != nil {
				t.Fatalf("impersonation peer auth failed: %v", res.err)
			}
			if res.preCred.SID != mySID || res.postCred.SID != mySID {
				t.Fatalf("SID mismatch: pre=%q post=%q want=%q", res.preCred.SID, res.postCred.SID, mySID)
			}
			if expectDirectImpersonation && res.directID != mySID {
				t.Fatalf("direct impersonatePipeClientSID SID = %q, want %q", res.directID, mySID)
			}
		})
	}

	runCase(t, "winio-dial", false, func(pipePath string) (io.Closer, error) {
		c, err := dialEndpoint(pipePath, 3*time.Second)
		if err != nil {
			return nil, err
		}
		if _, err := c.Write([]byte("X")); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	})

	runCase(t, "sqos-identification", true, func(pipePath string) (io.Closer, error) {
		// Mirrors .NET NamedPipeClientStream(..., TokenImpersonationLevel.Identification).
		const (
			securitySQOSPresent    = 0x00100000
			securityIdentification = 0x00010000
		)
		ptr, err := windows.UTF16PtrFromString(pipePath)
		if err != nil {
			return nil, err
		}
		var h windows.Handle
		deadline := time.Now().Add(3 * time.Second)
		for {
			h, err = windows.CreateFile(
				ptr,
				windows.GENERIC_READ|windows.GENERIC_WRITE,
				0,
				nil,
				windows.OPEN_EXISTING,
				securitySQOSPresent|securityIdentification,
				0,
			)
			if err == nil {
				break
			}
			if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
				return nil, fmt.Errorf("CreateFile(SECURITY_IDENTIFICATION): %w", err)
			}
			time.Sleep(15 * time.Millisecond)
		}
		f := os.NewFile(uintptr(h), pipePath)
		if _, err := f.Write([]byte("I")); err != nil {
			_ = f.Close()
			return nil, err
		}
		return f, nil
	})
}

func TestWindowsNamedPipeConcurrentClients(t *testing.T) {
	pipePath := uniqueTestPipePath("concurrent")
	cfg := config.DefaultConfig()
	cfg.ProfileName = "Concurrent Pipe Test"
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Engine.RPC.SocketPath = pipePath
	cfg.ApplyDefaults()

	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	if err := eng.Start(); err != nil {
		t.Fatalf("engine.Start: %v", err)
	}
	defer eng.Close()

	srv, err := NewServer(eng, pipePath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	const clients = 8
	const callsPerClient = 4
	errCh := make(chan error, clients)
	var wg sync.WaitGroup
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c, err := Dial(pipePath)
			if err != nil {
				errCh <- fmt.Errorf("client %d Dial: %w", id, err)
				return
			}
			defer c.Close()
			for j := 0; j < callsPerClient; j++ {
				var st engine.StatusSnapshot
				if err := c.Call("status", nil, &st); err != nil {
					errCh <- fmt.Errorf("client %d call %d status: %w", id, j, err)
					return
				}
				if !st.Running || st.ProfileName != "Concurrent Pipe Test" {
					errCh <- fmt.Errorf("client %d call %d unexpected status: %+v", id, j, st)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

func TestWindowsNamedPipeRPCControlPlaneLifecycle(t *testing.T) {
	pipePath := uniqueTestPipePath("lifecycle")
	cfg := config.DefaultConfig()
	cfg.ProfileName = "Windows M3 Pipe Test"
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Engine.RPC.SocketPath = pipePath
	cfg.Engine.RPC.SocketMode = "0660"
	cfg.Tunnels = []config.Tunnel{
		{ID: "t-win", Name: "香港-01", Type: config.TunnelTypeSOCKS5, Address: "127.0.0.1:10808"},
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

	var shutdownCalled atomic.Bool
	srv, err := NewServer(eng, pipePath, "0660", func() {
		shutdownCalled.Store(true)
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := Dial(pipePath)
	if err != nil {
		t.Fatalf("Dial(%s): %v", pipePath, err)
	}
	defer client.Close()

	// 1. status
	var st engine.StatusSnapshot
	if err := client.Call("status", nil, &st); err != nil {
		t.Fatalf("Call(status): %v", err)
	}
	if !st.Running || st.Mode != config.ModeLocalGateway || st.GatewayAddr == "" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 2. get_config
	var gotCfg config.Config
	if err := client.Call("get_config", nil, &gotCfg); err != nil {
		t.Fatalf("Call(get_config): %v", err)
	}
	if gotCfg.ProfileName != "Windows M3 Pipe Test" || len(gotCfg.Tunnels) != 1 {
		t.Fatalf("unexpected config: %+v", gotCfg)
	}

	// 3. set_default_target
	var stTarget engine.StatusSnapshot
	if err := client.Call("set_default_target", map[string]string{"target": "t-win"}, &stTarget); err != nil {
		t.Fatalf("Call(set_default_target): %v", err)
	}
	if eng.Config().DefaultTarget != "t-win" {
		t.Fatalf("expected default_target=t-win, got %q", eng.Config().DefaultTarget)
	}

	// 4. upsert_policy + explain + delete_policy
	var cfgAfterUpsert config.Config
	if err := client.Call("upsert_policy", map[string]any{
		"policy": map[string]any{
			"id":      "p-win-app",
			"name":    "Edge 直连",
			"enabled": true,
			"match":   map[string]any{"processes": []string{"msedge.exe"}},
			"target":  config.TargetDirect,
		},
		"prepend": true,
	}, &cfgAfterUpsert); err != nil {
		t.Fatalf("Call(upsert_policy): %v", err)
	}
	if len(cfgAfterUpsert.Policies) != 1 || cfgAfterUpsert.Policies[0].ID != "p-win-app" {
		t.Fatalf("unexpected policies after upsert: %+v", cfgAfterUpsert.Policies)
	}

	var exp policy.ExplainResult
	if err := client.Call("explain", map[string]any{
		"protocol":  "tcp",
		"domain":    "example.com",
		"dest_port": 443,
		"process":   map[string]any{"pid": 1234, "name": "msedge.exe"},
	}, &exp); err != nil {
		t.Fatalf("Call(explain): %v", err)
	}
	if exp.MatchedPolicyID != "p-win-app" || exp.FinalTarget != config.TargetDirect {
		t.Fatalf("unexpected explain result: %+v", exp)
	}

	var cfgAfterDel config.Config
	if err := client.Call("delete_policy", map[string]string{"id": "p-win-app"}, &cfgAfterDel); err != nil {
		t.Fatalf("Call(delete_policy): %v", err)
	}
	if len(cfgAfterDel.Policies) != 0 {
		t.Fatalf("expected 0 policies after delete, got %d", len(cfgAfterDel.Policies))
	}

	// 5. set_enabled false -> true
	var stOff engine.StatusSnapshot
	if err := client.Call("set_enabled", map[string]bool{"enabled": false}, &stOff); err != nil {
		t.Fatalf("Call(set_enabled false): %v", err)
	}
	if stOff.Running {
		t.Fatalf("expected running=false after set_enabled(false)")
	}
	var stOn engine.StatusSnapshot
	if err := client.Call("set_enabled", map[string]bool{"enabled": true}, &stOn); err != nil {
		t.Fatalf("Call(set_enabled true): %v", err)
	}
	if !stOn.Running {
		t.Fatalf("expected running=true after set_enabled(true)")
	}

	// 6. stream_traffic over a second Named Pipe connection
	streamConn, err := dialEndpoint(pipePath, 3*time.Second)
	if err != nil {
		t.Fatalf("dial stream_traffic pipe: %v", err)
	}
	defer streamConn.Close()
	_ = streamConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := streamConn.Write([]byte(`{"id":"s1","method":"stream_traffic","params":{"interval_ms":200,"include_closed":false}}` + "\n")); err != nil {
		t.Fatalf("write stream_traffic request: %v", err)
	}
	sc := bufio.NewScanner(streamConn)
	if !sc.Scan() {
		t.Fatalf("read first stream_traffic frame failed: %v", sc.Err())
	}
	var streamEnv struct {
		ID     string `json:"id"`
		OK     bool   `json:"ok"`
		Result struct {
			Status engine.StatusSnapshot `json:"status"`
		} `json:"result"`
	}
	if err := json.Unmarshal(sc.Bytes(), &streamEnv); err != nil {
		t.Fatalf("unmarshal stream_traffic frame: %v", err)
	}
	if !streamEnv.OK || streamEnv.ID != "s1" || !streamEnv.Result.Status.Running {
		t.Fatalf("unexpected stream_traffic envelope: %+v", streamEnv)
	}
	_ = streamConn.Close()

	// 7. shutdown
	var shutRes map[string]string
	if err := client.Call("shutdown", nil, &shutRes); err != nil {
		t.Fatalf("Call(shutdown): %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for !shutdownCalled.Load() && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if !shutdownCalled.Load() {
		t.Fatal("expected shutdown callback to fire")
	}
}

// TestWindowsNamedPipeCrossProcessHandshake spawns a real child OS process
// (re-executing the test binary) that dials the parent process's Named Pipe
// server and completes authenticated NDJSON RPC calls, proving that
// GetNamedPipeClientProcessId + go-winio Fd() + OpenProcess + OpenProcessToken
// + TokenUser work end-to-end across distinct Windows processes.
func TestWindowsNamedPipeCrossProcessHandshake(t *testing.T) {
	pipePath := uniqueTestPipePath("crossproc")
	cfg := config.DefaultConfig()
	cfg.ProfileName = "CrossProcess Profile"
	cfg.Engine.Mode = config.ModeLocalGateway
	cfg.Engine.LocalGateway.ListenAddr = "127.0.0.1:0"
	cfg.Engine.RPC.SocketPath = pipePath
	cfg.Policies = []config.Policy{
		{
			ID:      "p-cross",
			Name:    "跨进程规则",
			Enabled: true,
			Match:   config.PolicyMatch{DomainSuffixes: []string{"openai.com"}},
			Target:  config.TargetDirect,
		},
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

	srv, err := NewServer(eng, pipePath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cmd := exec.Command(exe, "-test.run=^TestWindowsNamedPipeCrossProcessChildHelper$")
	cmd.Env = append(os.Environ(), "FLOWGATE_RPC_CHILD_PIPE="+pipePath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cross-process child client failed: %v\noutput:\n%s", err, string(out))
	}
	outputStr := string(out)
	if !strings.Contains(outputStr, "CHILD_RPC_OK") {
		t.Fatalf("expected CHILD_RPC_OK marker in child output, got:\n%s", outputStr)
	}
	if !strings.Contains(outputStr, "CrossProcess Profile") {
		t.Fatalf("expected profile name in child output, got:\n%s", outputStr)
	}
	t.Logf("cross-process Named Pipe handshake succeeded (parent pid=%d): %s", os.Getpid(), strings.TrimSpace(outputStr))
}

// TestWindowsNamedPipeCrossProcessChildHelper is invoked as a separate OS
// process by TestWindowsNamedPipeCrossProcessHandshake. When run directly
// without FLOWGATE_RPC_CHILD_PIPE set, it skips immediately.
func TestWindowsNamedPipeCrossProcessChildHelper(t *testing.T) {
	pipePath := strings.TrimSpace(os.Getenv("FLOWGATE_RPC_CHILD_PIPE"))
	if pipePath == "" {
		t.Skip("helper process entrypoint (set FLOWGATE_RPC_CHILD_PIPE to execute)")
	}

	client, err := Dial(pipePath)
	if err != nil {
		t.Fatalf("child Dial(%s): %v", pipePath, err)
	}
	defer client.Close()

	var st engine.StatusSnapshot
	if err := client.Call("status", nil, &st); err != nil {
		t.Fatalf("child Call(status): %v", err)
	}
	if !st.Running || st.ProfileName != "CrossProcess Profile" {
		t.Fatalf("child unexpected status: %+v", st)
	}

	var exp policy.ExplainResult
	if err := client.Call("explain", policy.FlowMetadata{
		Protocol: "tcp",
		Domain:   "api.openai.com",
		DestPort: 443,
	}, &exp); err != nil {
		t.Fatalf("child Call(explain): %v", err)
	}
	if exp.MatchedPolicyID != "p-cross" || exp.FinalTarget != config.TargetDirect {
		t.Fatalf("child unexpected explain: %+v", exp)
	}

	fmt.Printf("CHILD_RPC_OK pid=%d profile=%q matched=%s\n", os.Getpid(), st.ProfileName, exp.MatchedPolicyID)
}

// TestWindowsNamedPipeRejectsDuplicateAndConcurrentListeners verifies that
// listenEndpoint enforces strict first-instance exclusivity: a duplicate
// listener in the same process fails explicitly with ErrPipeAlreadyExists, and
// under concurrent races at most one listener wins.
func TestWindowsNamedPipeRejectsDuplicateAndConcurrentListeners(t *testing.T) {
	pipePath := uniqueTestPipePath("dup")
	srv1, err := NewServer(nil, pipePath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer 1: %v", err)
	}
	ln1, err := srv1.listenEndpoint()
	if err != nil {
		t.Fatalf("first listenEndpoint failed: %v", err)
	}
	defer ln1.Close()

	srv2, err := NewServer(nil, pipePath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer 2: %v", err)
	}
	ln2, err := srv2.listenEndpoint()
	if err == nil {
		_ = ln2.Close()
		t.Fatal("expected second listenEndpoint on existing pipe to fail, got nil error")
	}
	if !errors.Is(err, ErrPipeAlreadyExists) {
		t.Fatalf("expected ErrPipeAlreadyExists on duplicate pipe listen, got: %v", err)
	}

	// Concurrent race across 8 goroutines on a fresh pipe name: exactly 1 must win.
	racePipe := uniqueTestPipePath("race")
	const workers = 8
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		listeners []net.Listener
		wins      atomic.Int32
		fails     atomic.Int32
	)
	startGate := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			s, serr := NewServer(nil, racePipe, "0660", nil)
			if serr != nil {
				fails.Add(1)
				return
			}
			ln, lerr := s.listenEndpoint()
			if lerr != nil {
				fails.Add(1)
				return
			}
			wins.Add(1)
			mu.Lock()
			listeners = append(listeners, ln)
			mu.Unlock()
		}()
	}
	close(startGate)
	wg.Wait()
	for _, ln := range listeners {
		_ = ln.Close()
	}
	if wins.Load() != 1 || fails.Load() != workers-1 {
		t.Fatalf("concurrent listen race: wins=%d fails=%d, want wins=1 fails=%d", wins.Load(), fails.Load(), workers-1)
	}
}

// TestWindowsNamedPipeRejectsCrossProcessSquatter spawns a separate OS process
// that pre-creates the Named Pipe using raw Win32 CreateNamedPipeW WITHOUT
// FILE_FLAG_FIRST_PIPE_INSTANCE, with PIPE_UNLIMITED_INSTANCES and a permissive
// Everyone DACL (simulating a pipe squatter attempting to let the daemon attach
// silently as a second instance). Verifies listenEndpoint explicitly rejects
// the squatted pipe, and succeeds once the squatter releases it.
func TestWindowsNamedPipeRejectsCrossProcessSquatter(t *testing.T) {
	pipePath := uniqueTestPipePath("squat")
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	cmd := exec.Command(exe, "-test.run=^TestWindowsNamedPipeSquatterChildHelper$")
	cmd.Env = append(os.Environ(), "FLOWGATE_RPC_SQUAT_PIPE="+pipePath)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var stderrBuf strings.Builder
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		t.Fatalf("start squatter child: %v", err)
	}
	defer func() {
		_ = stdinPipe.Close()
		_ = cmd.Wait()
	}()

	readyCh := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		for sc.Scan() {
			line := sc.Text()
			if strings.Contains(line, "SQUATTER_READY") {
				readyCh <- line
				return
			}
		}
		readyCh <- ""
	}()

	select {
	case line := <-readyCh:
		if line == "" {
			t.Fatalf("squatter child exited before ready; stderr=%s", stderrBuf.String())
		}
		t.Logf("squatter child active: %s", line)
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for squatter child; stderr=%s", stderrBuf.String())
	}

	srv, err := NewServer(nil, pipePath, "0660", nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := srv.listenEndpoint()
	if err == nil {
		_ = ln.Close()
		t.Fatal("SECURITY FAILURE: listenEndpoint silently attached to a pipe squatted by another process!")
	}
	if !errors.Is(err, ErrPipeAlreadyExists) {
		t.Fatalf("expected ErrPipeAlreadyExists when pipe is squatted by another process, got: %v", err)
	}
	t.Logf("listenEndpoint properly rejected cross-process squatted pipe: %v", err)

	// Signal squatter child to close its handle and exit, then confirm we can listen cleanly.
	_ = stdinPipe.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("squatter child exit failed: %v (stderr=%s)", err, stderrBuf.String())
	}

	lnAfter, err := srv.listenEndpoint()
	if err != nil {
		t.Fatalf("listenEndpoint failed after squatter released pipe: %v", err)
	}
	_ = lnAfter.Close()
}

// TestWindowsNamedPipeSquatterChildHelper creates a permissive raw Named Pipe
// (PIPE_UNLIMITED_INSTANCES, no FILE_FLAG_FIRST_PIPE_INSTANCE) and holds it
// until stdin is closed.
func TestWindowsNamedPipeSquatterChildHelper(t *testing.T) {
	pipePath := strings.TrimSpace(os.Getenv("FLOWGATE_RPC_SQUAT_PIPE"))
	if pipePath == "" {
		t.Skip("helper process entrypoint (set FLOWGATE_RPC_SQUAT_PIPE to execute)")
	}

	const (
		pipeAccessDuplex       = 0x00000003
		pipeUnlimitedInstances = 255
	)

	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;WD)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	namePtr, err := windows.UTF16PtrFromString(pipePath)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}

	procCreateNamedPipeW := windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateNamedPipeW")
	h, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		pipeAccessDuplex,
		0, // PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
		pipeUnlimitedInstances,
		4096,
		4096,
		0,
		uintptr(unsafe.Pointer(&sa)),
	)
	handle := windows.Handle(h)
	if handle == windows.InvalidHandle || handle == 0 {
		t.Fatalf("CreateNamedPipeW failed: %v", callErr)
	}
	defer windows.CloseHandle(handle)

	fmt.Printf("SQUATTER_READY pid=%d pipe=%s\n", os.Getpid(), pipePath)
	_, _ = io.ReadAll(os.Stdin)
}
