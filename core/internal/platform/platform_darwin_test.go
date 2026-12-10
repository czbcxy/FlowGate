//go:build darwin

package platform

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestDarwinProcessLookupTCPAndAncestors(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err == nil {
			defer conn.Close()
			buf := make([]byte, 1)
			_, _ = conn.Read(buf)
		}
	}()

	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial tcp4: %v", err)
	}
	defer client.Close()

	localAP := netip.MustParseAddrPort(client.LocalAddr().String())
	remoteAP := netip.MustParseAddrPort(client.RemoteAddr().String())

	lookup := NewDarwinProcessLookup(64)
	info, err := lookup.LookupByEndpoint("tcp", localAP, remoteAP)
	if err != nil {
		t.Fatalf("LookupByEndpoint(tcp, %s -> %s) failed: %v", localAP, remoteAP, err)
	}

	wantPID := int32(os.Getpid())
	if info.PID != wantPID {
		t.Fatalf("expected PID %d, got %d (info=%+v)", wantPID, info.PID, info)
	}
	if info.Path == "" {
		t.Fatalf("expected non-empty executable path from proc_pidpath")
	}
	exePath, _ := os.Executable()
	if filepath.Base(info.Path) != filepath.Base(exePath) {
		t.Fatalf("expected executable base %q, got %q (full=%q)", filepath.Base(exePath), filepath.Base(info.Path), info.Path)
	}
	if info.PPID <= 0 {
		t.Fatalf("expected valid PPID > 0, got %d", info.PPID)
	}
	if len(info.Ancestors) == 0 {
		t.Fatalf("expected non-empty ancestor process chain, got empty (ppid=%d)", info.PPID)
	}
	if info.Ancestors[0].PID != info.PPID {
		t.Fatalf("expected first ancestor PID %d to equal PPID %d", info.Ancestors[0].PID, info.PPID)
	}

	// Verify concurrent singleflight + LRU cache hit safety under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := lookup.LookupByEndpoint("tcp", localAP, remoteAP)
			if err != nil {
				t.Errorf("concurrent lookup failed: %v", err)
				return
			}
			if got.PID != wantPID {
				t.Errorf("concurrent lookup PID mismatch: got %d want %d", got.PID, wantPID)
			}
		}()
	}
	wg.Wait()

	_ = client.Close()
	<-done
}

func TestDarwinProcessLookupUDP(t *testing.T) {
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer srv.Close()

	conn, err := net.Dial("udp4", srv.LocalAddr().String())
	if err != nil {
		t.Fatalf("dial udp4: %v", err)
	}
	defer conn.Close()

	localAP := netip.MustParseAddrPort(conn.LocalAddr().String())
	remoteAP := netip.MustParseAddrPort(conn.RemoteAddr().String())

	lookup := NewDarwinProcessLookup(64)
	info, err := lookup.LookupByEndpoint("udp", localAP, remoteAP)
	if err != nil {
		t.Fatalf("LookupByEndpoint(udp, %s -> %s) failed: %v", localAP, remoteAP, err)
	}
	wantPID := int32(os.Getpid())
	if info.PID != wantPID {
		t.Fatalf("expected UDP PID %d, got %d", wantPID, info.PID)
	}
}

func TestDarwinSocketBinderSelfPIDAndInterface(t *testing.T) {
	binder, err := NewSocketBinder("")
	if err != nil {
		t.Fatalf("NewSocketBinder: %v", err)
	}
	defer binder.Close()

	if !binder.IsSelfPID(int32(os.Getpid())) {
		t.Fatal("expected IsSelfPID to return true for current process PID")
	}
	if binder.IsSelfPID(1) {
		t.Fatal("expected IsSelfPID to return false for PID 1")
	}

	ifName, ifIdx := binder.PrimaryInterface()
	t.Logf("detected primary physical interface: %q (index=%d)", ifName, ifIdx)
	if ifName != "" && isVirtualInterfaceName(ifName) {
		t.Fatalf("primary interface must not be a virtual interface, got %q", ifName)
	}
}

func TestExtractAppBundleName(t *testing.T) {
	got := ExtractAppBundleName("/Applications/Cursor.app/Contents/MacOS/Cursor")
	if got != "Cursor.app" {
		t.Fatalf("expected Cursor.app, got %q", got)
	}
	if got := ExtractAppBundleName("/usr/bin/git"); got != "" {
		t.Fatalf("expected empty bundle name for /usr/bin/git, got %q", got)
	}
}

type wrongPIDLookupStub struct{}

func (wrongPIDLookupStub) LookupByEndpoint(proto string, localAddr, remoteAddr netip.AddrPort) (*ProcessInfo, error) {
	return &ProcessInfo{PID: int32(os.Getpid()) + 99999, Name: "wrong"}, nil
}
func (wrongPIDLookupStub) LookupByPID(pid int32) (*ProcessInfo, error) {
	return &ProcessInfo{PID: pid, Name: "wrong"}, nil
}

// P1-4 regression test: VerifyProcessLookupABI succeeds against real loopback socket
// and rejects mismatched PIDs.
func TestVerifyProcessLookupABI(t *testing.T) {
	lookup := NewDarwinProcessLookup(64)
	if err := VerifyProcessLookupABI(lookup); err != nil {
		t.Fatalf("VerifyProcessLookupABI failed on real macOS loopback socket: %v", err)
	}
	if err := VerifyProcessLookupABI(wrongPIDLookupStub{}); err == nil {
		t.Fatal("expected VerifyProcessLookupABI to fail on mismatched PID")
	}
}

// P1-5 & P1-6 regression test: complete bypass CIDR set, masked prefixes,
// IPv6 rollback consistency, and crash-recovery dirty route state cleanup.
func TestDarwinTunBypassCIDRsStateRecoveryAndIPv6Rollback(t *testing.T) {
	// 1. Verify full bypass CIDR set + masked prefix normalization.
	pfxs := BuildBypassPrefixes(TunConfig{
		BypassRFC1918: true,
		BypassCIDRs:   []string{"192.168.1.55/24", "203.0.113.10/32", "2001:db8::42/128"},
	})
	gotSet := make(map[string]bool, len(pfxs))
	for _, p := range pfxs {
		gotSet[p.String()] = true
	}
	for _, required := range []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"100.64.0.0/10",
		"224.0.0.0/4",
		"fe80::/10",
		"fc00::/7",
		"ff00::/8",
		"192.168.1.0/24",
		"203.0.113.10/32",
		"2001:db8::42/128",
	} {
		if !gotSet[required] {
			t.Errorf("expected bypass prefix %q in BuildBypassPrefixes, got %v", required, gotSet)
		}
	}

	// 2. Dirty state file cleanup before ConfigureRoutes, persistence, and removal on CleanupRoutes.
	statePath := filepath.Join(t.TempDir(), "routes-state.json")
	stale := routeStateFile{
		Interface: "utun7",
		Routes: []installedRoute{
			{Family: "-inet", CIDR: "0.0.0.0/1"},
			{Family: "-inet", CIDR: "128.0.0.0/1"},
		},
	}
	staleBytes, _ := json.Marshal(stale)
	if err := os.WriteFile(statePath, staleBytes, 0600); err != nil {
		t.Fatalf("write stale state: %v", err)
	}

	var cmds []string
	dev := &DarwinTunDevice{
		fd:        -1,
		name:      "utun7",
		mtu:       1500,
		statePath: statePath,
		cmdRunner: func(name string, args ...string) error {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil
		},
	}

	cfg := TunConfig{
		InterfaceName: "utun7",
		MTU:           1500,
		IPv4CIDR:      "198.18.0.1/15",
		IPv6CIDR:      "fd00:198:18::1/64",
		AutoRoute:     true,
		BypassRFC1918: true,
		BypassCIDRs:   []string{"203.0.113.10/32"},
		PhysicalGW4:   "192.168.1.1",
		PhysicalGW6:   "fe80::1%en0",
		StatePath:     statePath,
	}
	if err := dev.ConfigureRoutes(cfg); err != nil {
		t.Fatalf("ConfigureRoutes failed: %v", err)
	}

	// First two commands must be cleanup of the stale routes from crash state file!
	if len(cmds) < 2 || !strings.Contains(cmds[0], "route -n delete -net 128.0.0.0/1") || !strings.Contains(cmds[1], "route -n delete -net 0.0.0.0/1") {
		t.Fatalf("expected stale crash routes to be deleted first, got cmds[:4]=%v", cmds[:min(4, len(cmds))])
	}
	// Verify masked IPv4CIDR (198.18.0.0/15, NOT 198.18.0.1/15) was passed to route add.
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "route -n add -net 198.18.0.0/15 -interface utun7") {
		t.Errorf("expected masked utun CIDR 198.18.0.0/15 in commands:\n%s", joined)
	}
	if !strings.Contains(joined, "route -n add -net 100.64.0.0/10 192.168.1.1") {
		t.Errorf("expected CGNAT bypass 100.64.0.0/10 in commands")
	}
	if !strings.Contains(joined, "route -n add -inet6 -net fe80::/10 fe80::1%en0") {
		t.Errorf("expected IPv6 link-local bypass fe80::/10 in commands")
	}
	if !strings.Contains(joined, "route -n add -net 203.0.113.10/32 192.168.1.1") {
		t.Errorf("expected upstream tunnel server bypass 203.0.113.10/32 in commands")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected state file %s to be persisted after ConfigureRoutes: %v", statePath, err)
	}

	// CleanupRoutes must remove routes and delete state file.
	if err := dev.CleanupRoutes(); err != nil {
		t.Fatalf("CleanupRoutes failed: %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected state file to be removed on CleanupRoutes, stat err=%v", err)
	}

	// 3. IPv6 split route failure must trigger full rollback and return error.
	var rbCmds []string
	devFailV6 := &DarwinTunDevice{
		fd:        -1,
		name:      "utun8",
		mtu:       1500,
		statePath: statePath,
		cmdRunner: func(name string, args ...string) error {
			line := name + " " + strings.Join(args, " ")
			rbCmds = append(rbCmds, line)
			if strings.Contains(line, "8000::/1") && strings.Contains(line, "add") {
				return errors.New("simulated ipv6 route failure")
			}
			return nil
		},
	}
	if err := devFailV6.ConfigureRoutes(cfg); err == nil {
		t.Fatal("expected ConfigureRoutes to fail when IPv6 split route add fails")
	}
	rbJoined := strings.Join(rbCmds, "\n")
	if !strings.Contains(rbJoined, "route -n delete -net 0.0.0.0/1") || !strings.Contains(rbJoined, "route -n delete -inet6 -net ::/1") {
		t.Fatalf("expected IPv6 failure to roll back previously installed routes, got:\n%s", rbJoined)
	}
}

// Emergency-restore regression test: the persisted route state must snapshot the
// pre-takeover default gateways (for the restore script) and be written atomically
// (no leftover .tmp files, complete JSON) so concurrent readers never see a
// truncated state file.
func TestDarwinTunRouteStateSnapshotsPrevGatewaysAtomically(t *testing.T) {
	stateDir := t.TempDir()
	statePath := filepath.Join(stateDir, "routes-state.json")

	dev := &DarwinTunDevice{
		fd:        -1,
		name:      "utun9",
		mtu:       1500,
		statePath: statePath,
		cmdRunner: func(name string, args ...string) error { return nil },
	}
	cfg := TunConfig{
		InterfaceName: "utun9",
		MTU:           1500,
		IPv4CIDR:      "198.18.0.1/15",
		AutoRoute:     true,
		BypassRFC1918: false,
		PhysicalGW4:   "192.168.1.1",
		PhysicalGW6:   "fe80::1%en0",
		StatePath:     statePath,
	}
	if err := dev.ConfigureRoutes(cfg); err != nil {
		t.Fatalf("ConfigureRoutes failed: %v", err)
	}

	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("expected persisted route state: %v", err)
	}
	var st routeStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("route state is not complete JSON: %v", err)
	}
	if st.PrevIPv4Gateway != "192.168.1.1" || st.PrevIPv6Gateway != "fe80::1%en0" {
		t.Fatalf("expected prev gateways snapshotted in state file, got %+v", st)
	}
	if st.Interface != "utun9" || len(st.Routes) == 0 {
		t.Fatalf("expected interface+routes in state file, got %+v", st)
	}
	if leftovers, _ := filepath.Glob(filepath.Join(stateDir, ".flowgate-routes-*.tmp")); len(leftovers) > 0 {
		t.Fatalf("atomic write left temp files behind: %v", leftovers)
	}
}
