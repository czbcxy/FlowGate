//go:build windows

package platform

import (
	"bytes"
	"errors"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// --- fake Wintun backend & iphlpapi ops for unprivileged Windows CI tests ----

type fakeWintunBackend struct {
	mu              sync.Mutex
	staleOpenHandle uintptr
	closedAdapters  []uintptr
	createdNames    []string
	endedSessions   []uintptr
	luid            uint64
	readEvent       windows.Handle
	rxQueue         [][]byte
	txPackets       [][]byte
	createErr       error
}

func newFakeWintunBackend(t *testing.T) *fakeWintunBackend {
	t.Helper()
	ev, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		t.Fatalf("CreateEvent(fake readEvent): %v", err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(ev) })
	return &fakeWintunBackend{
		luid:      0x0006000001000001,
		readEvent: ev,
	}
}

func (f *fakeWintunBackend) enqueueRx(pkt []byte) {
	f.mu.Lock()
	cp := append([]byte(nil), pkt...)
	f.rxQueue = append(f.rxQueue, cp)
	f.mu.Unlock()
	_ = windows.SetEvent(f.readEvent)
}

func (f *fakeWintunBackend) OpenAdapter(_ string) (uintptr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.staleOpenHandle != 0 {
		h := f.staleOpenHandle
		f.staleOpenHandle = 0
		return h, nil
	}
	return 0, windows.ERROR_FILE_NOT_FOUND
}

func (f *fakeWintunBackend) CreateAdapter(name, _ string, _ *windows.GUID) (uintptr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return 0, f.createErr
	}
	f.createdNames = append(f.createdNames, name)
	return 0x1001, nil
}

func (f *fakeWintunBackend) CloseAdapter(adapter uintptr) {
	f.mu.Lock()
	f.closedAdapters = append(f.closedAdapters, adapter)
	f.mu.Unlock()
}

func (f *fakeWintunBackend) DeleteDriver() error { return nil }

func (f *fakeWintunBackend) GetAdapterLUID(_ uintptr) (uint64, error) {
	return f.luid, nil
}

func (f *fakeWintunBackend) StartSession(_ uintptr, _ uint32) (uintptr, error) {
	return 0x2002, nil
}

func (f *fakeWintunBackend) EndSession(session uintptr) {
	f.mu.Lock()
	f.endedSessions = append(f.endedSessions, session)
	f.mu.Unlock()
}

func (f *fakeWintunBackend) GetReadWaitEvent(_ uintptr) windows.Handle {
	return f.readEvent
}

func (f *fakeWintunBackend) ReceivePacket(_ uintptr) ([]byte, uintptr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rxQueue) == 0 {
		return nil, 0, windows.ERROR_NO_MORE_ITEMS
	}
	pkt := f.rxQueue[0]
	f.rxQueue = f.rxQueue[1:]
	return pkt, 0x3003, nil
}

func (f *fakeWintunBackend) ReleaseReceivePacket(_ uintptr, _ uintptr) {}

func (f *fakeWintunBackend) AllocateSendPacket(_ uintptr, packetSize uint32) ([]byte, uintptr, error) {
	buf := make([]byte, packetSize)
	f.mu.Lock()
	f.txPackets = append(f.txPackets, buf)
	f.mu.Unlock()
	return buf, uintptr(len(f.txPackets)), nil
}

func (f *fakeWintunBackend) SendPacket(_ uintptr, _ uintptr) {}

type fakeWindowsRouteOps struct {
	mu             sync.Mutex
	unicastAdded   []netip.Prefix
	mtuConfigured  []uint32
	createdRoutes  []windowsInstalledRoute
	deletedRoutes  []windowsInstalledRoute
	phys4          physicalGateway
	phys6          physicalGateway
	failCreateCIDR string
}

func (f *fakeWindowsRouteOps) AddUnicastAddress(_ uint64, pfx netip.Prefix) error {
	f.mu.Lock()
	f.unicastAdded = append(f.unicastAdded, pfx)
	f.mu.Unlock()
	return nil
}

func (f *fakeWindowsRouteOps) ConfigureInterfaceMTUAndMetric(_ uint64, _ uint16, mtu uint32, _ uint32) error {
	f.mu.Lock()
	f.mtuConfigured = append(f.mtuConfigured, mtu)
	f.mu.Unlock()
	return nil
}

func (f *fakeWindowsRouteOps) CreateRoute(r windowsInstalledRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failCreateCIDR != "" && r.CIDR == f.failCreateCIDR {
		return errors.New("simulated CreateIpForwardEntry2 failure")
	}
	f.createdRoutes = append(f.createdRoutes, r)
	return nil
}

func (f *fakeWindowsRouteOps) DeleteRoute(r windowsInstalledRoute) error {
	f.mu.Lock()
	f.deletedRoutes = append(f.deletedRoutes, r)
	f.mu.Unlock()
	return nil
}

func (f *fakeWindowsRouteOps) DetectPhysicalGateways(_ string) (physicalGateway, physicalGateway) {
	return f.phys4, f.phys6
}

func (f *fakeWindowsRouteOps) LuidToIfIndex(_ uint64) (uint32, error) {
	return 42, nil
}

// --- pure helper & struct layout tests ---------------------------------------

func TestRawSockaddrInetUnionSize(t *testing.T) {
	if sz := unsafe.Sizeof(windows.RawSockaddrInet{}); sz != 28 {
		t.Fatalf("unexpected RawSockaddrInet size: got %d, want 28", sz)
	}
	if sz := unsafe.Sizeof(windows.RawSockaddrInet6{}); sz != 28 {
		t.Fatalf("unexpected RawSockaddrInet6 size: got %d, want 28", sz)
	}
}

func TestNormalizeWindowsAdapterName(t *testing.T) {
	got, err := normalizeWindowsAdapterName("")
	if err != nil || got != "FlowGate" {
		t.Fatalf("empty name -> (%q, %v), want (FlowGate, nil)", got, err)
	}
	got, err = normalizeWindowsAdapterName("FlowGate-TUN")
	if err != nil || got != "FlowGate-TUN" {
		t.Fatalf("valid name -> (%q, %v)", got, err)
	}
	for _, bad := range []string{`bad\name`, "bad/name", "bad\x00name", strings.Repeat("a", 128)} {
		if _, err := normalizeWindowsAdapterName(bad); err == nil {
			t.Errorf("expected error for invalid adapter name %q", bad)
		}
	}
}

func TestResolveWintunDLLPathAndMissingError(t *testing.T) {
	// 1. Sibling of executable takes priority when present.
	p, searched := resolveWintunDLLPath(`C:\Program Files\FlowGate\flowgated.exe`, "", func(cand string) bool {
		return strings.EqualFold(cand, `C:\Program Files\FlowGate\wintun.dll`)
	})
	if !strings.EqualFold(p, `C:\Program Files\FlowGate\wintun.dll`) {
		t.Fatalf("got %q (searched=%v), want sibling wintun.dll", p, searched)
	}

	// 2. Explicit env override takes priority over executable sibling.
	p, _ = resolveWintunDLLPath(`C:\Program Files\FlowGate\flowgated.exe`, `D:\custom\wintun.dll`, nil)
	if p != `D:\custom\wintun.dll` {
		t.Fatalf("env override ignored: got %q", p)
	}

	// 3. Missing DLL produces an actionable error mentioning wintun.dll.
	missingPath := filepath.Join(t.TempDir(), "does-not-exist-wintun.dll")
	if err := verifyWintunDLLExports(missingPath); err == nil || !strings.Contains(err.Error(), "wintun.dll") {
		t.Fatalf("expected clear missing wintun.dll error, got: %v", err)
	}
}

func TestDefaultWindowsRouteStatePath(t *testing.T) {
	p := defaultWindowsRouteStatePath(`C:\ProgramData`, `C:\Temp`, func(string) bool { return true })
	if p != filepath.Join(`C:\ProgramData`, "FlowGate", "flowgate-routes.json") {
		t.Fatalf("writable ProgramData path = %q", p)
	}
	fallback := defaultWindowsRouteStatePath(`C:\ProgramData`, `C:\Temp`, func(string) bool { return false })
	if fallback != filepath.Join(`C:\Temp`, "flowgate-routes.json") {
		t.Fatalf("fallback temp path = %q", fallback)
	}
}

func TestComputeWindowsSplitRoutesAndBypassFiltering(t *testing.T) {
	splits, err := computeWindowsSplitRoutes("198.18.0.1/15", "fd00::1/64")
	if err != nil {
		t.Fatalf("computeWindowsSplitRoutes: %v", err)
	}
	if len(splits) != 4 {
		t.Fatalf("expected 4 split prefixes (v4+v6), got %v", splits)
	}
	if _, err := computeWindowsSplitRoutes("not-a-cidr", ""); err == nil {
		t.Fatal("expected error for invalid IPv4 CIDR")
	}

	phys4 := physicalGateway{nextHop: netip.MustParseAddr("192.168.1.1"), luid: 1001, ifIndex: 12}
	phys6 := physicalGateway{nextHop: netip.MustParseAddr("fe80::1"), luid: 1001, ifIndex: 112}
	bypass := buildWindowsBypassRoutes(TunConfig{
		BypassRFC1918: true,
		BypassCIDRs:   []string{"203.0.113.10/32", "127.0.0.0/8", "10.0.0.0/8"},
	}, phys4, phys6)

	foundTunnelIP := false
	for _, r := range bypass {
		if r.CIDR == "127.0.0.0/8" {
			t.Fatal("loopback CIDR must be filtered out of physical bypass routes")
		}
		if r.CIDR == "203.0.113.10/32" && r.NextHop == "192.168.1.1" && r.InterfaceLUID == 1001 {
			foundTunnelIP = true
		}
	}
	if !foundTunnelIP {
		t.Fatalf("expected tunnel server IP bypass route in %+v", bypass)
	}
}

func TestSelectPhysicalGatewaysIgnoresWintunAndSplitRoutes(t *testing.T) {
	physEth := adapterWithMetric(12, 112, 1001, "Ethernet", "Intel I211", 6, 25, 25, true, true)
	wintun := adapterWithMetric(20, 120, 2002, "FlowGate", "Wintun Userspace Tunnel", 131, 1, 1, true, true)

	routes := []windowsRoute{
		{family: uint16(windows.AF_INET), ifIndex: 20, luid: 2002, prefixLength: 1, metric: 0, nextHop: netip.MustParseAddr("0.0.0.0")},
		{family: uint16(windows.AF_INET), ifIndex: 12, luid: 1001, prefixLength: 0, metric: 10, nextHop: netip.MustParseAddr("192.168.1.1")},
		{family: uint16(windows.AF_INET6), ifIndex: 112, luid: 1001, prefixLength: 0, metric: 10, nextHop: netip.MustParseAddr("fe80::1")},
	}
	gw4, gw6 := selectPhysicalGateways(routes, []windowsAdapter{wintun, physEth}, "")
	if gw4.nextHop != netip.MustParseAddr("192.168.1.1") || gw4.luid != 1001 {
		t.Fatalf("unexpected gw4: %+v", gw4)
	}
	if gw6.nextHop != netip.MustParseAddr("fe80::1") || gw6.luid != 1001 {
		t.Fatalf("unexpected gw6: %+v", gw6)
	}
}

func TestBuildMibForwardRow2AndUnicastRow(t *testing.T) {
	uRow, err := buildMibUnicastRow(0x1234, netip.MustParsePrefix("198.18.0.1/15"))
	if err != nil {
		t.Fatalf("buildMibUnicastRow: %v", err)
	}
	if uRow.InterfaceLuid != 0x1234 || uRow.OnLinkPrefixLength != 15 || uRow.DadState != ipDadStatePreferred {
		t.Fatalf("unexpected unicast row: %+v", uRow)
	}
	v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&uRow.Address))
	if v4.Family != windows.AF_INET || v4.Addr != [4]byte{198, 18, 0, 1} {
		t.Fatalf("unexpected unicast v4 addr: %+v", v4)
	}

	fRow, err := buildMibForwardRow2(windowsInstalledRoute{
		Family:        "ipv4",
		CIDR:          "128.0.0.0/1",
		NextHop:       "0.0.0.0",
		InterfaceLUID: 0x1234,
		Metric:        0,
	})
	if err != nil {
		t.Fatalf("buildMibForwardRow2: %v", err)
	}
	if fRow.DestinationPrefix.PrefixLength != 1 || fRow.InterfaceLuid != 0x1234 {
		t.Fatalf("unexpected forward row: %+v", fRow)
	}
	gotDst, ok := rawSockaddrInetToAddr(&fRow.DestinationPrefix.Prefix)
	if !ok || gotDst != netip.MustParseAddr("128.0.0.0") {
		t.Fatalf("round-trip destination addr = (%v, %v), want 128.0.0.0", gotDst, ok)
	}
}

// --- WindowsTunDevice lifecycle, stale cleanup, deadlock-free Close & routing -

func TestWindowsTunDeviceStaleCleanupReadWriteDeadlockFreeClose(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "flowgate-routes.json")
	staleState := windowsRouteStateFile{
		Interface:   "FlowGate",
		AdapterLUID: 0x9999,
		Routes: []windowsInstalledRoute{
			{Family: "ipv4", CIDR: "0.0.0.0/1", NextHop: "0.0.0.0", InterfaceLUID: 0x9999},
			{Family: "ipv4", CIDR: "128.0.0.0/1", NextHop: "0.0.0.0", InterfaceLUID: 0x9999},
		},
	}
	if err := saveWindowsRouteState(statePath, staleState); err != nil {
		t.Fatalf("save stale route state: %v", err)
	}

	backend := newFakeWintunBackend(t)
	backend.staleOpenHandle = 0xDEAD // simulate leaked adapter from previous crash
	routeOps := &fakeWindowsRouteOps{
		phys4: physicalGateway{nextHop: netip.MustParseAddr("192.168.1.1"), luid: 1001, ifIndex: 12},
	}

	dev, err := openWindowsTunWithDeps(TunConfig{
		MTU:       1420,
		StatePath: statePath,
	}, backend, routeOps, waitForWindowsEvents)
	if err != nil {
		t.Fatalf("openWindowsTunWithDeps: %v", err)
	}
	if dev.Name() != "FlowGate" || dev.MTU() != 1420 {
		t.Fatalf("unexpected device identity: name=%q mtu=%d", dev.Name(), dev.MTU())
	}

	// Verify leaked adapter was closed and stale routes were deleted on OpenTun.
	if len(backend.closedAdapters) != 1 || backend.closedAdapters[0] != 0xDEAD {
		t.Fatalf("expected stale adapter 0xDEAD to be closed on startup, got %v", backend.closedAdapters)
	}
	if len(routeOps.deletedRoutes) != 2 {
		t.Fatalf("expected 2 stale routes deleted on startup, got %d", len(routeOps.deletedRoutes))
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected stale route state file to be removed on startup, stat err=%v", err)
	}

	// ConfigureRoutes installs unicast IP, MTU, bypass routes, and split routes + persists state.
	if err := dev.ConfigureRoutes(TunConfig{
		MTU:           1420,
		IPv4CIDR:      "198.18.0.1/15",
		AutoRoute:     true,
		BypassRFC1918: true,
		BypassCIDRs:   []string{"203.0.113.5/32"},
		StatePath:     statePath,
	}); err != nil {
		t.Fatalf("ConfigureRoutes: %v", err)
	}
	persisted, err := loadWindowsRouteState(statePath)
	if err != nil {
		t.Fatalf("loadWindowsRouteState: %v", err)
	}
	if persisted.Interface != "FlowGate" || len(persisted.Routes) < 3 {
		t.Fatalf("unexpected persisted route state: %+v", persisted)
	}

	// Verify WritePacket passes raw IPv4 packets through untouched.
	sampleV4 := []byte{0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 198, 18, 0, 1, 1, 1, 1, 1}
	wn, err := dev.WritePacket(sampleV4)
	if err != nil || wn != len(sampleV4) {
		t.Fatalf("WritePacket = (%d, %v)", wn, err)
	}

	// Verify ReadPacket wakes up from WaitForMultipleObjects when packet arrives.
	readDone := make(chan int, 1)
	go func() {
		buf := make([]byte, 2048)
		n, rerr := dev.ReadPacket(buf)
		if rerr != nil {
			readDone <- -1
			return
		}
		readDone <- n
	}()
	time.Sleep(30 * time.Millisecond)
	backend.enqueueRx(sampleV4)
	select {
	case gotN := <-readDone:
		if gotN != len(sampleV4) {
			t.Fatalf("ReadPacket got %d bytes, want %d", gotN, len(sampleV4))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadPacket did not wake on Wintun readWaitEvent")
	}

	// Verify Close() immediately unblocks a ReadPacket waiting on empty ring (zero deadlock!).
	blockedErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_, rerr := dev.ReadPacket(buf)
		blockedErrCh <- rerr
	}()
	time.Sleep(30 * time.Millisecond)

	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case rerr := <-blockedErrCh:
		if !errors.Is(rerr, ErrTunClosed) {
			t.Fatalf("blocked ReadPacket after Close returned %v, want ErrTunClosed", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: ReadPacket did not unblock when Close() signaled closeEvent")
	}

	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected route state file removed on Close, stat err=%v", err)
	}
	if len(backend.endedSessions) != 1 {
		t.Fatalf("expected WintunEndSession called once, got %d", len(backend.endedSessions))
	}
}

func TestWindowsTunDeviceConfigureRoutesRollsBackOnSplitError(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "rollback-routes.json")
	backend := newFakeWintunBackend(t)
	routeOps := &fakeWindowsRouteOps{
		phys4:          physicalGateway{nextHop: netip.MustParseAddr("192.168.1.1"), luid: 1001, ifIndex: 12},
		failCreateCIDR: "128.0.0.0/1",
	}

	dev, err := openWindowsTunWithDeps(TunConfig{MTU: 1500, StatePath: statePath}, backend, routeOps, waitForWindowsEvents)
	if err != nil {
		t.Fatalf("openWindowsTunWithDeps: %v", err)
	}
	defer dev.Close()

	err = dev.ConfigureRoutes(TunConfig{
		MTU:           1500,
		IPv4CIDR:      "198.18.0.1/15",
		AutoRoute:     true,
		BypassRFC1918: true,
		StatePath:     statePath,
	})
	if err == nil {
		t.Fatal("expected ConfigureRoutes to fail when 128.0.0.0/1 fails")
	}
	// Every previously created route (bypass + 0.0.0.0/1) must be rolled back!
	if len(routeOps.deletedRoutes) != len(routeOps.createdRoutes) {
		t.Fatalf("rollback mismatch: created %d routes, deleted %d routes", len(routeOps.createdRoutes), len(routeOps.deletedRoutes))
	}
}

func TestWindowsTunDeviceBypassFailureLogsWarningAndAbortsOnCriticalTunnelHost(t *testing.T) {
	// 1. Non-critical RFC1918 bypass route failure must log a clear warning with
	//    CIDR and error reason rather than silently discarding it, while allowing
	//    remaining routes to complete.
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(origOut) })

	statePath1 := filepath.Join(t.TempDir(), "rfc1918-warn.json")
	backend1 := newFakeWintunBackend(t)
	ops1 := &fakeWindowsRouteOps{
		phys4:          physicalGateway{nextHop: netip.MustParseAddr("192.168.1.1"), luid: 1001, ifIndex: 12},
		failCreateCIDR: "10.0.0.0/8",
	}
	dev1, err := openWindowsTunWithDeps(TunConfig{MTU: 1500, StatePath: statePath1}, backend1, ops1, waitForWindowsEvents)
	if err != nil {
		t.Fatalf("openWindowsTunWithDeps(1): %v", err)
	}
	defer dev1.Close()

	if err := dev1.ConfigureRoutes(TunConfig{
		MTU:           1500,
		IPv4CIDR:      "198.18.0.1/15",
		AutoRoute:     true,
		BypassRFC1918: true,
		BypassCIDRs:   []string{"203.0.113.10/32"},
		StatePath:     statePath1,
	}); err != nil {
		t.Fatalf("ConfigureRoutes should succeed when only RFC1918 bypass fails: %v", err)
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "10.0.0.0/8") || !strings.Contains(logged, "simulated CreateIpForwardEntry2 failure") {
		t.Fatalf("expected warning log containing failed bypass CIDR and reason, got: %q", logged)
	}

	// 2. Critical tunnel server /32 bypass route failure must log an error, roll
	//    back previously installed bypass routes, and abort BEFORE installing
	//    split-mask hijack routes (preventing TUN routing self-loop!).
	logBuf.Reset()
	statePath2 := filepath.Join(t.TempDir(), "critical-bypass.json")
	backend2 := newFakeWintunBackend(t)
	ops2 := &fakeWindowsRouteOps{
		phys4:          physicalGateway{nextHop: netip.MustParseAddr("192.168.1.1"), luid: 1001, ifIndex: 12},
		failCreateCIDR: "203.0.113.10/32",
	}
	dev2, err := openWindowsTunWithDeps(TunConfig{MTU: 1500, StatePath: statePath2}, backend2, ops2, waitForWindowsEvents)
	if err != nil {
		t.Fatalf("openWindowsTunWithDeps(2): %v", err)
	}
	defer dev2.Close()

	err = dev2.ConfigureRoutes(TunConfig{
		MTU:           1500,
		IPv4CIDR:      "198.18.0.1/15",
		AutoRoute:     true,
		BypassRFC1918: true,
		BypassCIDRs:   []string{"203.0.113.10/32"},
		StatePath:     statePath2,
	})
	if err == nil || !strings.Contains(err.Error(), "203.0.113.10/32") {
		t.Fatalf("expected ConfigureRoutes to fail on critical /32 tunnel bypass error, got: %v", err)
	}
	for _, r := range ops2.createdRoutes {
		if r.CIDR == "0.0.0.0/1" || r.CIDR == "128.0.0.0/1" {
			t.Fatalf("split-mask route %s must NOT be installed when critical /32 bypass failed", r.CIDR)
		}
	}
	if len(ops2.deletedRoutes) != len(ops2.createdRoutes) {
		t.Fatalf("critical bypass rollback mismatch: created=%d deleted=%d", len(ops2.createdRoutes), len(ops2.deletedRoutes))
	}
	logged2 := logBuf.String()
	if !strings.Contains(logged2, "203.0.113.10/32") || !strings.Contains(logged2, "self-loop") {
		t.Fatalf("expected error log mentioning critical CIDR and self-loop prevention, got: %q", logged2)
	}
}

// TestRealWintunDLLExportsWhenProvided verifies that the official signed
// wintun.dll downloaded by Windows CI exposes all 12 required wintun.h symbols.
func TestRealWintunDLLExportsWhenProvided(t *testing.T) {
	dllPath := strings.TrimSpace(os.Getenv("FLOWGATE_TEST_WINTUN_DLL"))
	if dllPath == "" {
		t.Skip("set FLOWGATE_TEST_WINTUN_DLL to verify official signed wintun.dll exports")
	}
	if err := verifyWintunDLLExports(dllPath); err != nil {
		t.Fatalf("verifyWintunDLLExports(%q) failed: %v", dllPath, err)
	}
	t.Logf("verified all 12 official wintun.h exports in %s", dllPath)
}
