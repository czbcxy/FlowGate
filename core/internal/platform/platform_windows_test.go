//go:build windows

// Windows M2 unit tests: connection-table parsing, 3-pass endpoint matching,
// single-snapshot ancestor walk (incl. cycle/depth guards and PPL degradation),
// (pid, starttime) LRU, and primary-adapter selection. All syscall surfaces
// are behind injectable seams so these run offline on Windows CI.
package platform

import (
	"encoding/binary"
	"errors"
	"math/bits"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// --- helpers to fabricate raw iphlpapi table bytes ----------------------------

// nport converts a host-order port to the DWORD layout the tables carry
// (port in network byte order).
func nport(p uint16) uint32 { return uint32(bits.ReverseBytes16(p)) }

// naddr4 converts dotted-quad bytes to the DWORD layout the tables carry
// (IPv4 address in network byte order).
func naddr4(b [4]byte) uint32 { return binary.LittleEndian.Uint32(b[:]) }

func tcp4TableBuf(rows []mibTcpRowOwnerPID) []byte {
	buf := make([]byte, 4+len(rows)*int(unsafe.Sizeof(mibTcpRowOwnerPID{})))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(rows)))
	for i, r := range rows {
		dst := buf[4+i*int(unsafe.Sizeof(r)):]
		binary.LittleEndian.PutUint32(dst[0:4], r.state)
		binary.LittleEndian.PutUint32(dst[4:8], r.localAddr)
		binary.LittleEndian.PutUint32(dst[8:12], r.localPort)
		binary.LittleEndian.PutUint32(dst[12:16], r.remoteAddr)
		binary.LittleEndian.PutUint32(dst[16:20], r.remotePort)
		binary.LittleEndian.PutUint32(dst[20:24], r.owningPID)
	}
	return buf
}

func udp6TableBuf(rows []mibUdp6RowOwnerPID) []byte {
	need := int(unsafe.Sizeof(mibUdp6RowOwnerPID{}))
	buf := make([]byte, 4+len(rows)*need)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(rows)))
	for i, r := range rows {
		dst := buf[4+i*need:]
		copy(dst[0:16], r.localAddr[:])
		binary.LittleEndian.PutUint32(dst[16:20], r.localScopeID)
		binary.LittleEndian.PutUint32(dst[20:24], r.localPort)
		binary.LittleEndian.PutUint32(dst[24:28], r.owningPID)
	}
	return buf
}

func ap4(b0, b1, b2, b3 byte, port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{b0, b1, b2, b3}), port)
}

// --- table parsing -----------------------------------------------------------

func TestParseOwnerPIDTableTCPv4ByteOrder(t *testing.T) {
	rows := []mibTcpRowOwnerPID{
		{
			state:      5, // ESTABLISHED
			localAddr:  naddr4([4]byte{127, 0, 0, 1}),
			localPort:  nport(55000),
			remoteAddr: naddr4([4]byte{127, 0, 0, 1}),
			remotePort: nport(8080),
			owningPID:  4321,
		},
	}
	entries := parseOwnerPIDTable("tcp", winAFInet, tcp4TableBuf(rows))
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(entries))
	}
	e := entries[0]
	if e.localPort != 55000 || e.remotePort != 8080 {
		t.Fatalf("port byte order wrong: %d -> %d", e.localPort, e.remotePort)
	}
	if !e.localIP.Is4() || e.localIP.String() != "127.0.0.1" {
		t.Fatalf("addr byte order wrong: %s", e.localIP)
	}
	if e.pid != 4321 {
		t.Fatalf("pid wrong: %d", e.pid)
	}
}

func TestParseOwnerPIDTableUDPv6(t *testing.T) {
	var loopback [16]byte
	loopback[15] = 1 // ::1
	rows := []mibUdp6RowOwnerPID{
		{localAddr: loopback, localPort: nport(5353), owningPID: 77},
		{localAddr: loopback, localPort: nport(9), owningPID: 0}, // skipped
	}
	entries := parseOwnerPIDTable("udp", winAFInet6, udp6TableBuf(rows))
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry (pid=0 dropped), got %d", len(entries))
	}
	if entries[0].localPort != 5353 || entries[0].pid != 77 {
		t.Fatalf("bad entry: %+v", entries[0])
	}
	if entries[0].localIP != netip.IPv6Loopback() {
		t.Fatalf("v6 local ip wrong: %s", entries[0].localIP)
	}
}

func TestParseOwnerPIDTableTruncated(t *testing.T) {
	// count says 3 rows but buffer carries 1: parser must bound, not panic.
	rows := []mibTcpRowOwnerPID{{owningPID: 1, localPort: nport(1)}}
	buf := tcp4TableBuf(rows)
	binary.LittleEndian.PutUint32(buf[0:4], 3)
	entries := parseOwnerPIDTable("tcp", winAFInet, buf)
	if len(entries) != 1 {
		t.Fatalf("expected bounded 1 entry, got %d", len(entries))
	}
	if got := parseOwnerPIDTable("tcp", winAFInet, []byte{1, 2}); got != nil {
		t.Fatalf("short buffer should yield nil, got %v", got)
	}
}

// --- 3-pass matching -----------------------------------------------------------

func snapWith(entries ...connEntry) *connSnapshot {
	s := &connSnapshot{fetchedAt: time.Now(), byPort: map[uint16][]connEntry{}}
	for _, e := range entries {
		s.byPort[e.localPort] = append(s.byPort[e.localPort], e)
	}
	return s
}

func TestMatchConnEntryThreePasses(t *testing.T) {
	snap := snapWith(
		connEntry{localPort: 7890, remotePort: 443, localIP: netip.MustParseAddr("192.0.2.1"), remoteIP: netip.MustParseAddr("192.0.2.2"), pid: 11},
		connEntry{localPort: 7890, remotePort: 0, localIP: netip.MustParseAddr("10.0.0.5"), pid: 22},
		connEntry{localPort: 7890, localIP: netip.Addr{}, pid: 33}, // wildcard bound
	)
	// Pass 1: exact 4-tuple wins.
	if pid, ok := matchConnEntry(snap, ap4(192, 0, 2, 1, 7890), ap4(192, 0, 2, 2, 443)); !ok || pid != 11 {
		t.Fatalf("pass1: got pid=%d ok=%v", pid, ok)
	}
	// Pass 2: local IP+port when remote doesn't match.
	if pid, ok := matchConnEntry(snap, ap4(10, 0, 0, 5, 7890), netip.AddrPort{}); !ok || pid != 22 {
		t.Fatalf("pass2: got pid=%d ok=%v", pid, ok)
	}
	// Pass 3: unspecified-bound socket matched by port only.
	if pid, ok := matchConnEntry(snap, ap4(203, 0, 113, 9, 7890), netip.AddrPort{}); !ok || pid != 33 {
		t.Fatalf("pass3: got pid=%d ok=%v", pid, ok)
	}
	// Miss.
	if _, ok := matchConnEntry(snap, ap4(127, 0, 0, 1, 65000), netip.AddrPort{}); ok {
		t.Fatal("expected miss for unknown port")
	}
}

func TestLookupByEndpointMissForcesOneRefresh(t *testing.T) {
	l := NewWindowsProcessLookup(8)
	calls := 0
	l.fetchConns = func(proto string) ([]connEntry, error) {
		calls++
		return nil, nil // always empty
	}
	l.processSnapshot = func() (map[uint32]toolhelpEntry, error) { return nil, nil }
	l.queryDetail = func(pid uint32) (string, uint64, uint64, bool) { return "", 0, 0, false }

	_, err := l.LookupByEndpoint("tcp", ap4(127, 0, 0, 1, 12345), ap4(127, 0, 0, 1, 80))
	if !errors.Is(err, ErrProcessNotFound) {
		t.Fatalf("expected ErrProcessNotFound, got %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected initial fetch + one forced refresh, got %d fetches", calls)
	}
	// Within the TTL window a second lookup should not refetch the (failed) match...
	// but a match miss always forces one refresh; fetches are still singleflight-cached.
}

// --- LookupByPID + ancestor walk ----------------------------------------------

func newTestLookup(detail map[uint32]struct {
	path           string
	sec, usec      uint64
	ok             bool
}, procs map[uint32]toolhelpEntry) *WindowsProcessLookup {
	l := NewWindowsProcessLookup(8)
	l.queryDetail = func(pid uint32) (string, uint64, uint64, bool) {
		if d, ok := detail[pid]; ok {
			return d.path, d.sec, d.usec, d.ok
		}
		return "", 0, 0, false
	}
	l.processSnapshot = func() (map[uint32]toolhelpEntry, error) { return procs, nil }
	return l
}

func TestLookupByPIDAndAncestorChain(t *testing.T) {
	l := newTestLookup(
		map[uint32]struct {
			path           string
			sec, usec      uint64
			ok             bool
		}{
			100: {path: `C:\Apps\foo.exe`, sec: 1700000000, usec: 42, ok: true},
			90:  {path: `C:\Windows\explorer.exe`, sec: 1699999999, ok: true},
			// pid 80: no OpenProcess detail (PPL) — Toolhelp exe name only.
		},
		map[uint32]toolhelpEntry{
			100: {ppid: 90, exe: "foo.exe"},
			90:  {ppid: 80, exe: "explorer.exe"},
			80:  {ppid: 4, exe: "services.exe"},
			4:   {ppid: 0, exe: "System"},
		},
	)
	info, err := l.LookupByPID(100)
	if err != nil {
		t.Fatalf("LookupByPID: %v", err)
	}
	if info.PID != 100 || info.PPID != 90 || info.Name != "foo.exe" || info.Path != `C:\Apps\foo.exe` {
		t.Fatalf("bad info: %+v", info)
	}
	if info.StartTimeSec != 1700000000 || info.StartTimeUsec != 42 {
		t.Fatalf("start time wrong: %+v", info)
	}
	if len(info.Ancestors) != 3 {
		t.Fatalf("expected 3 ancestors (explorer, services, System), got %v", info.Ancestors)
	}
	if info.Ancestors[0].PID != 90 || info.Ancestors[1].PID != 80 || info.Ancestors[2].PID != 4 {
		t.Fatalf("ancestor order wrong: %+v", info.Ancestors)
	}
	// PPL ancestor (pid 80) degrades to Toolhelp exe name with empty path.
	if info.Ancestors[1].Name != "services.exe" || info.Ancestors[1].Path != "" {
		t.Fatalf("PPL degradation wrong: %+v", info.Ancestors[1])
	}
}

func TestAncestorWalkCycleGuard(t *testing.T) {
	l := newTestLookup(nil, map[uint32]toolhelpEntry{
		50: {ppid: 51, exe: "a.exe"},
		51: {ppid: 50, exe: "b.exe"}, // cycle 50<->51
	})
	info, err := l.LookupByPID(50)
	if err != nil {
		t.Fatalf("LookupByPID: %v", err)
	}
	if len(info.Ancestors) > maxAncestorDepth {
		t.Fatalf("cycle produced %d ancestors", len(info.Ancestors))
	}
}

func TestLookupByPIDNotFound(t *testing.T) {
	l := newTestLookup(nil, map[uint32]toolhelpEntry{})
	if _, err := l.LookupByPID(9999); !errors.Is(err, ErrProcessNotFound) {
		t.Fatalf("expected ErrProcessNotFound, got %v", err)
	}
	if _, err := l.LookupByPID(0); !errors.Is(err, ErrProcessNotFound) {
		t.Fatalf("expected ErrProcessNotFound for pid 0, got %v", err)
	}
}

func TestLookupByPIDPPLFallbackAndLRU(t *testing.T) {
	l := newTestLookup(
		map[uint32]struct {
			path           string
			sec, usec      uint64
			ok             bool
		}{
			200: {path: `C:\PPL\av.exe`, sec: 1, ok: true},
		},
		map[uint32]toolhelpEntry{
			201: {ppid: 4, exe: "pplsvc.exe"}, // detail absent -> degraded
			200: {ppid: 4, exe: "av.exe"},
			4:   {ppid: 0, exe: "System"},
		},
	)
	// Degraded path: in snapshot, no OpenProcess -> exe name, not found error avoided.
	info, err := l.LookupByPID(201)
	if err != nil {
		t.Fatalf("degraded lookup failed: %v", err)
	}
	if info.Name != "pplsvc.exe" || info.Path != "" {
		t.Fatalf("degraded info wrong: %+v", info)
	}
	// Normal path twice: second hit must come from LRU (same start time key).
	i1, err := l.LookupByPID(200)
	if err != nil {
		t.Fatal(err)
	}
	i2, err := l.LookupByPID(200)
	if err != nil {
		t.Fatal(err)
	}
	if i1.Name != i2.Name || i2.Name != "av.exe" {
		t.Fatalf("LRU consistency: %+v vs %+v", i1, i2)
	}
}

// --- filetime -----------------------------------------------------------------

func filetimeForTicks(t uint64) windows.Filetime {
	return windows.Filetime{HighDateTime: uint32(t >> 32), LowDateTime: uint32(t)}
}

func TestFiletimeToUnix(t *testing.T) {
	// 1970-01-01T00:00:01Z = 11644473601 * 1e7 100ns ticks.
	ft := filetimeForTicks(11644473601 * 10_000_000)
	sec, usec := filetimeToUnix(&ft)
	if sec != 1 || usec != 0 {
		t.Fatalf("expected (1,0), got (%d,%d)", sec, usec)
	}
	// Pre-epoch clamps to zero.
	ft = filetimeForTicks(100)
	sec, usec = filetimeToUnix(&ft)
	if sec != 0 || usec != 0 {
		t.Fatalf("pre-epoch should clamp, got (%d,%d)", sec, usec)
	}
}

// --- primary adapter selection & IPv4/IPv6 binder ----------------------------

type fakeRawConn struct {
	fd uintptr
}

func (f fakeRawConn) Control(fn func(fd uintptr)) error {
	fn(f.fd)
	return nil
}

func (f fakeRawConn) Read(func(fd uintptr) bool) error  { return nil }
func (f fakeRawConn) Write(func(fd uintptr) bool) error { return nil }

func adapterWithMetric(idx4, idx6 uint32, luid uint64, name, desc string, ifType, m4, m6 uint32, up, unicast bool) windowsAdapter {
	return windowsAdapter{
		ifIndex4: idx4, ifIndex6: idx6, luid: luid, friendlyName: name, description: desc,
		ifType: ifType, ipv4Metric: m4, ipv6Metric: m6, up: up, hasUnicast: unicast,
	}
}

func defaultRoute4(ifIdx uint32, luid uint64, metric uint32) windowsRoute {
	return windowsRoute{family: uint16(windows.AF_INET), ifIndex: ifIdx, luid: luid, prefixLength: 0, metric: metric}
}

func defaultRoute6(ifIdx uint32, luid uint64, metric uint32) windowsRoute {
	return windowsRoute{family: uint16(windows.AF_INET6), ifIndex: ifIdx, luid: luid, prefixLength: 0, metric: metric}
}

func TestChoosePrimaryAdapterTableDriven(t *testing.T) {
	physEth := adapterWithMetric(12, 112, 1001, "Ethernet", "Intel I211", 6, 25, 25, true, true)
	physWiFi := adapterWithMetric(7, 107, 1002, "Wi-Fi", "Intel Wi-Fi 6E", 71, 50, 50, true, true)
	physV4Only := adapterWithMetric(15, 0, 1003, "Ethernet 2", "Realtek PCIe GbE", 6, 15, 0, true, true)
	loop := adapterWithMetric(1, 1, 2001, "Loopback", "Software Loopback", 24, 1, 1, true, true)
	wintun := adapterWithMetric(20, 120, 2002, "FlowGate", "Wintun Userspace Tunnel", 131, 1, 1, true, true)
	wintunEthType := adapterWithMetric(21, 121, 2003, "FlowGate-TUN", "Wintun Adapter", 6, 1, 1, true, true)
	hyperV := adapterWithMetric(31, 131, 3001, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", 6, 5, 5, true, true)
	docker := adapterWithMetric(32, 132, 3002, "vEthernet (DockerNAT)", "Docker Virtual Switch", 6, 10, 10, true, true)
	vmware := adapterWithMetric(33, 133, 3003, "VMware Network Adapter VMnet8", "VMware Virtual Ethernet", 6, 12, 12, true, true)
	down := adapterWithMetric(40, 140, 4001, "Old Nic", "disabled", 6, 1, 1, false, true)
	noAddr := adapterWithMetric(41, 141, 4002, "Empty Nic", "no addr", 6, 1, 1, true, false)

	cases := []struct {
		name     string
		routes   []windowsRoute
		adapters []windowsAdapter
		wantOK   bool
		wantName string
		wantIdx4 int
		wantIdx6 int
	}{
		{
			name: "wintun split-mask /1 hijack ignored, lowest-metric physical wins",
			routes: []windowsRoute{
				// Wintun installs 0.0.0.0/1 and 128.0.0.0/1 with metric 0; must be ignored.
				{family: uint16(windows.AF_INET), ifIndex: 20, luid: 2002, prefixLength: 1, metric: 0},
				{family: uint16(windows.AF_INET), ifIndex: 21, luid: 2003, prefixLength: 1, metric: 0},
				// Even if a wintun /0 existed, wintun is hard-excluded.
				defaultRoute4(20, 2002, 0),
				defaultRoute4(7, 1002, 10),  // Wi-Fi effective = 10 + 50 = 60
				defaultRoute4(12, 1001, 10), // Ethernet effective = 10 + 25 = 35
			},
			adapters: []windowsAdapter{wintun, wintunEthType, physWiFi, physEth, loop},
			wantOK:   true,
			wantName: "Ethernet",
			wantIdx4: 12,
			wantIdx6: 112,
		},
		{
			name: "metric sorting combines route metric and interface metric",
			routes: []windowsRoute{
				defaultRoute4(12, 1001, 100), // Ethernet effective = 100 + 25 = 125
				defaultRoute4(7, 1002, 5),    // Wi-Fi effective = 5 + 50 = 55
			},
			adapters: []windowsAdapter{physEth, physWiFi},
			wantOK:   true,
			wantName: "Wi-Fi",
			wantIdx4: 7,
			wantIdx6: 107,
		},
		{
			name: "Hyper-V vEthernet / WSL / Docker / VMware deprioritized below physical NIC",
			routes: []windowsRoute{
				defaultRoute4(31, 3001, 1),  // Hyper-V WSL effective = 6
				defaultRoute4(32, 3002, 1),  // Docker effective = 11
				defaultRoute4(33, 3003, 1),  // VMware effective = 13
				defaultRoute4(7, 1002, 100), // Physical Wi-Fi effective = 150
			},
			adapters: []windowsAdapter{hyperV, docker, vmware, physWiFi, loop, down, noAddr},
			wantOK:   true,
			wantName: "Wi-Fi",
			wantIdx4: 7,
			wantIdx6: 107,
		},
		{
			name: "fallback to virtual switch when no physical uplink exists (e.g. VM/external switch)",
			routes: []windowsRoute{
				defaultRoute4(32, 3002, 20), // Docker effective = 30
				defaultRoute4(31, 3001, 5),  // Hyper-V effective = 10
			},
			adapters: []windowsAdapter{loop, wintun, down, noAddr, docker, hyperV},
			wantOK:   true,
			wantName: "vEthernet (WSL)",
			wantIdx4: 31,
			wantIdx6: 131,
		},
		{
			name: "IPv4-only physical adapter keeps ifIdx6 == 0 separated from ifIdx4",
			routes: []windowsRoute{
				defaultRoute4(15, 1003, 5), // Ethernet 2 effective = 20
				defaultRoute4(12, 1001, 5), // Ethernet effective = 30
			},
			adapters: []windowsAdapter{physEth, physV4Only},
			wantOK:   true,
			wantName: "Ethernet 2",
			wantIdx4: 15,
			wantIdx6: 0,
		},
		{
			name: "IPv6 default route matches physical adapter via ifIndex6",
			routes: []windowsRoute{
				defaultRoute6(107, 1002, 10), // Wi-Fi v6 effective = 60
			},
			adapters: []windowsAdapter{physEth, physWiFi, loop},
			wantOK:   true,
			wantName: "Wi-Fi",
			wantIdx4: 7,
			wantIdx6: 107,
		},
		{
			name:     "empty route table falls back to lowest-metric physical adapter",
			routes:   nil,
			adapters: []windowsAdapter{loop, hyperV, physWiFi, physEth},
			wantOK:   true,
			wantName: "Ethernet",
			wantIdx4: 12,
			wantIdx6: 112,
		},
		{
			name:     "only loopback and wintun adapters yields not-ok",
			routes:   []windowsRoute{defaultRoute4(20, 2002, 0)},
			adapters: []windowsAdapter{loop, wintun, wintunEthType, down, noAddr},
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name, idx4, idx6, ok := choosePrimaryAdapter(tc.routes, tc.adapters)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v, want %v (got name=%q idx4=%d idx6=%d)", ok, tc.wantOK, name, idx4, idx6)
			}
			if !tc.wantOK {
				return
			}
			if name != tc.wantName || idx4 != tc.wantIdx4 || idx6 != tc.wantIdx6 {
				t.Fatalf("got (%q, %d, %d), want (%q, %d, %d)", name, idx4, idx6, tc.wantName, tc.wantIdx4, tc.wantIdx6)
			}
		})
	}
}

func TestBindControlSeparatesIPv4AndIPv6Indices(t *testing.T) {
	type sockoptCall struct {
		level int
		opt   int
		val   int
	}

	t.Run("distinct ifIdx4 and ifIdx6 bind respective families", func(t *testing.T) {
		var calls []sockoptCall
		b := &windowsSocketBinder{
			selfPID: 1,
			ifName:  "Ethernet",
			ifIdx4:  12,
			ifIdx6:  45,
			done:    make(chan struct{}),
			changed: make(chan struct{}, 1),
			setSockopt: func(_ windows.Handle, level, opt, val int) error {
				calls = append(calls, sockoptCall{level: level, opt: opt, val: val})
				return nil
			},
		}

		if err := b.BindControl("tcp4", "1.1.1.1:443", fakeRawConn{fd: 99}); err != nil {
			t.Fatalf("BindControl tcp4: %v", err)
		}
		if err := b.BindControl("tcp6", "[2606:4700:4700::1111]:443", fakeRawConn{fd: 99}); err != nil {
			t.Fatalf("BindControl tcp6: %v", err)
		}
		if len(calls) != 2 {
			t.Fatalf("expected 2 sockopt calls, got %d: %+v", len(calls), calls)
		}
		// IPv4: network byte order of 12.
		if calls[0].level != windows.IPPROTO_IP || calls[0].opt != ipUnicastIf || calls[0].val != int(bits.ReverseBytes32(12)) {
			t.Fatalf("tcp4 sockopt mismatch: %+v", calls[0])
		}
		// IPv6: host byte order of 45 (NOT 12!).
		if calls[1].level != windows.IPPROTO_IPV6 || calls[1].opt != ipv6UnicastIf || calls[1].val != 45 {
			t.Fatalf("tcp6 sockopt mismatch: %+v", calls[1])
		}
	})

	t.Run("ifIdx6 == 0 safely skips IPV6_UNICAST_IF without misusing ifIdx4", func(t *testing.T) {
		var calls []sockoptCall
		b := &windowsSocketBinder{
			selfPID: 1,
			ifName:  "Ethernet-IPv4Only",
			ifIdx4:  12,
			ifIdx6:  0,
			done:    make(chan struct{}),
			changed: make(chan struct{}, 1),
			setSockopt: func(_ windows.Handle, level, opt, val int) error {
				calls = append(calls, sockoptCall{level: level, opt: opt, val: val})
				return nil
			},
		}

		// Passing nil RawConn proves tcp6 returns early without calling Control or SetsockoptInt.
		if err := b.BindControl("tcp6", "[2606:4700:4700::1111]:443", nil); err != nil {
			t.Fatalf("tcp6 with ifIdx6==0 should skip cleanly: %v", err)
		}
		if err := b.BindControl("udp6", "[2606:4700:4700::1111]:53", nil); err != nil {
			t.Fatalf("udp6 with ifIdx6==0 should skip cleanly: %v", err)
		}
		if len(calls) != 0 {
			t.Fatalf("expected zero sockopt calls when ifIdx6==0, got %+v", calls)
		}
		// IPv4 still binds normally.
		if err := b.BindControl("tcp4", "1.1.1.1:443", fakeRawConn{fd: 99}); err != nil {
			t.Fatalf("tcp4 bind failed: %v", err)
		}
		if len(calls) != 1 || calls[0].level != windows.IPPROTO_IP {
			t.Fatalf("expected single IPv4 sockopt call, got %+v", calls)
		}
	})
}

func TestBindControlSkipsLoopback(t *testing.T) {
	b := &windowsSocketBinder{selfPID: 1, done: make(chan struct{}), changed: make(chan struct{}, 1)}
	// nil RawConn is never touched on the loopback fast path.
	if err := b.BindControl("tcp4", "127.0.0.1:53", nil); err != nil {
		t.Fatalf("loopback should skip binding: %v", err)
	}
	if err := b.BindControl("tcp6", "[::1]:53", nil); err != nil {
		t.Fatalf("v6 loopback should skip binding: %v", err)
	}
	// No primary interface tracked -> non-loopback is a no-op too.
	if err := b.BindControl("tcp4", "203.0.113.1:443", nil); err != nil {
		t.Fatalf("no primary iface should be a no-op: %v", err)
	}
}

func TestNewSocketBinderLiveWindowsSmoke(t *testing.T) {
	b, err := NewSocketBinder("")
	if err != nil {
		t.Fatalf("NewSocketBinder: %v", err)
	}
	defer func() {
		if cerr := b.Close(); cerr != nil {
			t.Fatalf("Close: %v", cerr)
		}
	}()
	name, idx4 := b.PrimaryInterface()
	t.Logf("live Windows primary interface: name=%q ifIdx4=%d", name, idx4)
}

func TestUnicastIfByteOrder(t *testing.T) {
	// Documents the asymmetric sockopt contract: IPv4 network order, IPv6 host order.
	if got := int(bits.ReverseBytes32(uint32(12))); got != 0x0C000000 {
		t.Fatalf("htonl(12) = %#x", got)
	}
}
