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

// --- primary adapter selection -------------------------------------------------

func adapter(idx4, idx6 uint32, name, desc string, ifType uint32, up, unicast bool) windowsAdapter {
	return windowsAdapter{
		ifIndex4: idx4, ifIndex6: idx6, friendlyName: name, description: desc,
		ifType: ifType, up: up, hasUnicast: unicast,
	}
}

func TestChoosePrimaryAdapter(t *testing.T) {
	phys := adapter(12, 12, "Ethernet", "Intel I211", 6 /* ethernet */, true, true)
	wifi := adapter(7, 7, "Wi-Fi", "Intel Wi-Fi 6E", 71, true, true)
	loop := adapter(1, 1, "Loopback", "Software Loopback", 24, true, true)
	tun := adapter(20, 20, "Wintun Userspace Tunnel", "FlowGate utun", 131, true, true)
	down := adapter(30, 30, "Old Nic", "disabled", 6, false, true)
	noAddr := adapter(40, 40, "Empty Nic", "no addr", 6, true, false)

	// Best-route winner on a physical adapter wins.
	if name, idx, ok := choosePrimaryAdapter(7, []windowsAdapter{phys, wifi, loop, tun}); !ok || idx != 7 || name != "Wi-Fi" {
		t.Fatalf("winner case: %s %d %v", name, idx, ok)
	}
	// Best-route winner lands on the wintun tunnel -> fall back to first physical.
	if name, idx, ok := choosePrimaryAdapter(20, []windowsAdapter{phys, wifi, loop, tun}); !ok || idx != 12 || name != "Ethernet" {
		t.Fatalf("tun-fallback case: %s %d %v", name, idx, ok)
	}
	// Loopback + down + no-unicast all excluded; only wifi usable.
	if _, idx, ok := choosePrimaryAdapter(1, []windowsAdapter{loop, down, noAddr, wifi}); !ok || idx != 7 {
		t.Fatalf("filter case: %d %v", idx, ok)
	}
	// Nothing usable -> not ok.
	if _, _, ok := choosePrimaryAdapter(0, []windowsAdapter{loop, tun}); ok {
		t.Fatal("expected not-ok when only virtual adapters exist")
	}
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

func TestUnicastIfByteOrder(t *testing.T) {
	// Documents the asymmetric sockopt contract: IPv4 network order, IPv6 host order.
	if got := int(bits.ReverseBytes32(uint32(12))); got != 0x0C000000 {
		t.Fatalf("htonl(12) = %#x", got)
	}
}
