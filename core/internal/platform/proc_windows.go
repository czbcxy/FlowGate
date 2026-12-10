//go:build windows

// Windows socket-to-process lookup (M2 implementation):
//   - iphlpapi.dll GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL) /
//     GetExtendedUdpTable(UDP_TABLE_OWNER_PID) for endpoint -> PID attribution
//     (both IPv4 and IPv6 tables are merged into one snapshot)
//   - kernel32 CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) for the single
//     snapshot ancestor walk (th32ParentProcessID, max depth 16 — Windows PIDs
//     are reused quickly, so the chain is resolved inside one snapshot instead
//     of per-PID OpenProcess)
//   - OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + QueryFullProcessImageNameW
//     + GetProcessTimes for exe path and start time; PPL/UWP processes refuse
//     OpenProcess and degrade to the Toolhelp exe name (mirrors the darwin
//     proc_pidpath fallback path)
//   - Same caching shape as the darwin implementation: a ~5ms singleflight
//     table snapshot plus a bounded (pid, starttime) LRU.
package platform

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sync/singleflight"
	"golang.org/x/sys/windows"
)

const (
	// iphlpapi address families and table classes (x/sys does not export these).
	winAFInet  uint32 = 2
	winAFInet6 uint32 = 23

	tcpTableOwnerPIDAll uint32 = 5 // TCP_TABLE_OWNER_PID_ALL
	udpTableOwnerPID    uint32 = 1 // UDP_TABLE_OWNER_PID

	winErrInsufficientBuffer = 122 // ERROR_INSUFFICIENT_BUFFER

	// Micro-cache window for connection table snapshots (same as darwin).
	pcbSnapshotTTL = 5 * time.Millisecond

	// Maximum ancestor depth when walking th32ParentProcessID.
	maxAncestorDepth = 16

	// Default bounded capacity of the (pid, starttime) process metadata LRU.
	defaultProcLRUCap = 1024
)

var (
	iphlpapiDLL             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapiDLL.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapiDLL.NewProc("GetExtendedUdpTable")
)

// MIB_*ROW_OWNER_PID layout mirrors <iprtrmib.h>; x/sys/windows does not ship
// these structs, so they are declared here for the LazyDLL procs above.
type mibTcpRowOwnerPID struct {
	state      uint32
	localAddr  uint32 // network byte order
	localPort  uint32 // network byte order
	remoteAddr uint32 // network byte order
	remotePort uint32 // network byte order
	owningPID  uint32
}

type mibTcp6RowOwnerPID struct {
	localAddr     [16]byte
	localScopeID  uint32
	localPort     uint32 // network byte order
	remoteAddr    [16]byte
	remoteScopeID uint32
	remotePort    uint32 // network byte order
	state         uint32
	owningPID     uint32
}

type mibUdpRowOwnerPID struct {
	localAddr uint32 // network byte order
	localPort uint32 // network byte order
	owningPID uint32
}

type mibUdp6RowOwnerPID struct {
	localAddr    [16]byte
	localScopeID uint32
	localPort    uint32 // network byte order
	owningPID    uint32
}

// connEntry is the normalized (family-agnostic) shape the matcher works on;
// mirrors the darwin pcbEntry.
type connEntry struct {
	localPort  uint16
	remotePort uint16
	localIP    netip.Addr
	remoteIP   netip.Addr
	pid        int32
}

type connSnapshot struct {
	fetchedAt time.Time
	byPort    map[uint16][]connEntry
}

type procCacheKey struct {
	pid           int32
	startTimeSec  uint64
	startTimeUsec uint64
}

type procLRUEntry struct {
	key  procCacheKey
	info ProcessInfo
}

// toolhelpEntry is one PROCESSENTRY32W distilled to what the ancestor walk needs.
type toolhelpEntry struct {
	ppid uint32
	exe  string
}

// queryProcessDetailFunc resolves exe path + start time for a PID; returns
// ok=false when OpenProcess is refused (PPL/UWP) or the process is gone.
type queryProcessDetailFunc func(pid uint32) (path string, startSec, startUsec uint64, ok bool)

// processSnapshotFunc returns a pid -> toolhelpEntry map for one
// CreateToolhelp32Snapshot pass.
type processSnapshotFunc func() (map[uint32]toolhelpEntry, error)

// fetchConnsFunc returns the merged IPv4+IPv6 owner-PID rows for one protocol.
type fetchConnsFunc func(proto string) ([]connEntry, error)

// WindowsProcessLookup resolves TCP/UDP sockets to owning processes via the
// iphlpapi owner-PID tables with a 5ms singleflight micro-cache and a
// (pid, starttime) LRU — the same caching strategy as DarwinProcessLookup.
type WindowsProcessLookup struct {
	sf singleflight.Group

	snapMu  sync.RWMutex
	tcpSnap *connSnapshot
	udpSnap *connSnapshot

	lruMu   sync.Mutex
	lruCap  int
	lruList *list.List
	lruMap  map[procCacheKey]*list.Element

	// Injectable seams for unit tests (nil-safe defaults wired by the ctor).
	queryDetail     queryProcessDetailFunc
	processSnapshot processSnapshotFunc
	fetchConns      fetchConnsFunc
}

// NewProcessLookup returns the Windows native ProcessLookup implementation.
func NewProcessLookup() ProcessLookup {
	return NewWindowsProcessLookup(defaultProcLRUCap)
}

// NewWindowsProcessLookup constructs a WindowsProcessLookup with a custom LRU capacity.
func NewWindowsProcessLookup(lruCapacity int) *WindowsProcessLookup {
	if lruCapacity <= 0 {
		lruCapacity = defaultProcLRUCap
	}
	l := &WindowsProcessLookup{
		lruCap:  lruCapacity,
		lruList: list.New(),
		lruMap:  make(map[procCacheKey]*list.Element, lruCapacity),
	}
	l.queryDetail = queryProcessDetail
	l.processSnapshot = snapshotToolhelpProcesses
	l.fetchConns = func(proto string) ([]connEntry, error) {
		return fetchConnEntries(proto)
	}
	return l
}

// VerifyProcessLookupABI opens a temporary loopback TCP socket owned by the current
// process and verifies that lookup resolves its local source port back to
// os.Getpid(). This guards against silent iphlpapi table format or toolchain
// (CGO_ENABLED=0 syscall) drift across Windows upgrades.
func VerifyProcessLookupABI(lookup ProcessLookup) error {
	if lookup == nil {
		return fmt.Errorf("platform: nil ProcessLookup")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("platform: ABI self-check listen: %w", err)
	}
	defer ln.Close()

	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		c, aerr := ln.Accept()
		if aerr == nil {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			var b [1]byte
			_, _ = c.Read(b[:])
		}
	}()

	conn, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		return fmt.Errorf("platform: ABI self-check dial: %w", err)
	}
	defer func() {
		_ = conn.Close()
		<-acceptDone
	}()

	localAP, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return fmt.Errorf("platform: ABI self-check parse local addr: %w", err)
	}
	remoteAP, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return fmt.Errorf("platform: ABI self-check parse remote addr: %w", err)
	}

	info, err := lookup.LookupByEndpoint("tcp", localAP, remoteAP)
	if err != nil {
		return fmt.Errorf("platform: iphlpapi self-check failed for %s -> %s: %w", localAP, remoteAP, err)
	}
	wantPID := int32(os.Getpid())
	if info == nil || info.PID != wantPID {
		gotPID := int32(-1)
		if info != nil {
			gotPID = info.PID
		}
		return fmt.Errorf("platform: iphlpapi table mismatch: expected PID %d, got PID %d", wantPID, gotPID)
	}
	return nil
}

// LookupByEndpoint resolves a local TCP or UDP socket endpoint to its ProcessInfo.
func (l *WindowsProcessLookup) LookupByEndpoint(proto string, localAddr netip.AddrPort, remoteAddr netip.AddrPort) (*ProcessInfo, error) {
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("platform: unsupported protocol %q", proto)
	}

	snap, err := l.getSnapshot(proto)
	if err != nil {
		return nil, err
	}

	pid, ok := matchConnEntry(snap, localAddr, remoteAddr)
	if !ok {
		// Force a fresh snapshot once on miss in case the socket was created
		// within the 5ms window.
		snap, err = l.refreshSnapshot(proto)
		if err != nil {
			return nil, err
		}
		pid, ok = matchConnEntry(snap, localAddr, remoteAddr)
		if !ok {
			return nil, ErrProcessNotFound
		}
	}

	return l.LookupByPID(pid)
}

// matchConnEntry mirrors the darwin three-pass matcher: exact 4-tuple, then
// local IP+port, then port-only for unspecified-bound sockets.
func matchConnEntry(snap *connSnapshot, localAddr netip.AddrPort, remoteAddr netip.AddrPort) (int32, bool) {
	if snap == nil || !localAddr.IsValid() {
		return 0, false
	}
	entries := snap.byPort[localAddr.Port()]
	if len(entries) == 0 {
		return 0, false
	}

	localIP := localAddr.Addr().Unmap()
	remoteIP := netip.Addr{}
	remotePort := uint16(0)
	if remoteAddr.IsValid() {
		remoteIP = remoteAddr.Addr().Unmap()
		remotePort = remoteAddr.Port()
	}

	// Pass 1: exact 4-tuple match (localIP, localPort, remoteIP, remotePort).
	for _, e := range entries {
		if e.pid <= 0 {
			continue
		}
		if remotePort != 0 && e.remotePort == remotePort &&
			ipsCompatible(e.localIP, localIP) && ipsCompatible(e.remoteIP, remoteIP) {
			return e.pid, true
		}
	}

	// Pass 2: exact local IP + port match (common for unconnected UDP sockets).
	for _, e := range entries {
		if e.pid <= 0 {
			continue
		}
		if ipsCompatible(e.localIP, localIP) {
			return e.pid, true
		}
	}

	// Pass 3: port-only fallback when socket is bound to unspecified (0.0.0.0 / ::).
	for _, e := range entries {
		if e.pid > 0 && (!e.localIP.IsValid() || e.localIP.IsUnspecified()) {
			return e.pid, true
		}
	}
	return 0, false
}

func ipsCompatible(entryIP, queryIP netip.Addr) bool {
	if !queryIP.IsValid() {
		return true
	}
	if !entryIP.IsValid() || entryIP.IsUnspecified() {
		return true
	}
	return entryIP.Unmap() == queryIP.Unmap()
}

func (l *WindowsProcessLookup) getSnapshot(proto string) (*connSnapshot, error) {
	l.snapMu.RLock()
	var cached *connSnapshot
	if proto == "tcp" {
		cached = l.tcpSnap
	} else {
		cached = l.udpSnap
	}
	l.snapMu.RUnlock()

	if cached != nil && time.Since(cached.fetchedAt) < pcbSnapshotTTL {
		return cached, nil
	}
	return l.refreshSnapshot(proto)
}

func (l *WindowsProcessLookup) refreshSnapshot(proto string) (*connSnapshot, error) {
	v, err, _ := l.sf.Do(proto, func() (any, error) {
		entries, err := l.fetchConns(proto)
		if err != nil {
			return nil, err
		}
		snap := &connSnapshot{
			fetchedAt: time.Now(),
			byPort:    make(map[uint16][]connEntry, 256),
		}
		for _, e := range entries {
			if e.pid > 0 && e.localPort > 0 {
				snap.byPort[e.localPort] = append(snap.byPort[e.localPort], e)
			}
		}
		l.snapMu.Lock()
		if proto == "tcp" {
			l.tcpSnap = snap
		} else {
			l.udpSnap = snap
		}
		l.snapMu.Unlock()
		return snap, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*connSnapshot), nil
}

// fetchConnEntries merges the IPv4 and IPv6 owner-PID tables for one protocol.
// A single-family failure (e.g., IPv6 disabled) keeps the other family's rows.
func fetchConnEntries(proto string) ([]connEntry, error) {
	var out []connEntry
	var errs []error
	for _, af := range []uint32{winAFInet, winAFInet6} {
		raw, err := fetchOwnerPIDTable(proto, af)
		if err != nil {
			errs = append(errs, fmt.Errorf("iphlpapi %s table af=%d: %w", proto, af, err))
			continue
		}
		out = append(out, parseOwnerPIDTable(proto, af, raw)...)
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, errs[0]
	}
	return out, nil
}

// fetchOwnerPIDTable calls GetExtendedTcpTable / GetExtendedUdpTable with the
// grow-on-insufficient-buffer contract and returns the raw table bytes.
func fetchOwnerPIDTable(proto string, af uint32) ([]byte, error) {
	p := procGetExtendedUdpTable
	class := udpTableOwnerPID
	if proto == "tcp" {
		p = procGetExtendedTcpTable
		class = tcpTableOwnerPIDAll
	}
	var size uint32
	buf := []byte{0}
	for attempt := 0; attempt < 4; attempt++ {
		r, _, _ := p.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(class),
			0,
		)
		switch r {
		case 0:
			return buf[:size], nil
		case winErrInsufficientBuffer:
			buf = make([]byte, size)
		default:
			return nil, syscall.Errno(r)
		}
	}
	return nil, fmt.Errorf("iphlpapi table keeps growing past %d retries", 4)
}

// parseOwnerPIDTable decodes a raw owner-PID table buffer (leading
// dwNumEntries followed by the row array) into normalized connEntries.
func parseOwnerPIDTable(proto string, af uint32, buf []byte) []connEntry {
	if len(buf) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	if count <= 0 {
		return nil
	}
	rows := buf[4:]
	v6 := af == winAFInet6
	var out []connEntry

	ntohs32 := func(dw uint32) uint16 { return bits.ReverseBytes16(uint16(dw)) }
	pushV4 := func(localAddr, localPort, remoteAddr, remotePort, pid uint32) {
		if pid == 0 {
			return
		}
		e := connEntry{
			localPort:  ntohs32(localPort),
			remotePort: ntohs32(remotePort),
			pid:        int32(pid),
		}
		// dwLocalAddr/dwRemoteAddr hold IPv4 bytes in network order in memory,
		// so on little-endian Windows reading them as uint32 gives 0x0100007F
		// for 127.0.0.1; LittleEndian.PutUint32 restores the original 4 bytes.
		var lb [4]byte
		binary.LittleEndian.PutUint32(lb[:], localAddr)
		e.localIP = netip.AddrFrom4(lb)
		var rb [4]byte
		binary.LittleEndian.PutUint32(rb[:], remoteAddr)
		e.remoteIP = netip.AddrFrom4(rb)
		out = append(out, e)
	}

	switch {
	case proto == "tcp" && !v6:
		need := int(unsafe.Sizeof(mibTcpRowOwnerPID{}))
		for i := 0; i < count && (i+1)*need <= len(rows); i++ {
			r := *(*mibTcpRowOwnerPID)(unsafe.Pointer(&rows[i*need]))
			pushV4(r.localAddr, r.localPort, r.remoteAddr, r.remotePort, r.owningPID)
		}
	case proto == "tcp" && v6:
		need := int(unsafe.Sizeof(mibTcp6RowOwnerPID{}))
		for i := 0; i < count && (i+1)*need <= len(rows); i++ {
			r := *(*mibTcp6RowOwnerPID)(unsafe.Pointer(&rows[i*need]))
			if r.owningPID == 0 {
				continue
			}
			out = append(out, connEntry{
				localPort:  ntohs32(r.localPort),
				remotePort: ntohs32(r.remotePort),
				localIP:    netip.AddrFrom16(r.localAddr).Unmap(),
				remoteIP:   netip.AddrFrom16(r.remoteAddr).Unmap(),
				pid:        int32(r.owningPID),
			})
		}
	case proto == "udp" && !v6:
		need := int(unsafe.Sizeof(mibUdpRowOwnerPID{}))
		for i := 0; i < count && (i+1)*need <= len(rows); i++ {
			r := *(*mibUdpRowOwnerPID)(unsafe.Pointer(&rows[i*need]))
			pushV4(r.localAddr, r.localPort, 0, 0, r.owningPID)
		}
	case proto == "udp" && v6:
		need := int(unsafe.Sizeof(mibUdp6RowOwnerPID{}))
		for i := 0; i < count && (i+1)*need <= len(rows); i++ {
			r := *(*mibUdp6RowOwnerPID)(unsafe.Pointer(&rows[i*need]))
			if r.owningPID == 0 {
				continue
			}
			out = append(out, connEntry{
				localPort: ntohs32(r.localPort),
				localIP:   netip.AddrFrom16(r.localAddr).Unmap(),
				pid:       int32(r.owningPID),
			})
		}
	}
	return out
}

// LookupByPID inspects process exe path, start time, and th32ParentProcessID
// ancestor chain. When OpenProcess is refused (PPL/UWP), it degrades to the
// Toolhelp snapshot exe name — the windows analogue of the darwin pbi_ppid
// fallback path.
func (l *WindowsProcessLookup) LookupByPID(pid int32) (*ProcessInfo, error) {
	if pid <= 0 {
		return nil, ErrProcessNotFound
	}

	path, startSec, startUsec, detailOK := l.queryDetail(uint32(pid))
	procs, _ := l.processSnapshot()
	te, inSnapshot := procs[uint32(pid)]
	if !detailOK && !inSnapshot {
		return nil, ErrProcessNotFound
	}

	if detailOK {
		key := procCacheKey{pid: pid, startTimeSec: startSec, startTimeUsec: startUsec}
		if cached, hit := l.lruGet(key); hit {
			cp := cached
			if len(cached.Ancestors) > 0 {
				cp.Ancestors = append([]AncestorInfo(nil), cached.Ancestors...)
			}
			return &cp, nil
		}
	}

	name := ""
	if path != "" {
		name = filepath.Base(path)
	} else if te.exe != "" {
		name = te.exe
	}

	info := ProcessInfo{
		PID:           pid,
		PPID:          int32(te.ppid),
		Name:          name,
		Path:          path,
		BundleName:    name,
		StartTimeSec:  startSec,
		StartTimeUsec: startUsec,
		Ancestors:     l.walkAncestors(te.ppid, procs),
	}

	if detailOK {
		key := procCacheKey{pid: pid, startTimeSec: startSec, startTimeUsec: startUsec}
		l.lruPut(key, info)
	}
	cp := info
	if len(info.Ancestors) > 0 {
		cp.Ancestors = append([]AncestorInfo(nil), info.Ancestors...)
	}
	return &cp, nil
}

// walkAncestors resolves the parent chain inside ONE Toolhelp snapshot
// (Windows PIDs are recycled quickly — per-PID OpenProcess on parents would
// race re-use). Depth-bounded and cycle-guarded like the darwin pbi_ppid walk.
func (l *WindowsProcessLookup) walkAncestors(ppid uint32, procs map[uint32]toolhelpEntry) []AncestorInfo {
	var ancestors []AncestorInfo
	seen := make(map[uint32]bool, maxAncestorDepth)
	cur := ppid
	for depth := 0; depth < maxAncestorDepth && cur != 0; depth++ {
		if seen[cur] {
			break
		}
		seen[cur] = true
		e, ok := procs[cur]
		path, _, _, _ := l.queryDetail(cur)
		name := ""
		if path != "" {
			name = filepath.Base(path)
		} else if ok {
			name = e.exe
		}
		if name == "" {
			break
		}
		ancestors = append(ancestors, AncestorInfo{
			PID:        int32(cur),
			Name:       name,
			Path:       path,
			BundleName: name,
		})
		if !ok || e.ppid == 0 || e.ppid == cur {
			break
		}
		cur = e.ppid
	}
	return ancestors
}

// queryProcessDetail resolves exe full path and start time via
// OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION). Protected (PPL) and some
// UWP processes refuse the open and degrade to ok=false.
func queryProcessDetail(pid uint32) (path string, startSec, startUsec uint64, ok bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", 0, 0, false
	}
	defer windows.CloseHandle(h)

	var buf [windows.MAX_PATH + 1]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil && size > 0 {
		path = windows.UTF16ToString(buf[:size])
	}

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
		startSec, startUsec = filetimeToUnix(&creation)
	}
	return path, startSec, startUsec, true
}

// filetimeToUnix converts a Win32 FILETIME (100ns ticks since 1601-01-01 UTC)
// to unix seconds + microseconds.
func filetimeToUnix(ft *windows.Filetime) (sec, usec uint64) {
	const ticksPerSec = 10_000_000
	const unixEpochTicks = 11644473600 * ticksPerSec
	ticks := uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
	if ticks < unixEpochTicks {
		return 0, 0
	}
	ticks -= unixEpochTicks
	return ticks / ticksPerSec, (ticks % ticksPerSec) / 10
}

// snapshotToolhelpProcesses builds a pid -> {ppid, exeName} map from one
// CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) pass.
func snapshotToolhelpProcesses() (map[uint32]toolhelpEntry, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("platform: CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(snap)

	procs := make(map[uint32]toolhelpEntry, 256)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil, fmt.Errorf("platform: Process32First: %w", err)
	}
	for {
		procs[pe.ProcessID] = toolhelpEntry{
			ppid: pe.ParentProcessID,
			exe:  windows.UTF16ToString(pe.ExeFile[:]),
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return procs, nil
}

func (l *WindowsProcessLookup) lruGet(key procCacheKey) (ProcessInfo, bool) {
	l.lruMu.Lock()
	defer l.lruMu.Unlock()
	if elem, ok := l.lruMap[key]; ok {
		l.lruList.MoveToFront(elem)
		return elem.Value.(*procLRUEntry).info, true
	}
	return ProcessInfo{}, false
}

func (l *WindowsProcessLookup) lruPut(key procCacheKey, info ProcessInfo) {
	l.lruMu.Lock()
	defer l.lruMu.Unlock()
	if elem, ok := l.lruMap[key]; ok {
		l.lruList.MoveToFront(elem)
		elem.Value.(*procLRUEntry).info = info
		return
	}
	if l.lruList.Len() >= l.lruCap {
		back := l.lruList.Back()
		if back != nil {
			l.lruList.Remove(back)
			delete(l.lruMap, back.Value.(*procLRUEntry).key)
		}
	}
	elem := l.lruList.PushFront(&procLRUEntry{key: key, info: info})
	l.lruMap[key] = elem
}
