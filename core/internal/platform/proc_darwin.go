//go:build darwin

// Clean-room macOS socket-to-process lookup using Apple SDK interfaces:
//   - sysctlbyname("net.inet.tcp.pcblist_n") / ("net.inet.udp.pcblist_n")
//     parsing XNU xinpgen + xinpcb_n (XSO_INPCB) + xsocket_n (XSO_SOCKET)
//   - <libproc.h> proc_pidpath() and proc_pidinfo(..., PROC_PIDTBSDINFO, ...)
//   - <sys/proc_info.h> struct proc_bsdinfo (pbi_ppid, pbi_start_tvsec, pbi_start_tvusec)
package platform

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <stdlib.h>
*/
import "C"

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sync/singleflight"
	"golang.org/x/sys/unix"
)

const (
	// XNU pcblist_n record kinds (Apple BSD kernel xgen_n ABI).
	xsoSocket uint32 = 0x001
	xsoInPCB  uint32 = 0x010

	// XNU inp_vflag bitmask.
	inpIPv4 uint8 = 0x01
	inpIPv6 uint8 = 0x02

	// Micro-cache window for pcblist_n snapshots.
	pcbSnapshotTTL = 5 * time.Millisecond

	// Maximum ancestor depth when walking pbi_ppid.
	maxAncestorDepth = 16

	// Default bounded capacity of the (pid, starttime) process metadata LRU.
	defaultProcLRUCap = 1024
)

type pcbEntry struct {
	localPort  uint16
	remotePort uint16
	localIP    netip.Addr
	remoteIP   netip.Addr
	pid        int32
}

type pcbSnapshot struct {
	fetchedAt time.Time
	byPort    map[uint16][]pcbEntry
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

// DarwinProcessLookup resolves macOS TCP/UDP sockets to owning processes
// via sysctl pcblist_n with a 5ms singleflight micro-cache and (pid, starttime) LRU.
type DarwinProcessLookup struct {
	sf singleflight.Group

	snapMu  sync.RWMutex
	tcpSnap *pcbSnapshot
	udpSnap *pcbSnapshot

	lruMu   sync.Mutex
	lruCap  int
	lruList *list.List
	lruMap  map[procCacheKey]*list.Element
}

// NewProcessLookup returns the macOS native ProcessLookup implementation.
func NewProcessLookup() ProcessLookup {
	return NewDarwinProcessLookup(defaultProcLRUCap)
}

// VerifyProcessLookupABI opens a temporary loopback TCP socket owned by the current process
// and verifies that lookup resolves its local source port back to os.Getpid().
// This guards against silent XNU pcblist_n struct offset drift across macOS upgrades.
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
		return fmt.Errorf("platform: pcblist_n ABI self-check failed for %s -> %s: %w", localAP, remoteAP, err)
	}
	wantPID := int32(os.Getpid())
	if info == nil || info.PID != wantPID {
		gotPID := int32(-1)
		if info != nil {
			gotPID = info.PID
		}
		return fmt.Errorf("platform: pcblist_n ABI mismatch: expected PID %d, got PID %d", wantPID, gotPID)
	}
	return nil
}

// NewDarwinProcessLookup constructs a DarwinProcessLookup with a custom LRU capacity.
func NewDarwinProcessLookup(lruCapacity int) *DarwinProcessLookup {
	if lruCapacity <= 0 {
		lruCapacity = defaultProcLRUCap
	}
	return &DarwinProcessLookup{
		lruCap:  lruCapacity,
		lruList: list.New(),
		lruMap:  make(map[procCacheKey]*list.Element, lruCapacity),
	}
}

// LookupByEndpoint resolves a local TCP or UDP socket endpoint to its ProcessInfo.
func (d *DarwinProcessLookup) LookupByEndpoint(proto string, localAddr netip.AddrPort, remoteAddr netip.AddrPort) (*ProcessInfo, error) {
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto != "tcp" && proto != "udp" {
		return nil, fmt.Errorf("platform: unsupported protocol %q", proto)
	}

	snap, err := d.getSnapshot(proto)
	if err != nil {
		return nil, err
	}

	pid, ok := matchPCBEntry(snap, localAddr, remoteAddr)
	if !ok {
		// Force a fresh snapshot once on miss in case the socket was created within the 5ms window.
		snap, err = d.refreshSnapshot(proto)
		if err != nil {
			return nil, err
		}
		pid, ok = matchPCBEntry(snap, localAddr, remoteAddr)
		if !ok {
			return nil, ErrProcessNotFound
		}
	}

	return d.LookupByPID(pid)
}

func matchPCBEntry(snap *pcbSnapshot, localAddr netip.AddrPort, remoteAddr netip.AddrPort) (int32, bool) {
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

func ipsCompatible(pcbIP, queryIP netip.Addr) bool {
	if !queryIP.IsValid() {
		return true
	}
	if !pcbIP.IsValid() || pcbIP.IsUnspecified() {
		return true
	}
	return pcbIP.Unmap() == queryIP.Unmap()
}

func (d *DarwinProcessLookup) getSnapshot(proto string) (*pcbSnapshot, error) {
	d.snapMu.RLock()
	var cached *pcbSnapshot
	if proto == "tcp" {
		cached = d.tcpSnap
	} else {
		cached = d.udpSnap
	}
	d.snapMu.RUnlock()

	if cached != nil && time.Since(cached.fetchedAt) < pcbSnapshotTTL {
		return cached, nil
	}
	return d.refreshSnapshot(proto)
}

func (d *DarwinProcessLookup) refreshSnapshot(proto string) (*pcbSnapshot, error) {
	v, err, _ := d.sf.Do(proto, func() (any, error) {
		mib := "net.inet.tcp.pcblist_n"
		if proto == "udp" {
			mib = "net.inet.udp.pcblist_n"
		}
		raw, err := unix.SysctlRaw(mib)
		if err != nil {
			return nil, fmt.Errorf("sysctl %s: %w", mib, err)
		}
		snap := parsePCBListN(raw)
		d.snapMu.Lock()
		if proto == "tcp" {
			d.tcpSnap = snap
		} else {
			d.udpSnap = snap
		}
		d.snapMu.Unlock()
		return snap, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*pcbSnapshot), nil
}

// parsePCBListN parses the macOS XNU pcblist_n binary stream consisting of:
//   - leading struct xinpgen header (xig_len bytes)
//   - repeated 8-byte aligned record groups: xinpcb_n (XSO_INPCB) + xsocket_n (XSO_SOCKET) + aux records
//   - trailing struct xinpgen trailer
func parsePCBListN(buf []byte) *pcbSnapshot {
	snap := &pcbSnapshot{
		fetchedAt: time.Now(),
		byPort:    make(map[uint16][]pcbEntry, 256),
	}
	if len(buf) < 24 {
		return snap
	}

	xigLen := int(binary.LittleEndian.Uint32(buf[0:4]))
	if xigLen < 16 || xigLen >= len(buf) {
		return snap
	}

	var pending *pcbEntry
	off := xigLen
	for off+8 <= len(buf) {
		recLen := int(binary.LittleEndian.Uint32(buf[off : off+4]))
		recKind := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		if recLen < 8 || off+recLen > len(buf) {
			break
		}
		// Trailing xinpgen has xig_len == leading xigLen and xig_count/gen != XSO_* bitmask.
		if recLen == xigLen && recKind != xsoSocket && recKind != xsoInPCB && (recKind&0x3f) == 0 {
			break
		}

		rec := buf[off : off+recLen]
		switch recKind {
		case xsoInPCB:
			// Minimum xinpcb_n length containing inp_fport, inp_lport, inp_vflag, faddr, laddr is 80 bytes.
			if recLen >= 80 {
				fport := binary.BigEndian.Uint16(rec[16:18])
				lport := binary.BigEndian.Uint16(rec[18:20])
				vflag := rec[44]
				var faddr, laddr netip.Addr
				if (vflag & inpIPv4) != 0 {
					var fb, lb [4]byte
					copy(fb[:], rec[60:64])
					copy(lb[:], rec[76:80])
					faddr = netip.AddrFrom4(fb)
					laddr = netip.AddrFrom4(lb)
				} else if (vflag & inpIPv6) != 0 {
					var fb, lb [16]byte
					copy(fb[:], rec[48:64])
					copy(lb[:], rec[64:80])
					faddr = netip.AddrFrom16(fb).Unmap()
					laddr = netip.AddrFrom16(lb).Unmap()
				}
				pending = &pcbEntry{
					localPort:  lport,
					remotePort: fport,
					localIP:    laddr,
					remoteIP:   faddr,
				}
			} else {
				pending = nil
			}

		case xsoSocket:
			// xsocket_n holds so_last_pid at offset 68 and so_e_pid at offset 72 (Darwin arm64/amd64 64-bit ABI).
			if pending != nil && recLen >= 76 {
				lastPID := int32(binary.LittleEndian.Uint32(rec[68:72]))
				effPID := int32(binary.LittleEndian.Uint32(rec[72:76]))
				pid := effPID
				if pid <= 0 {
					pid = lastPID
				}
				if pid > 0 && pending.localPort > 0 {
					pending.pid = pid
					snap.byPort[pending.localPort] = append(snap.byPort[pending.localPort], *pending)
				}
				pending = nil
			}
		}

		aligned := (recLen + 7) &^ 7
		if aligned <= 0 {
			break
		}
		off += aligned
	}
	return snap
}

// LookupByPID inspects process executable path, start time, and pbi_ppid ancestor chain.
func (d *DarwinProcessLookup) LookupByPID(pid int32) (*ProcessInfo, error) {
	if pid <= 0 {
		return nil, ErrProcessNotFound
	}
	bsd, ok := readProcBSDInfo(pid)
	if !ok {
		// Fallback to proc_pidpath only if BSD info is transiently unavailable.
		path := readProcPIDPath(pid)
		if path == "" {
			return nil, ErrProcessNotFound
		}
		return &ProcessInfo{
			PID:        pid,
			Name:       filepath.Base(path),
			Path:       path,
			BundleName: ExtractAppBundleName(path),
		}, nil
	}

	key := procCacheKey{
		pid:           pid,
		startTimeSec:  uint64(bsd.pbi_start_tvsec),
		startTimeUsec: uint64(bsd.pbi_start_tvusec),
	}
	if cached, hit := d.lruGet(key); hit {
		cp := cached
		if len(cached.Ancestors) > 0 {
			cp.Ancestors = append([]AncestorInfo(nil), cached.Ancestors...)
		}
		return &cp, nil
	}

	path := readProcPIDPath(pid)
	name := extractProcName(path, &bsd)
	info := ProcessInfo{
		PID:           pid,
		PPID:          int32(bsd.pbi_ppid),
		Name:          name,
		Path:          path,
		BundleName:    ExtractAppBundleName(path),
		StartTimeSec:  key.startTimeSec,
		StartTimeUsec: key.startTimeUsec,
		Ancestors:     collectAncestors(int32(bsd.pbi_ppid)),
	}
	d.lruPut(key, info)
	cp := info
	if len(info.Ancestors) > 0 {
		cp.Ancestors = append([]AncestorInfo(nil), info.Ancestors...)
	}
	return &cp, nil
}

func collectAncestors(ppid int32) []AncestorInfo {
	var ancestors []AncestorInfo
	seen := make(map[int32]bool, maxAncestorDepth)
	cur := ppid
	for depth := 0; depth < maxAncestorDepth && cur > 1; depth++ {
		if seen[cur] {
			break
		}
		seen[cur] = true
		bsd, ok := readProcBSDInfo(cur)
		path := readProcPIDPath(cur)
		var name string
		if ok {
			name = extractProcName(path, &bsd)
		} else if path != "" {
			name = filepath.Base(path)
		}
		if name == "" && path == "" {
			break
		}
		ancestors = append(ancestors, AncestorInfo{
			PID:        cur,
			Name:       name,
			Path:       path,
			BundleName: ExtractAppBundleName(path),
		})
		if !ok {
			break
		}
		next := int32(bsd.pbi_ppid)
		if next <= 1 || next == cur {
			break
		}
		cur = next
	}
	return ancestors
}

func readProcBSDInfo(pid int32) (C.struct_proc_bsdinfo, bool) {
	var info C.struct_proc_bsdinfo
	n := C.proc_pidinfo(
		C.int(pid),
		C.PROC_PIDTBSDINFO,
		0,
		unsafe.Pointer(&info),
		C.int(unsafe.Sizeof(info)),
	)
	if n <= 0 {
		return info, false
	}
	return info, true
}

func readProcPIDPath(pid int32) string {
	var buf [C.PROC_PIDPATHINFO_MAXSIZE]C.char
	n := C.proc_pidpath(C.int(pid), unsafe.Pointer(&buf[0]), C.uint32_t(len(buf)))
	if n <= 0 {
		return ""
	}
	return C.GoStringN(&buf[0], n)
}

func extractProcName(path string, bsd *C.struct_proc_bsdinfo) string {
	if path != "" {
		return filepath.Base(path)
	}
	if bsd != nil {
		if n := cCharArrayToString(bsd.pbi_name[:]); n != "" {
			return n
		}
		if c := cCharArrayToString(bsd.pbi_comm[:]); c != "" {
			return c
		}
	}
	return ""
}

func cCharArrayToString(arr []C.char) string {
	b := make([]byte, 0, len(arr))
	for _, ch := range arr {
		if ch == 0 {
			break
		}
		b = append(b, byte(ch))
	}
	return string(b)
}

func (d *DarwinProcessLookup) lruGet(key procCacheKey) (ProcessInfo, bool) {
	d.lruMu.Lock()
	defer d.lruMu.Unlock()
	if elem, ok := d.lruMap[key]; ok {
		d.lruList.MoveToFront(elem)
		return elem.Value.(*procLRUEntry).info, true
	}
	return ProcessInfo{}, false
}

func (d *DarwinProcessLookup) lruPut(key procCacheKey, info ProcessInfo) {
	d.lruMu.Lock()
	defer d.lruMu.Unlock()
	if elem, ok := d.lruMap[key]; ok {
		d.lruList.MoveToFront(elem)
		elem.Value.(*procLRUEntry).info = info
		return
	}
	if d.lruList.Len() >= d.lruCap {
		back := d.lruList.Back()
		if back != nil {
			d.lruList.Remove(back)
			delete(d.lruMap, back.Value.(*procLRUEntry).key)
		}
	}
	elem := d.lruList.PushFront(&procLRUEntry{key: key, info: info})
	d.lruMap[key] = elem
}
