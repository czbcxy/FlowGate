//go:build windows

// Windows physical-interface socket binder and routing-loop circuit breaker (M2):
//   - IP_UNICAST_IF / IPV6_UNICAST_IF (both sockopt 31) pin outbound sockets to
//     the primary physical uplink — the Windows analogue of macOS IP_BOUND_IF.
//     Documented byte-order asymmetry: the IPv4 variant takes the interface
//     index in NETWORK byte order, the IPv6 variant in HOST byte order.
//   - NotifyRouteChange2 (overlapped callback via windows.NewCallback) drives
//     primary-uplink tracking, cancelled by CancelMibChangeNotify2 on Close —
//     the Windows analogue of the darwin AF_ROUTE watcher.
//   - Primary interface selection: GetBestInterfaceEx against a literal public
//     destination gives the route-serving ifIndex; GetAdaptersAddresses
//     classification filters virtual interfaces (IF_TYPE_SOFTWARE_LOOPBACK=24,
//     IF_TYPE_TUNNEL=131, and Wintun/FlowGate adapter names) instead of the
//     darwin name-prefix blacklist.
//   - IsSelfPID self-connection circuit breaker is unchanged from M1.
package platform

import (
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// IP_UNICAST_IF / IPV6_UNICAST_IF are not defined in x/sys/windows.
	ipUnicastIf   = 31 // IPPROTO_IP
	ipv6UnicastIf = 31 // IPPROTO_IPV6

	winAFUnspec uint16 = 0 // NotifyRouteChange2 family
)

// windowsAdapter is the distilled per-adapter view used by primary-interface
// selection (mirrors net.Interface + IfType/OperStatus).
type windowsAdapter struct {
	ifIndex4     uint32
	ifIndex6     uint32
	friendlyName string
	description  string
	ifType       uint32
	up           bool
	hasUnicast   bool
}

// windowsSocketBinder pins outbound sockets to the active physical uplink
// interface via IP_UNICAST_IF / IPV6_UNICAST_IF and follows uplink changes via
// NotifyRouteChange2.
type windowsSocketBinder struct {
	selfPID    int32
	overrideIf string

	mu     sync.RWMutex
	ifName string
	ifIdx  int

	closed        atomic.Bool
	done          chan struct{}
	changed       chan struct{}
	notifyHandle  windows.Handle
	notifyPending bool
	wg            sync.WaitGroup

	// Injectable seams for unit tests.
	listAdapters func() ([]windowsAdapter, error)
	bestIfIndex  func(dest netip.Addr) (uint32, error)
}

// NewSocketBinder constructs a Windows SocketBinder. If overrideIf is
// non-empty, sockets are always pinned to that interface (matched by friendly
// name, e.g. "Ethernet"); otherwise the primary physical uplink is tracked
// automatically via GetBestInterfaceEx + NotifyRouteChange2.
func NewSocketBinder(overrideIf string) (SocketBinder, error) {
	b := &windowsSocketBinder{
		selfPID:      int32(os.Getpid()),
		overrideIf:   strings.TrimSpace(overrideIf),
		done:         make(chan struct{}),
		changed:      make(chan struct{}, 1),
		listAdapters: listWindowsAdapters,
		bestIfIndex:  bestInterfaceIndex,
	}
	b.refreshPrimaryInterface()

	if b.overrideIf == "" {
		b.startRouteWatcher()
	}
	return b, nil
}

// IsSelfPID returns true if pid belongs to the current FlowGate daemon process,
// used as a loop-prevention circuit breaker when TUN mode intercepts packets.
func (b *windowsSocketBinder) IsSelfPID(pid int32) bool {
	return pid > 0 && pid == b.selfPID
}

// PrimaryInterface returns the currently tracked physical uplink interface
// friendly name and IPv4 ifIndex.
func (b *windowsSocketBinder) PrimaryInterface() (string, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.ifName, b.ifIdx
}

// BindControl is a net.Dialer.Control callback that sets IP_UNICAST_IF /
// IPV6_UNICAST_IF on outbound sockets targeting non-loopback addresses.
func (b *windowsSocketBinder) BindControl(network, address string, c syscall.RawConn) error {
	// Never bind loopback dials to a physical NIC; local proxies and tests dial
	// 127.0.0.1 / ::1.
	if host, _, err := net.SplitHostPort(address); err == nil {
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
			return nil
		}
	}

	_, ifIdx := b.PrimaryInterface()
	if ifIdx <= 0 {
		return nil
	}

	var sockErr error
	err := c.Control(func(fd uintptr) {
		s := windows.Handle(fd)
		switch {
		case strings.HasSuffix(network, "4"):
			// IP_UNICAST_IF takes the ifIndex in NETWORK byte order.
			sockErr = windows.SetsockoptInt(s, windows.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(uint32(ifIdx))))
		case strings.HasSuffix(network, "6"):
			// IPV6_UNICAST_IF takes the ifIndex in HOST byte order.
			sockErr = windows.SetsockoptInt(s, windows.IPPROTO_IPV6, ipv6UnicastIf, ifIdx)
		default:
			// Dual-stack or unspecified family: try IPv4 first, then IPv6.
			if err4 := windows.SetsockoptInt(s, windows.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(uint32(ifIdx)))); err4 != nil {
				sockErr = windows.SetsockoptInt(s, windows.IPPROTO_IPV6, ipv6UnicastIf, ifIdx)
			}
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

// Close cancels the NotifyRouteChange2 registration and stops the watcher.
func (b *windowsSocketBinder) Close() error {
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(b.done)
	b.mu.Lock()
	if b.notifyPending && b.notifyHandle != 0 {
		_ = windows.CancelMibChangeNotify2(b.notifyHandle)
		b.notifyPending = false
	}
	b.mu.Unlock()
	b.wg.Wait()
	return nil
}

func (b *windowsSocketBinder) refreshPrimaryInterface() {
	if b.overrideIf != "" {
		if iface, err := net.InterfaceByName(b.overrideIf); err == nil {
			b.mu.Lock()
			b.ifName = iface.Name
			b.ifIdx = iface.Index
			b.mu.Unlock()
		}
		return
	}

	adapters, err := b.listAdapters()
	if err != nil {
		return
	}
	var bestIdx uint32
	if idx, err := b.bestIfIndex(netip.MustParseAddr("8.8.8.8")); err == nil {
		bestIdx = idx
	}
	if name, idx, ok := choosePrimaryAdapter(bestIdx, adapters); ok {
		b.mu.Lock()
		b.ifName = name
		b.ifIdx = idx
		b.mu.Unlock()
	}
}

// choosePrimaryAdapter picks the physical uplink: the GetBestInterfaceEx winner
// when it is a usable physical adapter, otherwise the first usable physical
// adapter. Kept pure so unit tests can exercise every branch offline.
func choosePrimaryAdapter(bestIdx uint32, adapters []windowsAdapter) (string, int, bool) {
	usable := func(a windowsAdapter) bool {
		if !a.up || !a.hasUnicast {
			return false
		}
		if a.ifType == windows.IF_TYPE_SOFTWARE_LOOPBACK || a.ifType == windows.IF_TYPE_TUNNEL {
			return false
		}
		nameDesc := strings.ToLower(a.friendlyName + " " + a.description)
		if strings.Contains(nameDesc, "wintun") || strings.Contains(nameDesc, "flowgate") {
			return false
		}
		return a.ifIndex4 != 0
	}
	for _, a := range adapters {
		if (a.ifIndex4 == bestIdx || a.ifIndex6 == bestIdx) && usable(a) {
			return a.friendlyName, int(a.ifIndex4), true
		}
	}
	for _, a := range adapters {
		if usable(a) {
			return a.friendlyName, int(a.ifIndex4), true
		}
	}
	return "", 0, false
}

// bestInterfaceIndex resolves the ifIndex serving a route to dest via
// iphlpapi GetBestInterfaceEx.
func bestInterfaceIndex(dest netip.Addr) (uint32, error) {
	var idx uint32
	if dest.Is4() || dest.Is4In6() {
		var a [4]byte
		if dest.Is4() {
			a = dest.As4()
		} else {
			a = dest.Unmap().As4()
		}
		sa := &windows.SockaddrInet4{Addr: a}
		if err := windows.GetBestInterfaceEx(sa, &idx); err != nil {
			return 0, err
		}
		return idx, nil
	}
	var a16 [16]byte
	a16 = dest.As16()
	sa := &windows.SockaddrInet6{Addr: a16}
	if err := windows.GetBestInterfaceEx(sa, &idx); err != nil {
		return 0, err
	}
	return idx, nil
}

// listWindowsAdapters enumerates adapters via GetAdaptersAddresses with the
// grow-on-buffer-overflow contract.
func listWindowsAdapters() ([]windowsAdapter, error) {
	var size uint32 = 16 * 1024
	var buf []byte
	ok := false
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(
			windows.AF_UNSPEC,
			0,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
			&size,
		)
		if err == nil {
			ok = true
			break
		}
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("platform: GetAdaptersAddresses keeps growing past %d retries", 4)
	}

	var out []windowsAdapter
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		a := windowsAdapter{
			ifIndex4:     aa.IfIndex,
			ifIndex6:     aa.Ipv6IfIndex,
			friendlyName: windows.UTF16PtrToString(aa.FriendlyName),
			description:  windows.UTF16PtrToString(aa.Description),
			ifType:       aa.IfType,
			up:           aa.OperStatus == windows.IfOperStatusUp,
			hasUnicast:   aa.FirstUnicastAddress != nil,
		}
		out = append(out, a)
	}
	return out, nil
}

// startRouteWatcher registers NotifyRouteChange2 (AF_UNSPEC — the callback
// fires on either family's route change) and refreshes the primary interface
// on each notification. Cancelled by CancelMibChangeNotify2 in Close.
func (b *windowsSocketBinder) startRouteWatcher() {
	cb := windows.NewCallback(func(callerCtx, row, notifType uintptr) {
		select {
		case b.changed <- struct{}{}:
		default:
		}
	})
	var handle windows.Handle
	if err := windows.NotifyRouteChange2(winAFUnspec, cb, nil, false, &handle); err != nil {
		return
	}
	b.mu.Lock()
	b.notifyHandle = handle
	b.notifyPending = true
	b.mu.Unlock()

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			select {
			case <-b.done:
				return
			case <-b.changed:
				if !b.closed.Load() {
					b.refreshPrimaryInterface()
				}
			}
		}
	}()
}
