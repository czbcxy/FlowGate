//go:build windows

// Windows physical-interface socket binder and routing-loop circuit breaker (M2/M3):
//   - IP_UNICAST_IF / IPV6_UNICAST_IF (both sockopt 31) pin outbound sockets to
//     the primary physical uplink — the Windows analogue of macOS IP_BOUND_IF.
//     Documented byte-order asymmetry: the IPv4 variant takes the interface
//     index in NETWORK byte order, the IPv6 variant in HOST byte order.
//     IPv4 and IPv6 interface indices (ifIdx4 / ifIdx6) are tracked separately
//     so IPv6 sockets never misuse an IPv4 interface index.
//   - NotifyRouteChange2 (overlapped callback via windows.NewCallback) drives
//     primary-uplink tracking, cancelled by CancelMibChangeNotify2 on Close —
//     the Windows analogue of the darwin AF_ROUTE watcher.
//   - Primary interface selection queries iphlpapi.dll GetIpForwardTable2
//     (AF_INET and AF_INET6, freeing each table with FreeMibTable) for default
//     routes (DestinationPrefix.PrefixLength == 0, i.e., 0.0.0.0/0 and ::/0),
//     ignoring split-mask /1 TUN hijack routes. Routes are joined with
//     GetAdaptersAddresses and ranked by effective metric (route Metric +
//     interface Metric), excluding loopback, tunnel, Wintun/FlowGate, and
//     hypervisor/virtual switch adapters (falling back to virtual switches only
//     when no physical uplink exists).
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
// selection (mirrors GetAdaptersAddresses fields).
type windowsAdapter struct {
	ifIndex4     uint32
	ifIndex6     uint32
	luid         uint64
	friendlyName string
	description  string
	ifType       uint32
	ipv4Metric   uint32
	ipv6Metric   uint32
	up           bool
	hasUnicast   bool
}

// windowsRoute is the distilled view of a MIB_IPFORWARD_ROW2 entry returned by
// GetIpForwardTable2.
type windowsRoute struct {
	family       uint16 // windows.AF_INET or windows.AF_INET6
	ifIndex      uint32
	luid         uint64
	prefixLength uint8
	metric       uint32
	loopback     bool
	nextHop      netip.Addr
}

// virtualSwitchKeywords identifies common hypervisor / container / virtual
// switch NICs that should be deprioritized below physical uplinks.
var virtualSwitchKeywords = []string{
	"vethernet",
	"hyper-v",
	"wsl",
	"docker",
	"vmware",
	"virtualbox",
	"vbox",
	"virtual ethernet",
	"virtual switch",
	"tap-windows",
	"tailscale",
	"zerotier",
	"wireguard",
	"nordlynx",
	"npcap",
	"teredo",
	"isatap",
	"6to4",
}

// windowsSocketBinder pins outbound sockets to the active physical uplink
// interface via IP_UNICAST_IF / IPV6_UNICAST_IF and follows uplink changes via
// NotifyRouteChange2.
type windowsSocketBinder struct {
	selfPID    int32
	overrideIf string

	mu     sync.RWMutex
	ifName string
	ifIdx4 int
	ifIdx6 int

	closed        atomic.Bool
	done          chan struct{}
	changed       chan struct{}
	notifyHandle  windows.Handle
	notifyPending bool
	wg            sync.WaitGroup

	// Injectable seams for unit tests.
	listAdapters func() ([]windowsAdapter, error)
	listRoutes   func() ([]windowsRoute, error)
	setSockopt   func(s windows.Handle, level, opt, val int) error
}

// NewSocketBinder constructs a Windows SocketBinder. If overrideIf is
// non-empty, sockets are always pinned to that interface (matched by friendly
// name, e.g. "Ethernet"); otherwise the primary physical uplink is tracked
// automatically via GetIpForwardTable2 + NotifyRouteChange2.
func NewSocketBinder(overrideIf string) (SocketBinder, error) {
	b := &windowsSocketBinder{
		selfPID:      int32(os.Getpid()),
		overrideIf:   strings.TrimSpace(overrideIf),
		done:         make(chan struct{}),
		changed:      make(chan struct{}, 1),
		listAdapters: listWindowsAdapters,
		listRoutes:   listWindowsDefaultRoutes,
		setSockopt:   windows.SetsockoptInt,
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
// friendly name and IPv4 ifIndex (SocketBinder contract).
func (b *windowsSocketBinder) PrimaryInterface() (string, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.ifName, b.ifIdx4
}

// primaryInterfaces returns the tracked uplink name alongside separate IPv4
// and IPv6 interface indices.
func (b *windowsSocketBinder) primaryInterfaces() (string, int, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.ifName, b.ifIdx4, b.ifIdx6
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

	_, ifIdx4, ifIdx6 := b.primaryInterfaces()
	if ifIdx4 <= 0 && ifIdx6 <= 0 {
		return nil
	}

	isV4Only := strings.HasSuffix(network, "4")
	isV6Only := strings.HasSuffix(network, "6")
	if isV4Only && ifIdx4 <= 0 {
		return nil
	}
	if isV6Only && ifIdx6 <= 0 {
		// Safely skip IPV6_UNICAST_IF when no IPv6 interface index is available;
		// never misuse the IPv4 interface index on an IPv6 socket.
		return nil
	}

	setOpt := b.setSockopt
	if setOpt == nil {
		setOpt = windows.SetsockoptInt
	}

	var sockErr error
	err := c.Control(func(fd uintptr) {
		s := windows.Handle(fd)
		switch {
		case isV4Only:
			// IP_UNICAST_IF takes the ifIndex in NETWORK byte order.
			sockErr = setOpt(s, windows.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(uint32(ifIdx4))))
		case isV6Only:
			// IPV6_UNICAST_IF takes the ifIndex in HOST byte order.
			sockErr = setOpt(s, windows.IPPROTO_IPV6, ipv6UnicastIf, ifIdx6)
		default:
			// Dual-stack or unspecified family: bind IPv4 when available,
			// falling back to IPv6 only when ifIdx6 > 0.
			if ifIdx4 > 0 {
				if err4 := setOpt(s, windows.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(uint32(ifIdx4)))); err4 != nil {
					if ifIdx6 > 0 {
						sockErr = setOpt(s, windows.IPPROTO_IPV6, ipv6UnicastIf, ifIdx6)
					} else {
						sockErr = err4
					}
				}
			} else if ifIdx6 > 0 {
				sockErr = setOpt(s, windows.IPPROTO_IPV6, ipv6UnicastIf, ifIdx6)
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
		if b.listAdapters != nil {
			if adapters, err := b.listAdapters(); err == nil {
				for _, a := range adapters {
					if strings.EqualFold(a.friendlyName, b.overrideIf) {
						b.mu.Lock()
						b.ifName = a.friendlyName
						b.ifIdx4 = int(a.ifIndex4)
						b.ifIdx6 = int(a.ifIndex6)
						b.mu.Unlock()
						return
					}
				}
			}
		}
		if iface, err := net.InterfaceByName(b.overrideIf); err == nil {
			b.mu.Lock()
			b.ifName = iface.Name
			b.ifIdx4 = iface.Index
			b.ifIdx6 = 0
			b.mu.Unlock()
		}
		return
	}

	adapters, err := b.listAdapters()
	if err != nil {
		return
	}
	var routes []windowsRoute
	if b.listRoutes != nil {
		if rs, rerr := b.listRoutes(); rerr == nil {
			routes = rs
		}
	}
	if name, idx4, idx6, ok := choosePrimaryAdapter(routes, adapters); ok {
		b.mu.Lock()
		b.ifName = name
		b.ifIdx4 = idx4
		b.ifIdx6 = idx6
		b.mu.Unlock()
	}
}

// isHardExcludedAdapter returns true for interfaces that must never be used as
// the outbound physical uplink (down, no unicast address, loopback, tunnel,
// Wintun/FlowGate adapters, or adapters with neither IPv4 nor IPv6 index).
func isHardExcludedAdapter(a windowsAdapter) bool {
	if !a.up || !a.hasUnicast {
		return true
	}
	if a.ifType == windows.IF_TYPE_SOFTWARE_LOOPBACK || a.ifType == windows.IF_TYPE_TUNNEL {
		return true
	}
	nameDesc := strings.ToLower(a.friendlyName + " " + a.description)
	if strings.Contains(nameDesc, "wintun") || strings.Contains(nameDesc, "flowgate") {
		return true
	}
	return a.ifIndex4 == 0 && a.ifIndex6 == 0
}

// isVirtualSwitchAdapter returns true for common virtual switch / hypervisor /
// container / VPN adapters (Hyper-V vEthernet, WSL, Docker, VMware, VirtualBox,
// etc.). These are deprioritized behind physical NICs and only used as a
// fallback when no physical uplink is available.
func isVirtualSwitchAdapter(a windowsAdapter) bool {
	nameDesc := strings.ToLower(a.friendlyName + " " + a.description)
	for _, kw := range virtualSwitchKeywords {
		if strings.Contains(nameDesc, kw) {
			return true
		}
	}
	return false
}

// routeMatchesAdapter reports whether a default route entry targets adapter a
// and returns the corresponding interface metric for the route's address family.
func routeMatchesAdapter(r windowsRoute, a windowsAdapter) (ifMetric uint32, ok bool) {
	if r.luid != 0 && a.luid != 0 && r.luid == a.luid {
		if r.family == uint16(windows.AF_INET6) {
			return a.ipv6Metric, true
		}
		return a.ipv4Metric, true
	}
	switch r.family {
	case uint16(windows.AF_INET):
		if a.ifIndex4 != 0 && r.ifIndex == a.ifIndex4 {
			return a.ipv4Metric, true
		}
	case uint16(windows.AF_INET6):
		if a.ifIndex6 != 0 && r.ifIndex == a.ifIndex6 {
			return a.ipv6Metric, true
		}
	default:
		if a.ifIndex4 != 0 && r.ifIndex == a.ifIndex4 {
			return a.ipv4Metric, true
		}
		if a.ifIndex6 != 0 && r.ifIndex == a.ifIndex6 {
			return a.ipv6Metric, true
		}
	}
	return 0, false
}

// choosePrimaryAdapter selects the best outbound uplink from the route table
// and adapter list, returning (friendlyName, ifIdx4, ifIdx6, ok).
//
// Selection tiers (each tier picks the lowest effective metric = route Metric +
// interface Metric, ignoring any non-default route with prefixLength != 0 such
// as wintun /1 split-mask routes):
//  1. Physical adapter matching a /0 default route (lowest effective metric).
//  2. Physical adapter without a matched route (lowest interface metric;
//     fallback if GetIpForwardTable2 failed or returned empty).
//  3. Virtual-switch adapter (Hyper-V vEthernet / VMware / etc., still
//     excluding loopback/tunnel/wintun/flowgate) matching a /0 default route.
//  4. Virtual-switch adapter without a matched route.
func choosePrimaryAdapter(routes []windowsRoute, adapters []windowsAdapter) (string, int, int, bool) {
	if a, ok := pickBestByDefaultRoute(routes, adapters, false); ok {
		return a.friendlyName, int(a.ifIndex4), int(a.ifIndex6), true
	}
	if a, ok := pickBestByAdapterMetric(adapters, false); ok {
		return a.friendlyName, int(a.ifIndex4), int(a.ifIndex6), true
	}
	if a, ok := pickBestByDefaultRoute(routes, adapters, true); ok {
		return a.friendlyName, int(a.ifIndex4), int(a.ifIndex6), true
	}
	if a, ok := pickBestByAdapterMetric(adapters, true); ok {
		return a.friendlyName, int(a.ifIndex4), int(a.ifIndex6), true
	}
	return "", 0, 0, false
}

func pickBestByDefaultRoute(routes []windowsRoute, adapters []windowsAdapter, allowVirtualSwitch bool) (windowsAdapter, bool) {
	var (
		best          windowsAdapter
		bestMetric    uint64
		bestIsIPv4    bool
		bestHasIPv4If bool
		found         bool
	)
	for _, r := range routes {
		// Strictly consider default routes (0.0.0.0/0 and ::/0) only.
		// Split-mask hijack routes (/1) installed by TUN adapters are ignored.
		if r.prefixLength != 0 || r.loopback {
			continue
		}
		for _, a := range adapters {
			if isHardExcludedAdapter(a) {
				continue
			}
			if !allowVirtualSwitch && isVirtualSwitchAdapter(a) {
				continue
			}
			ifMetric, matched := routeMatchesAdapter(r, a)
			if !matched {
				continue
			}
			effective := uint64(r.metric) + uint64(ifMetric)
			isV4 := r.family != uint16(windows.AF_INET6)
			hasV4 := a.ifIndex4 != 0

			better := !found ||
				effective < bestMetric ||
				(effective == bestMetric && isV4 && !bestIsIPv4) ||
				(effective == bestMetric && isV4 == bestIsIPv4 && hasV4 && !bestHasIPv4If)
			if better {
				best = a
				bestMetric = effective
				bestIsIPv4 = isV4
				bestHasIPv4If = hasV4
				found = true
			}
		}
	}
	return best, found
}

func pickBestByAdapterMetric(adapters []windowsAdapter, allowVirtualSwitch bool) (windowsAdapter, bool) {
	var (
		best       windowsAdapter
		bestMetric uint64
		bestHasV4  bool
		found      bool
	)
	for _, a := range adapters {
		if isHardExcludedAdapter(a) {
			continue
		}
		if !allowVirtualSwitch && isVirtualSwitchAdapter(a) {
			continue
		}
		hasV4 := a.ifIndex4 != 0
		metric := uint64(a.ipv4Metric)
		if !hasV4 {
			metric = uint64(a.ipv6Metric)
		}
		better := !found ||
			(hasV4 && !bestHasV4) ||
			(hasV4 == bestHasV4 && metric < bestMetric)
		if better {
			best = a
			bestMetric = metric
			bestHasV4 = hasV4
			found = true
		}
	}
	return best, found
}

// listWindowsDefaultRoutes queries iphlpapi.dll GetIpForwardTable2 for both
// AF_INET and AF_INET6, frees each returned MIB table via FreeMibTable, and
// returns default routes (DestinationPrefix.PrefixLength == 0).
func listWindowsDefaultRoutes() ([]windowsRoute, error) {
	var (
		out      []windowsRoute
		firstErr error
	)
	for _, family := range []uint16{uint16(windows.AF_INET), uint16(windows.AF_INET6)} {
		var tbl *windows.MibIpForwardTable2
		if err := windows.GetIpForwardTable2(family, &tbl); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if tbl == nil {
			continue
		}
		rows := tbl.Rows()
		for i := range rows {
			row := &rows[i]
			if row.DestinationPrefix.PrefixLength != 0 {
				continue
			}
			nh, _ := rawSockaddrInetToAddr(&row.NextHop)
			out = append(out, windowsRoute{
				family:       family,
				ifIndex:      row.InterfaceIndex,
				luid:         row.InterfaceLuid,
				prefixLength: row.DestinationPrefix.PrefixLength,
				metric:       row.Metric,
				loopback:     row.Loopback != 0,
				nextHop:      nh,
			})
		}
		windows.FreeMibTable(unsafe.Pointer(tbl))
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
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
			luid:         aa.Luid,
			friendlyName: windows.UTF16PtrToString(aa.FriendlyName),
			description:  windows.UTF16PtrToString(aa.Description),
			ifType:       aa.IfType,
			ipv4Metric:   aa.Ipv4Metric,
			ipv6Metric:   aa.Ipv6Metric,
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
	cb := windows.NewCallback(func(callerCtx, row, notifType uintptr) uintptr {
		select {
		case b.changed <- struct{}{}:
		default:
		}
		return 0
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
