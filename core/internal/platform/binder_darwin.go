//go:build darwin

// Clean-room macOS physical-interface socket binder and routing-loop circuit breaker:
//   - <netinet/in.h> IP_BOUND_IF (25)
//   - <netinet6/in6.h> IPV6_BOUND_IF (125)
//   - <net/route.h> AF_ROUTE socket for automatic physical primary interface tracking
package platform

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// DarwinSocketBinder pins outbound sockets to the active physical uplink interface
// via IP_BOUND_IF / IPV6_BOUND_IF and monitors AF_ROUTE events for uplink changes.
type DarwinSocketBinder struct {
	selfPID    int32
	overrideIf string

	mu     sync.RWMutex
	ifName string
	ifIdx  int

	closed  atomic.Bool
	wakeR   int
	wakeW   int
	routeFD int
	wg      sync.WaitGroup
}

// NewSocketBinder constructs a macOS SocketBinder. If overrideIf is non-empty,
// sockets are always pinned to that interface; otherwise AF_ROUTE auto-tracks the
// primary physical uplink (e.g., en0).
func NewSocketBinder(overrideIf string) (SocketBinder, error) {
	b := &DarwinSocketBinder{
		selfPID:    int32(os.Getpid()),
		overrideIf: strings.TrimSpace(overrideIf),
		wakeR:      -1,
		wakeW:      -1,
		routeFD:    -1,
	}
	b.refreshPrimaryInterface()

	if b.overrideIf == "" {
		b.startRouteWatcher()
	}
	return b, nil
}

// IsSelfPID returns true if pid belongs to the current FlowGate daemon process,
// used as a loop-prevention circuit breaker when TUN mode intercepts packets.
func (b *DarwinSocketBinder) IsSelfPID(pid int32) bool {
	return pid > 0 && pid == b.selfPID
}

// PrimaryInterface returns the currently tracked physical uplink interface name and index.
func (b *DarwinSocketBinder) PrimaryInterface() (string, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.ifName, b.ifIdx
}

// BindControl is a net.Dialer.Control callback that sets IP_BOUND_IF / IPV6_BOUND_IF
// on outbound sockets targeting non-loopback addresses.
func (b *DarwinSocketBinder) BindControl(network, address string, c syscall.RawConn) error {
	// Never bind loopback dials to a physical NIC; local proxies and tests dial 127.0.0.1 / ::1.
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
		switch {
		case strings.HasSuffix(network, "4"):
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifIdx)
		case strings.HasSuffix(network, "6"):
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifIdx)
		default:
			// Dual-stack or unspecified family: apply IP_BOUND_IF best-effort.
			if err4 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifIdx); err4 != nil {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, ifIdx)
			}
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

// Close stops the AF_ROUTE watcher goroutine and closes file descriptors.
func (b *DarwinSocketBinder) Close() error {
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	if b.wakeW >= 0 {
		_, _ = unix.Write(b.wakeW, []byte{1})
	}
	b.wg.Wait()
	if b.routeFD >= 0 {
		_ = unix.Close(b.routeFD)
		b.routeFD = -1
	}
	if b.wakeR >= 0 {
		_ = unix.Close(b.wakeR)
		b.wakeR = -1
	}
	if b.wakeW >= 0 {
		_ = unix.Close(b.wakeW)
		b.wakeW = -1
	}
	return nil
}

func (b *DarwinSocketBinder) refreshPrimaryInterface() {
	if b.overrideIf != "" {
		if iface, err := net.InterfaceByName(b.overrideIf); err == nil {
			b.mu.Lock()
			b.ifName = iface.Name
			b.ifIdx = iface.Index
			b.mu.Unlock()
		}
		return
	}

	// Prefer the interface serving the system default route if it is physical (not utun/lo).
	_, defaultIf := detectDefaultGateway4()
	if defaultIf != "" && !isVirtualInterfaceName(defaultIf) {
		if iface, err := net.InterfaceByName(defaultIf); err == nil && (iface.Flags&net.FlagUp) != 0 {
			b.mu.Lock()
			b.ifName = iface.Name
			b.ifIdx = iface.Index
			b.mu.Unlock()
			return
		}
	}

	// Fallback: scan up non-loopback physical interfaces with an assigned unicast address.
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		if isVirtualInterfaceName(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) == 0 {
			continue
		}
		b.mu.Lock()
		b.ifName = iface.Name
		b.ifIdx = iface.Index
		b.mu.Unlock()
		return
	}
}

func isVirtualInterfaceName(name string) bool {
	for _, pfx := range []string{"utun", "lo", "awdl", "llw", "bridge", "ap", "gif", "stf", "anpi", "vh"} {
		if strings.HasPrefix(name, pfx) {
			return true
		}
	}
	return false
}

func (b *DarwinSocketBinder) startRouteWatcher() {
	rfd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return
	}
	unix.CloseOnExec(rfd)
	_ = unix.SetNonblock(rfd, true)

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		_ = unix.Close(rfd)
		return
	}
	unix.CloseOnExec(pipeFDs[0])
	unix.CloseOnExec(pipeFDs[1])
	_ = unix.SetNonblock(pipeFDs[0], true)

	b.routeFD = rfd
	b.wakeR = pipeFDs[0]
	b.wakeW = pipeFDs[1]

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		buf := make([]byte, 4096)
		fds := []unix.PollFd{
			{Fd: int32(rfd), Events: unix.POLLIN},
			{Fd: int32(pipeFDs[0]), Events: unix.POLLIN},
		}
		for !b.closed.Load() {
			n, err := unix.Poll(fds, -1)
			if err != nil {
				if err == unix.EINTR {
					continue
				}
				return
			}
			if n <= 0 {
				continue
			}
			if fds[1].Revents&unix.POLLIN != 0 {
				return
			}
			if fds[0].Revents&unix.POLLIN != 0 {
				rn, rerr := unix.Read(rfd, buf)
				if rerr == nil && rn >= 4 {
					msgType := buf[3] // rt_msghdr.rtm_type on Darwin
					switch msgType {
					case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE,
						unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO:
						b.refreshPrimaryInterface()
					}
				}
			}
		}
	}()
}
