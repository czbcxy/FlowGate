//go:build darwin

// Clean-room macOS utun virtual interface & split-mask routing implementation
// following Apple SDK headers:
//   - <net/if_utun.h> (UTUN_CONTROL_NAME, UTUN_OPT_IFNAME)
//   - <sys/kern_control.h> (CTLIOCGINFO, struct ctl_info, struct sockaddr_ctl)
//   - <sys/sys_domain.h> (PF_SYSTEM, SYSPROTO_CONTROL, AF_SYS_CONTROL)
//   - RFC 1918 private network bypass routing
package platform

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

const (
	utunControlName = "com.apple.net.utun_control"
	sysprotoControl = 2 // SYSPROTO_CONTROL from <sys/sys_domain.h>
	utunOptIfName   = 2 // UTUN_OPT_IFNAME from <net/if_utun.h>
	utunHeaderLen   = 4
)

type installedRoute struct {
	family string // "-inet" or "-inet6"
	cidr   string
}

// DarwinTunDevice wraps a macOS kernel utun control socket and its managed routes.
type DarwinTunDevice struct {
	fd     int
	name   string
	mtu    int
	closed atomic.Bool

	routeMu sync.Mutex
	routes  []installedRoute
}

// OpenTun opens a macOS utun interface via PF_SYSTEM + SYSPROTO_CONTROL + com.apple.net.utun_control.
// If cfg.InterfaceName is empty, the kernel assigns the next available utunN.
func OpenTun(cfg TunConfig) (TunDevice, error) {
	if cfg.MTU <= 0 {
		cfg.MTU = 1500
	}

	unit := uint32(0)
	if cfg.InterfaceName != "" {
		if !strings.HasPrefix(cfg.InterfaceName, "utun") {
			return nil, fmt.Errorf("platform: macOS utun name must start with 'utun', got %q", cfg.InterfaceName)
		}
		numStr := strings.TrimPrefix(cfg.InterfaceName, "utun")
		n, err := strconv.Atoi(numStr)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("platform: invalid utun interface name %q", cfg.InterfaceName)
		}
		// macOS sockaddr_ctl.sc_unit is 1-based for utun0 (sc_unit = N + 1).
		unit = uint32(n + 1)
	}

	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("platform: open AF_SYSTEM socket: %w", err)
	}
	unix.CloseOnExec(fd)

	ctlInfo := &unix.CtlInfo{}
	copy(ctlInfo.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, ctlInfo); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("platform: ioctl CTLIOCGINFO(%s): %w", utunControlName, err)
	}

	addr := &unix.SockaddrCtl{
		ID:   ctlInfo.Id,
		Unit: unit,
	}
	if err := unix.Connect(fd, addr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("platform: connect utun control socket: %w", err)
	}

	ifName, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfName)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("platform: getsockopt UTUN_OPT_IFNAME: %w", err)
	}
	ifName = strings.TrimRight(ifName, "\x00")

	return &DarwinTunDevice{
		fd:   fd,
		name: ifName,
		mtu:  cfg.MTU,
	}, nil
}

func (t *DarwinTunDevice) Name() string { return t.name }
func (t *DarwinTunDevice) MTU() int     { return t.mtu }

// ReadPacket reads a single L3 IP packet from utun, stripping the 4-byte BSD AF header.
func (t *DarwinTunDevice) ReadPacket(buf []byte) (int, error) {
	if t.closed.Load() {
		return 0, errors.New("platform: utun device closed")
	}
	tmp := make([]byte, len(buf)+utunHeaderLen)
	n, err := unix.Read(t.fd, tmp)
	if err != nil {
		return 0, err
	}
	if n <= utunHeaderLen {
		return 0, nil
	}
	copied := copy(buf, tmp[utunHeaderLen:n])
	return copied, nil
}

// WritePacket writes a raw IPv4 or IPv6 packet to utun, prepending the 4-byte BSD AF header.
func (t *DarwinTunDevice) WritePacket(pkt []byte) (int, error) {
	if t.closed.Load() {
		return 0, errors.New("platform: utun device closed")
	}
	if len(pkt) == 0 {
		return 0, nil
	}
	var family uint32
	switch pkt[0] >> 4 {
	case 4:
		family = unix.AF_INET
	case 6:
		family = unix.AF_INET6
	default:
		return 0, fmt.Errorf("platform: unsupported IP version %d", pkt[0]>>4)
	}

	frame := make([]byte, utunHeaderLen+len(pkt))
	binary.BigEndian.PutUint32(frame[0:utunHeaderLen], family)
	copy(frame[utunHeaderLen:], pkt)
	n, err := unix.Write(t.fd, frame)
	if err != nil {
		return 0, err
	}
	if n <= utunHeaderLen {
		return 0, nil
	}
	return n - utunHeaderLen, nil
}

// ConfigureRoutes brings the utun interface up, installs split-mask default routes
// (0.0.0.0/1 + 128.0.0.0/1) through utun, and pins RFC 1918 + custom bypass CIDRs
// to the physical gateway so LAN traffic never enters the TUN loop.
func (t *DarwinTunDevice) ConfigureRoutes(cfg TunConfig) error {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()

	if cfg.IPv4CIDR != "" {
		pfx, err := netip.ParsePrefix(cfg.IPv4CIDR)
		if err != nil || !pfx.Addr().Is4() {
			return fmt.Errorf("platform: invalid utun IPv4 CIDR %q", cfg.IPv4CIDR)
		}
		ip := pfx.Addr().String()
		mtuStr := strconv.Itoa(t.mtu)
		if err := runCmd("ifconfig", t.name, "inet", ip, ip, "mtu", mtuStr, "up"); err != nil {
			return fmt.Errorf("platform: ifconfig %s inet %s: %w", t.name, ip, err)
		}
		if err := runCmd("route", "-n", "add", "-net", cfg.IPv4CIDR, "-interface", t.name); err == nil {
			t.routes = append(t.routes, installedRoute{family: "-inet", cidr: cfg.IPv4CIDR})
		}
	}

	if cfg.IPv6CIDR != "" {
		pfx, err := netip.ParsePrefix(cfg.IPv6CIDR)
		if err != nil || !pfx.Addr().Is6() {
			return fmt.Errorf("platform: invalid utun IPv6 CIDR %q", cfg.IPv6CIDR)
		}
		if err := runCmd("ifconfig", t.name, "inet6", pfx.String(), "up"); err != nil {
			return fmt.Errorf("platform: ifconfig %s inet6 %s: %w", t.name, pfx.String(), err)
		}
	}

	if !cfg.AutoRoute {
		return nil
	}

	// Install RFC 1918 and custom bypass routes over the physical gateway BEFORE
	// taking over default split-mask routes so local LAN sessions stay uninterrupted.
	var bypass []string
	if cfg.BypassRFC1918 {
		bypass = append(bypass, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
	}
	bypass = append(bypass, cfg.BypassCIDRs...)

	gw4 := cfg.PhysicalGW4
	if gw4 == "" {
		gw4, _ = detectDefaultGateway4()
	}
	for _, cidr := range bypass {
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		if pfx.Addr().Is4() && gw4 != "" {
			if err := runCmd("route", "-n", "add", "-net", pfx.String(), gw4); err == nil {
				t.routes = append(t.routes, installedRoute{family: "-inet", cidr: pfx.String()})
			}
		} else if pfx.Addr().Is6() && cfg.PhysicalGW6 != "" {
			if err := runCmd("route", "-n", "add", "-inet6", "-net", pfx.String(), cfg.PhysicalGW6); err == nil {
				t.routes = append(t.routes, installedRoute{family: "-inet6", cidr: pfx.String()})
			}
		}
	}

	// Split-mask IPv4 default hijack (0.0.0.0/1 + 128.0.0.0/1) overrides default route
	// cleanly without mutating macOS's underlying default gateway entry.
	for _, split := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := runCmd("route", "-n", "add", "-net", split, "-interface", t.name); err != nil {
			_ = t.cleanupRoutesLocked()
			return fmt.Errorf("platform: install split route %s: %w", split, err)
		}
		t.routes = append(t.routes, installedRoute{family: "-inet", cidr: split})
	}

	if cfg.IPv6CIDR != "" {
		for _, split6 := range []string{"::/1", "8000::/1"} {
			if err := runCmd("route", "-n", "add", "-inet6", "-net", split6, "-interface", t.name); err == nil {
				t.routes = append(t.routes, installedRoute{family: "-inet6", cidr: split6})
			}
		}
	}
	return nil
}

// CleanupRoutes removes all routes installed by ConfigureRoutes in reverse order.
func (t *DarwinTunDevice) CleanupRoutes() error {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()
	return t.cleanupRoutesLocked()
}

func (t *DarwinTunDevice) cleanupRoutesLocked() error {
	var firstErr error
	for i := len(t.routes) - 1; i >= 0; i-- {
		r := t.routes[i]
		args := []string{"-n", "delete"}
		if r.family == "-inet6" {
			args = append(args, "-inet6")
		}
		args = append(args, "-net", r.cidr)
		if err := runCmd("route", args...); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	t.routes = nil
	return firstErr
}

// Close cleans up installed routes and closes the underlying utun control descriptor.
func (t *DarwinTunDevice) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = t.CleanupRoutes()
	return unix.Close(t.fd)
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func detectDefaultGateway4() (string, string) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return "", ""
	}
	var gw, iface string
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "gateway:") {
			gw = strings.TrimSpace(strings.TrimPrefix(trimmed, "gateway:"))
		} else if strings.HasPrefix(trimmed, "interface:") {
			iface = strings.TrimSpace(strings.TrimPrefix(trimmed, "interface:"))
		}
	}
	return gw, iface
}
