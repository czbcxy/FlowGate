//go:build darwin

// Clean-room macOS utun virtual interface & split-mask routing implementation
// following Apple SDK headers:
//   - <net/if_utun.h> (UTUN_CONTROL_NAME, UTUN_OPT_IFNAME)
//   - <sys/kern_control.h> (CTLIOCGINFO, struct ctl_info, struct sockaddr_ctl)
//   - <sys/sys_domain.h> (PF_SYSTEM, SYSPROTO_CONTROL, AF_SYS_CONTROL)
//   - RFC 1918 / RFC 6598 / link-local / multicast bypass routing + crash-safe route state cleanup
package platform

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
	Family string `json:"family"` // "-inet" or "-inet6"
	CIDR   string `json:"cidr"`
}

type routeStateFile struct {
	Interface         string           `json:"interface"`
	PrevIPv4Gateway   string           `json:"prev_ipv4_gateway,omitempty"`
	PrevIPv4Interface string           `json:"prev_ipv4_interface,omitempty"`
	PrevIPv6Gateway   string           `json:"prev_ipv6_gateway,omitempty"`
	PrevIPv6Interface string           `json:"prev_ipv6_interface,omitempty"`
	Routes            []installedRoute `json:"routes"`
}

// DefaultTunBypassCIDRs returns the complete RFC 1918, CGNAT (RFC 6598), link-local,
// ULA, and IPv4/IPv6 multicast ranges that must bypass utun over the physical interface.
func DefaultTunBypassCIDRs() []string {
	return []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"100.64.0.0/10",
		"224.0.0.0/4",
		"fe80::/10",
		"fc00::/7",
		"ff00::/8",
	}
}

// BuildBypassPrefixes constructs the deduplicated, masked list of bypass prefixes for cfg.
func BuildBypassPrefixes(cfg TunConfig) []netip.Prefix {
	var raw []string
	if cfg.BypassRFC1918 {
		raw = append(raw, DefaultTunBypassCIDRs()...)
	}
	raw = append(raw, cfg.BypassCIDRs...)

	seen := make(map[string]bool, len(raw))
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			continue
		}
		masked := pfx.Masked()
		key := masked.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, masked)
	}
	return out
}

// DefaultRouteStatePath returns the crash-recovery route persistence path.
func DefaultRouteStatePath() string {
	if os.Geteuid() == 0 {
		return "/var/run/flowgate-routes.json"
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("flowgate-routes-%d.json", os.Geteuid()))
}

// DarwinTunDevice wraps a macOS kernel utun control socket and its managed routes.
type DarwinTunDevice struct {
	fd     int
	name   string
	mtu    int
	closed atomic.Bool

	routeMu   sync.Mutex
	routes    []installedRoute
	statePath string
	prevGW4   string
	prevIF4   string
	prevGW6   string
	prevIF6   string
	cmdRunner func(name string, args ...string) error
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

	statePath := cfg.StatePath
	if statePath == "" {
		statePath = DefaultRouteStatePath()
	}

	return &DarwinTunDevice{
		fd:        fd,
		name:      ifName,
		mtu:       cfg.MTU,
		statePath: statePath,
		cmdRunner: runCmd,
	}, nil
}

func (t *DarwinTunDevice) Name() string { return t.name }
func (t *DarwinTunDevice) MTU() int     { return t.mtu }

func (t *DarwinTunDevice) execCmd(name string, args ...string) error {
	if t.cmdRunner != nil {
		return t.cmdRunner(name, args...)
	}
	return runCmd(name, args...)
}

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

// ConfigureRoutes cleans up any stale routes persisted from a prior abnormal exit,
// brings the utun interface up, installs normalized bypass routes, and installs split-mask
// IPv4/IPv6 default routes with full rollback on error.
func (t *DarwinTunDevice) ConfigureRoutes(cfg TunConfig) error {
	t.routeMu.Lock()
	defer t.routeMu.Unlock()

	if cfg.StatePath != "" {
		t.statePath = cfg.StatePath
	} else if t.statePath == "" {
		t.statePath = DefaultRouteStatePath()
	}

	// P1-6: Recover and clean any dirty routes left behind by an abnormal crash/SIGKILL.
	t.cleanupStaleStateLocked()

	// Snapshot the pre-takeover default gateways into the persisted route state so
	// the emergency network restore script can verify or reinstate the real
	// default route after FlowGate's split-mask hijack is torn down.
	if cfg.PhysicalGW4 != "" {
		t.prevGW4 = cfg.PhysicalGW4
	} else {
		t.prevGW4, t.prevIF4 = detectDefaultGateway4()
	}
	if cfg.PhysicalGW6 != "" {
		t.prevGW6 = cfg.PhysicalGW6
	} else {
		t.prevGW6, t.prevIF6 = detectDefaultGateway6()
	}

	if cfg.IPv4CIDR != "" {
		pfx, err := netip.ParsePrefix(cfg.IPv4CIDR)
		if err != nil || !pfx.Addr().Is4() {
			return fmt.Errorf("platform: invalid utun IPv4 CIDR %q", cfg.IPv4CIDR)
		}
		ip := pfx.Addr().String()
		maskedCIDR := pfx.Masked().String()
		mtuStr := strconv.Itoa(t.mtu)
		if err := t.execCmd("ifconfig", t.name, "inet", ip, ip, "mtu", mtuStr, "up"); err != nil {
			return fmt.Errorf("platform: ifconfig %s inet %s: %w", t.name, ip, err)
		}
		if err := t.execCmd("route", "-n", "add", "-net", maskedCIDR, "-interface", t.name); err == nil {
			t.routes = append(t.routes, installedRoute{Family: "-inet", CIDR: maskedCIDR})
		}
	}

	if cfg.IPv6CIDR != "" {
		pfx, err := netip.ParsePrefix(cfg.IPv6CIDR)
		if err != nil || !pfx.Addr().Is6() {
			_ = t.cleanupRoutesLocked()
			return fmt.Errorf("platform: invalid utun IPv6 CIDR %q", cfg.IPv6CIDR)
		}
		if err := t.execCmd("ifconfig", t.name, "inet6", pfx.String(), "up"); err != nil {
			_ = t.cleanupRoutesLocked()
			return fmt.Errorf("platform: ifconfig %s inet6 %s: %w", t.name, pfx.String(), err)
		}
	}

	if !cfg.AutoRoute {
		t.persistStateLocked()
		return nil
	}

	// P1-5: Install complete normalized bypass prefixes (RFC 1918 + CGNAT 100.64/10 + link-local
	// + multicast + configured upstream tunnel server IPs) BEFORE split-mask hijacking.
	bypassPrefixes := BuildBypassPrefixes(cfg)

	gw4 := cfg.PhysicalGW4
	if gw4 == "" {
		gw4 = t.prevGW4
	}
	gw6 := cfg.PhysicalGW6
	if gw6 == "" {
		gw6 = t.prevGW6
	}

	for _, pfx := range bypassPrefixes {
		maskedCIDR := pfx.Masked().String()
		if pfx.Addr().Is4() && gw4 != "" {
			if err := t.execCmd("route", "-n", "add", "-net", maskedCIDR, gw4); err == nil {
				t.routes = append(t.routes, installedRoute{Family: "-inet", CIDR: maskedCIDR})
			}
		} else if pfx.Addr().Is6() && gw6 != "" {
			if err := t.execCmd("route", "-n", "add", "-inet6", "-net", maskedCIDR, gw6); err == nil {
				t.routes = append(t.routes, installedRoute{Family: "-inet6", CIDR: maskedCIDR})
			}
		}
	}

	// Split-mask IPv4 default hijack (0.0.0.0/1 + 128.0.0.0/1) overrides default route
	// cleanly without mutating macOS's underlying default gateway entry.
	for _, split := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := t.execCmd("route", "-n", "add", "-net", split, "-interface", t.name); err != nil {
			_ = t.cleanupRoutesLocked()
			return fmt.Errorf("platform: install split route %s: %w", split, err)
		}
		t.routes = append(t.routes, installedRoute{Family: "-inet", CIDR: split})
	}

	// P1-6: IPv6 split-mask installation fails atomically and rolls back just like IPv4.
	if cfg.IPv6CIDR != "" {
		for _, split6 := range []string{"::/1", "8000::/1"} {
			if err := t.execCmd("route", "-n", "add", "-inet6", "-net", split6, "-interface", t.name); err != nil {
				_ = t.cleanupRoutesLocked()
				return fmt.Errorf("platform: install ipv6 split route %s: %w", split6, err)
			}
			t.routes = append(t.routes, installedRoute{Family: "-inet6", CIDR: split6})
		}
	}

	t.persistStateLocked()
	return nil
}

// CleanupRoutes removes all routes installed by ConfigureRoutes in reverse order and clears state.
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
		if r.Family == "-inet6" {
			args = append(args, "-inet6")
		}
		args = append(args, "-net", r.CIDR)
		if err := t.execCmd("route", args...); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	t.routes = nil
	if t.statePath != "" {
		_ = os.Remove(t.statePath)
	}
	return firstErr
}

func (t *DarwinTunDevice) persistStateLocked() {
	if t.statePath == "" || len(t.routes) == 0 {
		return
	}
	st := routeStateFile{
		Interface:         t.name,
		PrevIPv4Gateway:   t.prevGW4,
		PrevIPv4Interface: t.prevIF4,
		PrevIPv6Gateway:   t.prevGW6,
		PrevIPv6Interface: t.prevIF6,
		Routes:            t.routes,
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	dir := filepath.Dir(t.statePath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return
	}
	// Atomic write (temp file + rename) so a concurrent reader or a mid-write
	// crash can never observe a truncated route state file.
	tmp, err := os.CreateTemp(dir, ".flowgate-routes-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	_ = os.Chmod(tmpName, 0600)
	if err := os.Rename(tmpName, t.statePath); err != nil {
		_ = os.Remove(tmpName)
	}
}

func (t *DarwinTunDevice) cleanupStaleStateLocked() {
	if t.statePath == "" {
		return
	}
	raw, err := os.ReadFile(t.statePath)
	if err != nil {
		return
	}
	var st routeStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		_ = os.Remove(t.statePath)
		return
	}
	for i := len(st.Routes) - 1; i >= 0; i-- {
		r := st.Routes[i]
		if r.CIDR == "" {
			continue
		}
		args := []string{"-n", "delete"}
		if r.Family == "-inet6" {
			args = append(args, "-inet6")
		}
		args = append(args, "-net", r.CIDR)
		_ = t.execCmd("route", args...)
	}
	_ = os.Remove(t.statePath)
}

// Close cleans up installed routes and closes the underlying utun control descriptor.
func (t *DarwinTunDevice) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = t.CleanupRoutes()
	if t.fd >= 0 {
		return unix.Close(t.fd)
	}
	return nil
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
	return detectDefaultGateway("-n", "get", "default")
}

func detectDefaultGateway6() (string, string) {
	return detectDefaultGateway("-n", "get", "-inet6", "default")
}

func detectDefaultGateway(args ...string) (string, string) {
	out, err := exec.Command("route", args...).CombinedOutput()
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
