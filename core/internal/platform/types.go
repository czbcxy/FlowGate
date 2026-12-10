// Package platform defines OS-neutral abstractions for virtual TUN devices,
// socket-to-process attribution, and physical-interface socket binding.
// macOS implementations reside in *_darwin.go; non-macOS (including Windows)
// stubs reside in stub_other.go.
package platform

import (
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	// ErrProcessNotFound indicates no matching kernel PCB entry was found.
	ErrProcessNotFound = errors.New("platform: process not found for socket endpoint")
	// ErrUnsupportedPlatform indicates the operation is not yet implemented on this OS.
	ErrUnsupportedPlatform = errors.New("platform: unsupported operating system")
)

// TunConfig configures virtual TUN interface creation and route installation.
type TunConfig struct {
	InterfaceName string
	MTU           int
	IPv4CIDR      string
	IPv6CIDR      string
	AutoRoute     bool
	BypassRFC1918 bool
	BypassCIDRs   []string
	PhysicalIf    string
	PhysicalGW4   string
	PhysicalGW6   string
	StatePath     string
}

// TunDevice abstracts a layer-3 virtual network interface (macOS utun, Windows Wintun).
type TunDevice interface {
	Name() string
	MTU() int
	// ReadPacket reads one raw IPv4/IPv6 packet into buf (without OS family prefix).
	ReadPacket(buf []byte) (int, error)
	// WritePacket writes one raw IPv4/IPv6 packet to the TUN device.
	WritePacket(pkt []byte) (int, error)
	ConfigureRoutes(cfg TunConfig) error
	CleanupRoutes() error
	Close() error
}

// AncestorInfo represents one ancestor process in the pbi_ppid chain.
type AncestorInfo struct {
	PID        int32  `json:"pid"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	BundleName string `json:"bundle_name,omitempty"`
}

// ProcessInfo captures the owning process and its ancestor tree for a socket.
type ProcessInfo struct {
	PID           int32          `json:"pid"`
	PPID          int32          `json:"ppid"`
	Name          string         `json:"name"`
	Path          string         `json:"path"`
	BundleName    string         `json:"bundle_name,omitempty"`
	StartTimeSec  uint64         `json:"start_time_sec,omitempty"`
	StartTimeUsec uint64         `json:"start_time_usec,omitempty"`
	Ancestors     []AncestorInfo `json:"ancestors,omitempty"`
}

// ProcessLookup resolves a local network 4-tuple to its originating process and ancestor chain.
type ProcessLookup interface {
	LookupByEndpoint(proto string, localAddr netip.AddrPort, remoteAddr netip.AddrPort) (*ProcessInfo, error)
	LookupByPID(pid int32) (*ProcessInfo, error)
}

// SocketBinder pins outbound dialer sockets to the primary physical uplink interface
// and provides a self-PID circuit breaker to prevent utun routing loops.
type SocketBinder interface {
	BindControl(network, address string, c syscall.RawConn) error
	PrimaryInterface() (name string, index int)
	IsSelfPID(pid int32) bool
	Close() error
}

// ExtractAppBundleName extracts the macOS ".app" bundle name from an executable path
// (e.g. "/Applications/Cursor.app/Contents/MacOS/Cursor" -> "Cursor.app").
func ExtractAppBundleName(execPath string) string {
	cleaned := filepath.Clean(execPath)
	parts := strings.Split(cleaned, string(filepath.Separator))
	for _, part := range parts {
		if strings.HasSuffix(part, ".app") && len(part) > 4 {
			return part
		}
	}
	return ""
}
