//go:build !darwin && !windows

// Platform stubs for operating systems other than macOS and Windows.
// Windows has its own per-file skeletons (tun_windows.go, proc_windows.go,
// binder_windows.go).
// Future Windows implementation plan:
//   - TunDevice: Wintun adapter (Apache-2.0 / MIT compatible driver interface)
//   - ProcessLookup: GetExtendedTcpTable / GetExtendedUdpTable + QueryFullProcessImageNameW
//   - SocketBinder: IP_UNICAST_IF / IPV6_UNICAST_IF + NotifyIpInterfaceChange
package platform

import (
	"net/netip"
	"os"
	"syscall"
)

func OpenTun(cfg TunConfig) (TunDevice, error) {
	return nil, ErrUnsupportedPlatform
}

type stubProcessLookup struct{}

func NewProcessLookup() ProcessLookup { return &stubProcessLookup{} }

func VerifyProcessLookupABI(lookup ProcessLookup) error { return nil }

func (s *stubProcessLookup) LookupByEndpoint(proto string, localAddr, remoteAddr netip.AddrPort) (*ProcessInfo, error) {
	return nil, ErrUnsupportedPlatform
}

func (s *stubProcessLookup) LookupByPID(pid int32) (*ProcessInfo, error) {
	return nil, ErrUnsupportedPlatform
}

type stubSocketBinder struct {
	selfPID int32
}

func NewSocketBinder(overrideIf string) (SocketBinder, error) {
	return &stubSocketBinder{selfPID: int32(os.Getpid())}, nil
}

func (s *stubSocketBinder) BindControl(network, address string, c syscall.RawConn) error { return nil }
func (s *stubSocketBinder) PrimaryInterface() (string, int)                              { return "", 0 }
func (s *stubSocketBinder) IsSelfPID(pid int32) bool                                     { return pid > 0 && pid == s.selfPID }
func (s *stubSocketBinder) Close() error                                                 { return nil }
