//go:build windows

// Windows physical-interface socket binder placeholder (M1 skeleton only).
//
// TODO(M2): pin outbound sockets via IP_UNICAST_IF / IPV6_UNICAST_IF in
// BindControl, and track the primary physical uplink with NotifyRouteChange2 /
// NotifyIpInterfaceChange (initial probe via GetBestRoute2 or
// GetIpForwardTable2). Filter virtual interfaces by IfType
// (IF_TYPE_SOFTWARE_LOOPBACK=24, IF_TYPE_TUNNEL=131) and by excluding the
// wintun adapter LUID/alias rather than the darwin name-prefix blacklist.
package platform

import (
	"os"
	"syscall"
)

// windowsSocketBinder is the M1 degraded SocketBinder: sockets are not pinned
// to a physical interface yet (the TUN gear does not exist in M1, so there is
// no routing loop to prevent), while IsSelfPID already provides the
// self-connection circuit breaker.
type windowsSocketBinder struct {
	selfPID int32
}

// NewSocketBinder returns the degraded Windows SocketBinder. The bind_interface
// override is recorded for completeness but not enforced until M2.
func NewSocketBinder(overrideIf string) (SocketBinder, error) {
	return &windowsSocketBinder{selfPID: int32(os.Getpid())}, nil
}

func (b *windowsSocketBinder) BindControl(network, address string, c syscall.RawConn) error {
	return nil
}

func (b *windowsSocketBinder) PrimaryInterface() (string, int) { return "", 0 }

func (b *windowsSocketBinder) IsSelfPID(pid int32) bool { return pid > 0 && pid == b.selfPID }

func (b *windowsSocketBinder) Close() error { return nil }
