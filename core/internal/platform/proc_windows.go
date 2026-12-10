//go:build windows

// Windows socket-to-process lookup placeholder (M1 skeleton only).
//
// TODO(M2): implement via GetExtendedTcpTable (TCP_TABLE_OWNER_PID_ALL) and
// GetExtendedUdpTable (UDP_TABLE_OWNER_PID) from iphlpapi.dll through
// golang.org/x/sys/windows, resolve PID -> exe path via OpenProcess +
// QueryFullProcessImageNameW, and walk the ancestor chain through a single
// CreateToolhelp32Snapshot (th32ParentProcessID, max depth 16 — Windows PIDs
// are reused quickly, so snapshot lookup is preferred over per-PID
// OpenProcess). Reuse the darwin design of a ~5ms singleflight table snapshot
// plus a bounded (pid, starttime) LRU. Map BundleName to the exe file name or
// the MSIX Package Family Name for store apps.
package platform

import (
	"fmt"
	"net/netip"
)

// windowsProcessLookup is the M1 degraded ProcessLookup: every lookup returns a
// readable not-implemented error until the IPHlpAPI implementation lands in M2.
type windowsProcessLookup struct{}

// NewProcessLookup returns the degraded Windows ProcessLookup stub.
func NewProcessLookup() ProcessLookup { return &windowsProcessLookup{} }

// VerifyProcessLookupABI reports the M1 degraded state so Engine.Status()
// surfaces process_lookup_healthy=false with a readable warning. TODO(M2):
// perform the loopback-socket self-check against the real IPHlpAPI tables.
func VerifyProcessLookupABI(lookup ProcessLookup) error {
	return fmt.Errorf("platform: %w: process lookup self-check is not yet implemented on Windows (milestone M2)", ErrUnsupportedPlatform)
}

func (l *windowsProcessLookup) LookupByEndpoint(proto string, localAddr, remoteAddr netip.AddrPort) (*ProcessInfo, error) {
	return nil, fmt.Errorf("platform: %w: socket-to-process lookup is not yet implemented on Windows (milestone M2)", ErrUnsupportedPlatform)
}

func (l *windowsProcessLookup) LookupByPID(pid int32) (*ProcessInfo, error) {
	return nil, fmt.Errorf("platform: %w: process lookup is not yet implemented on Windows (milestone M2)", ErrUnsupportedPlatform)
}
