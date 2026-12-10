//go:build windows

// Windows TUN device placeholder (M1 skeleton only).
//
// TODO(M4): implement via the official wintun driver — dynamically bind
// wintun.dll (WintunCreateAdapter / WintunAllocateSendPacket /
// WintunReceivePacket ring buffers) and install the split-mask
// 0.0.0.0/1 + 128.0.0.0/1 routes via CreateIpForwardEntry2, mirroring
// tun_darwin.go. M4 must also enumerate and clean up leaked wintun adapters
// on startup (wintun adapters are persistent objects) and reuse the
// route-state-file crash recovery design.
package platform

import "fmt"

// OpenTun always fails on Windows in M1: the wintun-backed TUN device is
// scheduled for milestone M4. The error is wrapped with ErrUnsupportedPlatform
// so callers can detect the degraded state.
func OpenTun(cfg TunConfig) (TunDevice, error) {
	return nil, fmt.Errorf("platform: %w: TUN mode (wintun) is not yet implemented on Windows (milestone M4)", ErrUnsupportedPlatform)
}
