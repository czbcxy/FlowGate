//go:build !windows

// POSIX RPC transport (macOS, Linux, BSD): Unix Domain Socket with mkdir 0750,
// chmod socketMode, and optional FLOWGATE_RPC_ALLOWED_UID chown when running as
// root (e.g., macOS Privileged Helper mode).
package rpc

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// maxUnixSocketPathLen is the usable AF_UNIX sun_path length in bytes (kernel
// capacity minus the NUL terminator: 103 on macOS, 107 on Linux), matching the
// Swift FlowGateRPCClient guard. Binding a longer path fails with EINVAL.
var maxUnixSocketPathLen = len(syscall.RawSockaddrUnix{}.Path) - 1

// listenEndpoint binds the Unix domain socket at s.socketPath with s.socketMode
// permissions and begins accepting connections.
func (s *Server) listenEndpoint() (net.Listener, error) {
	if len(s.socketPath) > maxUnixSocketPathLen {
		return nil, fmt.Errorf("rpc: Unix Socket 路径过长（超过 %d 字节）：%s", maxUnixSocketPathLen, s.socketPath)
	}
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0750); err != nil {
		return nil, fmt.Errorf("rpc: mkdir socket dir: %w", err)
	}
	_ = os.Remove(s.socketPath)

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return nil, fmt.Errorf("rpc: listen unix %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, s.socketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		return nil, fmt.Errorf("rpc: chmod %s %o: %w", s.socketPath, s.socketMode, err)
	}
	if os.Geteuid() == 0 {
		if rawUID := os.Getenv("FLOWGATE_RPC_ALLOWED_UID"); rawUID != "" {
			if uid, err := strconv.Atoi(rawUID); err == nil && uid > 0 {
				_ = os.Chown(s.socketPath, uid, -1)
			}
		}
	}
	return ln, nil
}

// cleanupEndpoint removes the bound Unix socket file.
func (s *Server) cleanupEndpoint() {
	_ = os.Remove(s.socketPath)
}

// dialEndpoint connects to the Unix domain socket at addr.
func dialEndpoint(addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", addr, timeout)
}
