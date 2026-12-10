//go:build !darwin && !windows

// Generic unix RPC transport fallback (Linux and friends): same Unix Domain
// Socket semantics as listener_darwin.go.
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

// maxUnixSocketPathLen is the usable AF_UNIX sun_path length in bytes.
var maxUnixSocketPathLen = len(syscall.RawSockaddrUnix{}.Path) - 1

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

func (s *Server) cleanupEndpoint() {
	_ = os.Remove(s.socketPath)
}

func dialEndpoint(addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", addr, timeout)
}
