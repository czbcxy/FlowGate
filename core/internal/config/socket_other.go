//go:build !darwin && !windows

package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// DefaultUserSocketPath returns a per-user Unix Domain Socket path inside
// os.TempDir() on unix-like systems other than macOS (falling back to /tmp if
// TMPDIR would exceed AF_UNIX sun_path length limits, as on socket_darwin.go).
func DefaultUserSocketPath() string {
	name := fmt.Sprintf("flowgate-%d.sock", os.Geteuid())
	p := filepath.Join(os.TempDir(), name)
	if len(p) < 100 {
		return p
	}
	return filepath.Join("/tmp", name)
}
