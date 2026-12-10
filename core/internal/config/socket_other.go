//go:build !darwin && !windows

package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// DefaultUserSocketPath returns a per-user Unix Domain Socket path inside
// os.TempDir() on unix-like systems other than macOS.
func DefaultUserSocketPath() string {
	name := fmt.Sprintf("flowgate-%d.sock", os.Geteuid())
	return filepath.Join(os.TempDir(), name)
}
