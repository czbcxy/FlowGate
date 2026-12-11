//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unixSunPathUsableLen is the strictest usable AF_UNIX sun_path across unixes
// we ship on (103 on macOS; Linux allows 107). Default socket paths must fit
// the smallest limit so the same default works everywhere.
const unixSunPathUsableLen = 103

// Regression test: DefaultUserSocketPath must never hand out a path that
// bind() would reject with EINVAL. A long TMPDIR (CI runners, systemd user
// dirs, nested containers) used to produce an overlong default on Linux —
// socket_other.go had no /tmp fallback while socket_darwin.go did.
func TestDefaultUserSocketPathFallsBackWhenTempDirTooLong(t *testing.T) {
	longTmp := filepath.Join("/tmp", "fg-tmp-"+strings.Repeat("d", 200))
	t.Setenv("TMPDIR", longTmp)

	p := DefaultUserSocketPath()
	if len(p) > unixSunPathUsableLen {
		t.Fatalf("default socket path %d bytes exceeds usable sun_path %d: %q", len(p), unixSunPathUsableLen, p)
	}
	if strings.HasPrefix(p, longTmp) {
		t.Fatalf("expected /tmp fallback, got path inside overlong TMPDIR: %q", p)
	}
	if !strings.HasPrefix(p, "/tmp/") {
		t.Fatalf("expected /tmp fallback path, got %q", p)
	}
}

func TestDefaultUserSocketPathUsesTempDirWhenShort(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp/fg-short-tmp")
	p := DefaultUserSocketPath()
	if !strings.HasPrefix(p, "/tmp/fg-short-tmp/") {
		t.Fatalf("expected TMPDIR-derived path, got %q", p)
	}
	if len(p) > unixSunPathUsableLen {
		t.Fatalf("default socket path exceeds usable sun_path: %q", p)
	}

	// Empty TMPDIR falls back to the OS default (/tmp via os.TempDir()).
	t.Setenv("TMPDIR", "")
	if p := DefaultUserSocketPath(); !strings.HasPrefix(p, filepath.Join(os.TempDir(), "flowgate-")) {
		t.Fatalf("expected os.TempDir()-derived path, got %q", p)
	}
}
