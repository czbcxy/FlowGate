//go:build windows

// Windows RPC transport: Named Pipe with a restricted DACL (SDDL). The
// socket_mode config value keeps its schema-v1.0 octal string form but is
// semanticized here: it always produces a restricted DACL granting full access
// to the pipe owner (current user) and SYSTEM — the "0660" equivalent of
// "only the owner may connect".
package rpc

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// pipePathPrefix is the required prefix for local Named Pipe paths.
const pipePathPrefix = `\\.\pipe\`

// ErrPipeAlreadyExists indicates another process or listener already holds the
// Named Pipe endpoint (duplicate instance or pipe-squatting attempt).
var ErrPipeAlreadyExists = errors.New("rpc: named pipe already exists")

// listenEndpoint creates the Named Pipe listener at s.socketPath with a
// restricted DACL and strict first-instance exclusivity.
//
// Audited against github.com/Microsoft/go-winio@v0.6.4/pipe.go:
// winio.ListenPipe creates the sentinel first handle via ntdll!NtCreateNamedPipeFile
// with CreateDisposition = FILE_CREATE (the NT kernel equivalent of Win32
// FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000), FILE_PIPE_REJECT_REMOTE_CLIENTS,
// and the restricted SDDL SecurityDescriptor below. Therefore, if another
// process has already created or squatted the pipe name (even with permissive
// ACL and PIPE_UNLIMITED_INSTANCES), ListenPipe fails atomically rather than
// silently attaching a second server instance.
func (s *Server) listenEndpoint() (net.Listener, error) {
	if !strings.HasPrefix(s.socketPath, pipePathPrefix) || len(s.socketPath) <= len(pipePathPrefix) {
		return nil, fmt.Errorf("rpc: invalid named pipe path %q (want %s<name>)", s.socketPath, pipePathPrefix)
	}
	ln, err := winio.ListenPipe(s.socketPath, &winio.PipeConfig{
		SecurityDescriptor: pipeSecurityDescriptor(),
	})
	if err != nil {
		if isPipeAlreadyExistsErr(err) {
			return nil, fmt.Errorf("rpc: listen pipe %s: %w: %w", s.socketPath, ErrPipeAlreadyExists, err)
		}
		return nil, fmt.Errorf("rpc: listen pipe %s: %w", s.socketPath, err)
	}
	return ln, nil
}

func isPipeAlreadyExistsErr(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_ALREADY_EXISTS) ||
		errors.Is(err, windows.ERROR_FILE_EXISTS) ||
		errors.Is(err, windows.ERROR_PIPE_BUSY)
}

// cleanupEndpoint is a no-op: Named Pipes live in the kernel namespace and
// disappear with the last handle, so there is no filesystem entry to remove.
func (s *Server) cleanupEndpoint() {}

// dialEndpoint connects to the Named Pipe at addr.
func dialEndpoint(addr string, timeout time.Duration) (net.Conn, error) {
	return winio.DialPipe(addr, &timeout)
}

// pipeSecurityDescriptor returns an SDDL DACL granting generic-all access to
// the pipe owner (OW) and LocalSystem (SY), plus any strictly validated user
// SIDs configured via SetAllowedPeerSIDs (-allowed-sid) or
// FLOWGATE_RPC_ALLOWED_SID (comma- or semicolon-separated). Invalid, wildcard,
// or broad well-known SIDs (e.g. Everyone / WD) are excluded.
func pipeSecurityDescriptor() string {
	var b strings.Builder
	b.WriteString("D:P(A;;GA;;;OW)(A;;GA;;;SY)")
	for _, sid := range effectiveAllowedPeerSIDs() {
		if strings.EqualFold(sid, localSystemSID) {
			continue
		}
		fmt.Fprintf(&b, "(A;;GA;;;%s)", sid)
	}
	return b.String()
}
