//go:build windows

// Windows RPC transport: Named Pipe with a restricted DACL (SDDL). The
// socket_mode config value keeps its schema-v1.0 octal string form but is
// semanticized here: it always produces a restricted DACL granting full access
// to the pipe owner (current user) and SYSTEM — the "0660" equivalent of
// "only the owner may connect".
package rpc

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/Microsoft/go-winio"
)

// pipePathPrefix is the required prefix for local Named Pipe paths.
const pipePathPrefix = `\\.\pipe\`

// listenEndpoint creates the Named Pipe listener at s.socketPath with a
// restricted DACL. The pipe name must live under \\.\pipe\ (config
// DefaultUserSocketPath returns \\.\pipe\FlowGate-<UserSID>).
func (s *Server) listenEndpoint() (net.Listener, error) {
	if !strings.HasPrefix(s.socketPath, pipePathPrefix) || len(s.socketPath) <= len(pipePathPrefix) {
		return nil, fmt.Errorf("rpc: invalid named pipe path %q (want %s<name>)", s.socketPath, pipePathPrefix)
	}
	ln, err := winio.ListenPipe(s.socketPath, &winio.PipeConfig{
		SecurityDescriptor: pipeSecurityDescriptor(),
	})
	if err != nil {
		return nil, fmt.Errorf("rpc: listen pipe %s: %w", s.socketPath, err)
	}
	return ln, nil
}

// cleanupEndpoint is a no-op: Named Pipes live in the kernel namespace and
// disappear with the last handle, so there is no filesystem entry to remove.
func (s *Server) cleanupEndpoint() {}

// dialEndpoint connects to the Named Pipe at addr.
func dialEndpoint(addr string, timeout time.Duration) (net.Conn, error) {
	return winio.DialPipe(addr, &timeout)
}

// pipeSecurityDescriptor returns an SDDL DACL granting generic-all access to
// the pipe owner (OW) and LocalSystem (SY), plus any extra user SIDs listed in
// FLOWGATE_RPC_ALLOWED_SID (comma- or semicolon-separated). The env allowlist
// is the counterpart of FLOWGATE_RPC_ALLOWED_UID and will be used by the
// Windows service mode (M4) to authorize the desktop user.
func pipeSecurityDescriptor() string {
	var b strings.Builder
	b.WriteString("D:P(A;;GA;;;OW)(A;;GA;;;SY)")
	for _, sid := range strings.FieldsFunc(os.Getenv("FLOWGATE_RPC_ALLOWED_SID"), isSIDSeparator) {
		if sid = strings.TrimSpace(sid); sid != "" {
			fmt.Fprintf(&b, "(A;;GA;;;%s)", sid)
		}
	}
	return b.String()
}
