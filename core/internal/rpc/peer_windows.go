//go:build windows

// Windows Named Pipe peer authentication: resolve the connecting client's user
// SID via GetNamedPipeClientProcessId -> OpenProcess -> OpenProcessToken ->
// TokenUser, then authorize the same-user SID, LocalSystem, or an explicitly
// allowlisted SID (the counterpart of the macOS LOCAL_PEERCRED check).
package rpc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"flowgate.local/core/internal/config"
)

// localSystemSID is the well-known LocalSystem account SID; it plays the same
// role as UID 0 in the macOS LOCAL_PEERCRED check.
const localSystemSID = "S-1-5-18"

// PeerCred holds the authenticated Named Pipe peer's user SID.
type PeerCred struct {
	SID string
}

var (
	procGetNamedPipeClientProcessId = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetNamedPipeClientProcessId")

	allowedSIDMu   sync.RWMutex
	allowedSIDList []string
)

// SetAllowedPeerSIDs sets the in-process authorized client SID list (used by
// flowgated -service -allowed-sid <UserSID>). Every SID is strictly validated
// to prevent SDDL injection or broad well-known group authorization.
func SetAllowedPeerSIDs(sids []string) error {
	cleaned := make([]string, 0, len(sids))
	seen := make(map[string]bool, len(sids))
	for _, raw := range sids {
		canonical, err := config.ValidateAllowedUserSID(raw)
		if err != nil {
			return fmt.Errorf("rpc: invalid allowed peer SID %q: %w", raw, err)
		}
		if seen[canonical] {
			continue
		}
		seen[canonical] = true
		cleaned = append(cleaned, canonical)
	}
	allowedSIDMu.Lock()
	allowedSIDList = cleaned
	allowedSIDMu.Unlock()
	return nil
}

// effectiveAllowedPeerSIDs returns the deduplicated, strictly validated union
// of in-process allowed SIDs (SetAllowedPeerSIDs) and FLOWGATE_RPC_ALLOWED_SID
// environment variable entries. Malformed or overly broad entries are skipped.
func effectiveAllowedPeerSIDs() []string {
	allowedSIDMu.RLock()
	inProc := append([]string(nil), allowedSIDList...)
	allowedSIDMu.RUnlock()

	seen := make(map[string]bool, len(inProc)+2)
	out := make([]string, 0, len(inProc)+2)
	add := func(raw string) {
		canonical, err := config.ValidateAllowedUserSID(raw)
		if err != nil || seen[canonical] {
			return
		}
		seen[canonical] = true
		out = append(out, canonical)
	}
	for _, sid := range inProc {
		add(sid)
	}
	for _, sid := range strings.FieldsFunc(os.Getenv("FLOWGATE_RPC_ALLOWED_SID"), isSIDSeparator) {
		add(sid)
	}
	return out
}

// verifyPeerAuth verifies that the Named Pipe client belongs to the same user
// as the FlowGate daemon (or LocalSystem, or a SID listed in
// FLOWGATE_RPC_ALLOWED_SID when running as a Windows service).
func verifyPeerAuth(conn net.Conn) (PeerCred, error) {
	fc, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return PeerCred{}, errors.New("rpc: connection is not a named pipe")
	}
	var clientPID uint32
	r1, _, callErr := procGetNamedPipeClientProcessId.Call(fc.Fd(), uintptr(unsafe.Pointer(&clientPID)))
	if r1 == 0 {
		return PeerCred{}, fmt.Errorf("rpc: GetNamedPipeClientProcessId: %w", callErr)
	}
	clientSID, err := processUserSID(clientPID)
	if err != nil {
		return PeerCred{}, fmt.Errorf("rpc: resolve peer SID (pid %d): %w", clientPID, err)
	}
	mySID, err := currentUserSID()
	if err != nil {
		return PeerCred{}, fmt.Errorf("rpc: resolve own SID: %w", err)
	}
	if clientSID != mySID && clientSID != localSystemSID && !allowedPeerSID(clientSID) {
		return PeerCred{}, fmt.Errorf("rpc: peer SID %s unauthorized (daemon SID %s)", clientSID, mySID)
	}
	return PeerCred{SID: clientSID}, nil
}

// processUserSID returns the user SID of the process with the given PID.
func processUserSID(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

// currentUserSID returns the user SID of the flowgated process itself.
func currentUserSID() (string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

// allowedPeerSID reports whether sid is explicitly authorized via either
// SetAllowedPeerSIDs (-allowed-sid flag in service mode) or the
// FLOWGATE_RPC_ALLOWED_SID env var (comma- or semicolon-separated SID list).
func allowedPeerSID(sid string) bool {
	for _, allowed := range effectiveAllowedPeerSIDs() {
		if strings.EqualFold(allowed, sid) {
			return true
		}
	}
	return false
}

func isSIDSeparator(r rune) bool { return r == ';' || r == ',' }
