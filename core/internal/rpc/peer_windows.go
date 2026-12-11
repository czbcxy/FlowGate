//go:build windows

// Windows Named Pipe peer authentication uses three defense-in-depth layers:
//
//  1. Kernel DACL at pipe open time (see listener_windows.go): the Named Pipe
//     is created with a restricted SDDL DACL granting access only to the pipe
//     owner (OW), LocalSystem (SY), and strictly validated allowlisted user
//     SIDs. npfs.sys / SRM enforces the client's real security token atomically
//     during CreateFileW before Accept() ever returns.
//  2. Accept-time pre-read check (verifyPeerAuth): immediately rejects
//     unauthorized connections before allocating request buffers. It first
//     attempts direct pipe-handle impersonation; if no byte has been read yet
//     (npfs.sys returns ERROR_CANNOT_IMPERSONATE until the first Read), it
//     resolves the client PID via GetNamedPipeClientProcessId -> OpenProcess ->
//     GetProcessTimes sanity check + PID consistency re-check -> OpenProcessToken
//     -> TokenUser.
//  3. Post-first-read kernel token check (verifyPeerAuthAfterRead): once the
//     first NDJSON line is read and before any RPC method is dispatched, we
//     extract the client's user SID directly from the Named Pipe handle via
//     runtime.LockOSThread() + ImpersonateNamedPipeClient + OpenThreadToken +
//     TokenUser + RevertToSelf(). For clients opening the pipe with
//     SECURITY_IDENTIFICATION or higher (such as the WinUI 3 .NET client using
//     TokenImpersonationLevel.Identification), this binds verification directly
//     to npfs.sys's client security context and eliminates PID-reuse TOCTOU
//     completely. For clients that explicitly pass SECURITY_ANONYMOUS (such as
//     github.com/Microsoft/go-winio's DialPipe, which sets
//     SECURITY_SQOS_PRESENT|SECURITY_ANONYMOUS so a server cannot impersonate
//     the client), OpenThreadToken returns ERROR_CANT_OPEN_ANONYMOUS (1347) and
//     we fall back to the PID + GetProcessTimes creation-time + PID-consistency
//     check while relying on Layer 1's kernel SDDL DACL (which already checked
//     the client's real security token atomically at CreateFileW open time).
//
// Why DCE/RPC RPC_C_AUTHN_* is not used: FlowGate's local control plane uses a
// lightweight NDJSON-over-IPC protocol shared across macOS (Unix Domain Socket)
// and Windows (Named Pipe), not MSRPC/DCE-RPC (rpcrt4.dll). Kernel SDDL DACL
// plus ImpersonateNamedPipeClient (with creation-time-hardened PID fallback for
// SECURITY_ANONYMOUS go-winio clients) delivers equivalent OS-enforced client
// authentication without introducing MSRPC IDL/endpoint complexity.
package rpc

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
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
	procImpersonateNamedPipeClient  = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

	allowedSIDMu   sync.RWMutex
	allowedSIDList []string
)

// validateWindowsAllowedSID validates a Windows SID for per-user RPC Named Pipe
// authorization using both FlowGate's canonical/policy validator (rejecting
// SDDL aliases, injection, and broad well-known groups like Everyone) and Win32
// ConvertStringSidToSidW (via windows.StringToSid) + IsValidSid.
func validateWindowsAllowedSID(raw string) (string, error) {
	canonical, err := config.ValidateAllowedUserSID(raw)
	if err != nil {
		return "", err
	}
	sidObj, err := windows.StringToSid(canonical)
	if err != nil {
		return "", fmt.Errorf("ConvertStringSidToSid(%q) failed: %w", canonical, err)
	}
	if !sidObj.IsValid() {
		return "", fmt.Errorf("IsValidSid(%q) returned false", canonical)
	}
	return canonical, nil
}

// SetAllowedPeerSIDs sets the in-process authorized client SID list (used by
// flowgated -service -allowed-sid <UserSID>). Every SID is strictly validated
// (including Win32 ConvertStringSidToSidW) to prevent SDDL injection or broad
// well-known group authorization.
func SetAllowedPeerSIDs(sids []string) error {
	cleaned := make([]string, 0, len(sids))
	seen := make(map[string]bool, len(sids))
	for _, raw := range sids {
		canonical, err := validateWindowsAllowedSID(raw)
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
// environment variable entries. Invalid or policy-rejected entries in
// FLOWGATE_RPC_ALLOWED_SID are logged explicitly with log.Printf and skipped
// without affecting valid entries in the same list.
func effectiveAllowedPeerSIDs() []string {
	allowedSIDMu.RLock()
	inProc := append([]string(nil), allowedSIDList...)
	allowedSIDMu.RUnlock()

	seen := make(map[string]bool, len(inProc)+2)
	out := make([]string, 0, len(inProc)+2)
	add := func(raw string, logInvalid bool) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		canonical, err := validateWindowsAllowedSID(trimmed)
		if err != nil {
			if logInvalid {
				log.Printf("rpc: ignoring invalid FLOWGATE_RPC_ALLOWED_SID entry %q: %v", trimmed, err)
			}
			return
		}
		if seen[canonical] {
			return
		}
		seen[canonical] = true
		out = append(out, canonical)
	}
	for _, sid := range inProc {
		add(sid, false)
	}
	for _, sid := range strings.FieldsFunc(os.Getenv("FLOWGATE_RPC_ALLOWED_SID"), isSIDSeparator) {
		add(sid, true)
	}
	return out
}

// verifyPeerAuth verifies the Named Pipe client immediately after Accept().
// It tries kernel pipe impersonation first and falls back to PID->TokenUser
// resolution with process creation-time and PID-consistency checks when called
// before the first Read (ERROR_CANNOT_IMPERSONATE) or when the client opened
// the pipe with SECURITY_ANONYMOUS (ERROR_CANT_OPEN_ANONYMOUS, e.g. go-winio
// DialPipe).
func verifyPeerAuth(conn net.Conn) (PeerCred, error) {
	return verifyPipePeer(conn, false)
}

// verifyPeerAuthAfterRead verifies the Named Pipe client after the first byte
// has been read from the pipe and before dispatching any RPC command. For
// SECURITY_IDENTIFICATION+ clients (including the WinUI 3 .NET client), it
// extracts the client's SID directly via ImpersonateNamedPipeClient; for
// SECURITY_ANONYMOUS clients (go-winio DialPipe), it falls back to the
// creation-time-hardened PID verification backed by Layer 1's kernel DACL.
func verifyPeerAuthAfterRead(conn net.Conn) (PeerCred, error) {
	return verifyPipePeer(conn, true)
}

func verifyPipePeer(conn net.Conn, postRead bool) (PeerCred, error) {
	fc, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return PeerCred{}, errors.New("rpc: connection is not a named pipe")
	}
	fd := fc.Fd()

	clientSID, err := impersonatePipeClientSID(fd)
	if err != nil {
		canFallback := errors.Is(err, windows.ERROR_CANT_OPEN_ANONYMOUS) ||
			(!postRead && errors.Is(err, windows.ERROR_CANNOT_IMPERSONATE))
		if !canFallback {
			if postRead {
				return PeerCred{}, fmt.Errorf("rpc: post-read impersonate peer SID: %w", err)
			}
			return PeerCred{}, fmt.Errorf("rpc: impersonate peer SID: %w", err)
		}
		clientSID, err = resolvePipeClientSIDByPID(fd)
		if err != nil {
			return PeerCred{}, err
		}
	}
	return checkPeerSIDAuthorized(clientSID)
}

func checkPeerSIDAuthorized(clientSID string) (PeerCred, error) {
	mySID, err := currentUserSID()
	if err != nil {
		return PeerCred{}, fmt.Errorf("rpc: resolve own SID: %w", err)
	}
	if !authorizePeerSID(clientSID, mySID) {
		return PeerCred{}, fmt.Errorf("rpc: peer SID %s unauthorized (daemon SID %s)", clientSID, mySID)
	}
	return PeerCred{SID: clientSID}, nil
}

func authorizePeerSID(clientSID, daemonSID string) bool {
	if strings.EqualFold(clientSID, daemonSID) {
		return true
	}
	if strings.EqualFold(clientSID, localSystemSID) {
		return true
	}
	return allowedPeerSID(clientSID)
}

// impersonatePipeClientSID extracts the client's user SID directly from the
// Named Pipe kernel handle using ImpersonateNamedPipeClient + OpenThreadToken +
// TokenUser + RevertToSelf on a locked OS thread.
func impersonatePipeClientSID(fd uintptr) (string, error) {
	runtime.LockOSThread()
	keepThreadLocked := false
	defer func() {
		if !keepThreadLocked {
			runtime.UnlockOSThread()
		}
	}()

	r1, _, callErr := procImpersonateNamedPipeClient.Call(fd)
	if r1 == 0 {
		if callErr == nil || callErr == windows.ERROR_SUCCESS {
			callErr = errors.New("ImpersonateNamedPipeClient failed")
		}
		return "", callErr
	}

	var tok windows.Token
	openErr := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	revertErr := windows.RevertToSelf()
	if revertErr != nil {
		// Never unlock an OS thread that failed RevertToSelf; keeping it locked
		// causes the Go runtime to destroy the OS thread on goroutine exit.
		keepThreadLocked = true
		if tok != 0 {
			_ = tok.Close()
		}
		return "", fmt.Errorf("RevertToSelf: %w", revertErr)
	}
	if openErr != nil {
		return "", fmt.Errorf("OpenThreadToken: %w", openErr)
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("GetTokenUser: %w", err)
	}
	return tu.User.Sid.String(), nil
}

func resolvePipeClientSIDByPID(fd uintptr) (string, error) {
	observedAt := time.Now()
	var clientPID uint32
	r1, _, callErr := procGetNamedPipeClientProcessId.Call(fd, uintptr(unsafe.Pointer(&clientPID)))
	if r1 == 0 {
		return "", fmt.Errorf("rpc: GetNamedPipeClientProcessId: %w", callErr)
	}
	clientSID, err := processUserSID(fd, clientPID, observedAt)
	if err != nil {
		return "", fmt.Errorf("rpc: resolve peer SID (pid %d): %w", clientPID, err)
	}
	return clientSID, nil
}

// processUserSID returns the user SID of the process with the given PID while
// verifying that the process creation timestamp does not post-date pipe accept
// and that the pipe handle still maps to the same PID while the handle is open.
func processUserSID(fd uintptr, pid uint32, observedAt time.Time) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	// Re-verify pipe client PID while holding the process handle open and check
	// process creation time against observedAt (small tolerance for clock skew).
	var creationTime, exitTime, kernelTime, userTime windows.Filetime
	if err := windows.GetProcessTimes(h, &creationTime, &exitTime, &kernelTime, &userTime); err != nil {
		return "", fmt.Errorf("GetProcessTimes: %w", err)
	}
	if createdAt := time.Unix(0, creationTime.Nanoseconds()); createdAt.After(observedAt.Add(5 * time.Second)) {
		return "", fmt.Errorf("process creation time %s post-dates pipe accept %s (possible PID reuse)", createdAt.UTC(), observedAt.UTC())
	}
	var confirmPID uint32
	if r1, _, callErr := procGetNamedPipeClientProcessId.Call(fd, uintptr(unsafe.Pointer(&confirmPID))); r1 == 0 {
		return "", fmt.Errorf("confirm GetNamedPipeClientProcessId: %w", callErr)
	}
	if confirmPID != pid {
		return "", fmt.Errorf("pipe client PID changed during verification (%d -> %d)", pid, confirmPID)
	}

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
