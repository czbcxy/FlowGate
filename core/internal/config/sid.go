package config

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// maxSIDAuthority is the maximum 48-bit Windows SID identifier authority.
	maxSIDAuthority = (uint64(1) << 48) - 1
	// maxSIDSubAuthorities matches Windows SID_MAX_SUB_AUTHORITIES (15).
	maxSIDSubAuthorities = 15
	// LocalPipePrefix is the Windows local Named Pipe namespace prefix.
	LocalPipePrefix = `\\.\pipe\`
)

// broadWellKnownSIDs lists well-known group/anonymous SIDs that must never be
// accepted as a per-user RPC allowlist entry (-allowed-sid / FLOWGATE_RPC_ALLOWED_SID).
var broadWellKnownSIDs = map[string]string{
	"S-1-0-0":      "Null SID",
	"S-1-1-0":      "Everyone",
	"S-1-5-7":      "Anonymous Logon",
	"S-1-5-11":     "Authenticated Users",
	"S-1-5-32-545": "Builtin Users",
	"S-1-5-32-546": "Builtin Guests",
}

// ValidateWindowsSID strictly validates a canonical numeric Windows SID string
// (S-1-<48-bit-authority>-<uint32-sub1>[-<uint32-subN>...]) and returns its
// normalized uppercase form. It rejects empty strings, wildcards, SDDL
// abbreviations (such as WD/AU), whitespace, and SDDL injection characters.
func ValidateWindowsSID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty Windows SID")
	}
	upper := strings.ToUpper(trimmed)
	parts := strings.Split(upper, "-")
	if len(parts) < 4 {
		return "", fmt.Errorf("invalid Windows SID %q: expected S-1-<authority>-<subauthority>", raw)
	}
	if parts[0] != "S" || parts[1] != "1" {
		return "", fmt.Errorf("invalid Windows SID %q: must start with S-1-", raw)
	}
	subCount := len(parts) - 3
	if subCount > maxSIDSubAuthorities {
		return "", fmt.Errorf("invalid Windows SID %q: too many sub-authorities (%d > %d)", raw, subCount, maxSIDSubAuthorities)
	}

	if !isCanonicalDecimal(parts[2]) {
		return "", fmt.Errorf("invalid Windows SID %q: invalid identifier authority %q", raw, parts[2])
	}
	auth, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil || auth > maxSIDAuthority {
		return "", fmt.Errorf("invalid Windows SID %q: identifier authority out of 48-bit range", raw)
	}

	for i := 3; i < len(parts); i++ {
		if !isCanonicalDecimal(parts[i]) {
			return "", fmt.Errorf("invalid Windows SID %q: invalid sub-authority %q", raw, parts[i])
		}
		if _, err := strconv.ParseUint(parts[i], 10, 32); err != nil {
			return "", fmt.Errorf("invalid Windows SID %q: sub-authority %q out of uint32 range", raw, parts[i])
		}
	}
	return upper, nil
}

// ValidateAllowedUserSID validates a Windows SID intended for per-user RPC
// Named Pipe authorization (-allowed-sid or FLOWGATE_RPC_ALLOWED_SID). In
// addition to strict syntactic SID validation, it rejects overly broad
// well-known group SIDs such as Everyone (S-1-1-0) and Authenticated Users (S-1-5-11).
func ValidateAllowedUserSID(raw string) (string, error) {
	canonical, err := ValidateWindowsSID(raw)
	if err != nil {
		return "", err
	}
	if label, forbidden := broadWellKnownSIDs[canonical]; forbidden {
		return "", fmt.Errorf("windows SID %s (%s) is too broad for per-user RPC authorization", canonical, label)
	}
	return canonical, nil
}

// PipePathForSID returns the per-user Windows Named Pipe path
// \\.\pipe\FlowGate-<SID> after validating sid.
func PipePathForSID(sid string) (string, error) {
	canonical, err := ValidateWindowsSID(sid)
	if err != nil {
		return "", err
	}
	return LocalPipePrefix + "FlowGate-" + canonical, nil
}

func isCanonicalDecimal(s string) bool {
	if len(s) == 0 {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
