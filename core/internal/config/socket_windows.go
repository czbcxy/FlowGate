//go:build windows

package config

import (
	"os/user"
	"strings"
)

// DefaultUserSocketPath returns the per-user Named Pipe path
// \\.\pipe\FlowGate-<UserSID>. Embedding the user's SID in the pipe name keeps
// concurrent sessions of different users isolated and makes the global
// \\.\pipe namespace slot unguessable (anti-squatting).
func DefaultUserSocketPath() string {
	sid := "default"
	if u, err := user.Current(); err == nil {
		if cleaned := strings.TrimSpace(u.Uid); cleaned != "" {
			sid = cleaned
		}
	}
	return `\\.\pipe\FlowGate-` + sid
}
