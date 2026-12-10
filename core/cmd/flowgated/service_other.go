//go:build !windows

package main

import "errors"

// runServiceMode is reserved for the Windows SCM service entry point (M4).
// macOS privilege escalation uses the Privileged Helper + LaunchDaemon flow
// managed by the UI layer, so -service is not meaningful here.
func runServiceMode() error {
	return errors.New("flowgated: -service is only supported on Windows")
}
