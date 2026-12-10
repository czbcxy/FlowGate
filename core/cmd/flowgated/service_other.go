//go:build !windows

package main

import (
	"errors"

	"flowgate.local/core/internal/config"
)

// applyPlatformServiceOptions is a no-op on non-Windows platforms.
func applyPlatformServiceOptions(_ *config.Config, _ daemonOptions, _ bool, _ bool) error {
	return nil
}

// runServiceMode is reserved for the Windows SCM service entry point.
// macOS privilege escalation uses the Privileged Helper + LaunchDaemon flow
// managed by the UI layer, so -service is not meaningful here.
func runServiceMode(_ daemonOptions) error {
	return errors.New("flowgated: -service is only supported on Windows")
}
