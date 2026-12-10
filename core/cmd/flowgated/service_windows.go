//go:build windows

package main

import "errors"

// runServiceMode is the Windows Service Control Manager entry point.
//
// TODO(M4): register the service main via golang.org/x/sys/windows/svc
// (svc.Run with a Handler mapping SERVICE_CONTROL_STOP to the RPC shutdown
// path), matching the macOS LaunchDaemon lifecycle semantics.
func runServiceMode() error {
	return errors.New("flowgated: Windows service mode is not yet implemented (milestone M4)")
}
