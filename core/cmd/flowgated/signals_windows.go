//go:build windows

package main

import "os"

// shutdownSignals on Windows: console CTRL_C / CTRL_BREAK events surface as
// os.Interrupt via the Go runtime's console control handler. Windows service
// stop control (SERVICE_CONTROL_STOP) arrives through the SCM handler in
// service mode (-service flag, milestone M4), not through signals.
func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt}
}
