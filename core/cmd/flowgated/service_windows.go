//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/rpc"
)

// defaultWindowsServiceName matches FlowGate.Core.Services.DaemonServiceCoordinator.DefaultServiceName.
const defaultWindowsServiceName = "FlowGateDaemon"

// serviceRuntime abstracts the daemon lifecycle so the Windows SCM handler can
// be unit-tested without requiring SCM elevation.
type serviceRuntime interface {
	Start() error
	ShutdownCh() <-chan struct{}
	Close() error
	Summary() string
}

func validateWindowsServiceSID(raw string) (string, error) {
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

// resolveWindowsAllowedSID validates -allowed-sid (if provided) or falls back
// to the first valid user SID in envAllowedSID when running as a Windows service.
func resolveWindowsAllowedSID(flagSID, envAllowedSID string, isService bool) (string, error) {
	trimmedFlag := strings.TrimSpace(flagSID)
	if trimmedFlag != "" {
		canonical, err := validateWindowsServiceSID(trimmedFlag)
		if err != nil {
			return "", fmt.Errorf("invalid -allowed-sid: %w", err)
		}
		return canonical, nil
	}
	if !isService {
		return "", nil
	}
	for _, entry := range strings.FieldsFunc(envAllowedSID, func(r rune) bool { return r == ';' || r == ',' }) {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		canonical, err := validateWindowsServiceSID(trimmed)
		if err != nil {
			log.Printf("flowgated: ignoring invalid FLOWGATE_RPC_ALLOWED_SID entry %q: %v", trimmed, err)
			continue
		}
		return canonical, nil
	}
	return "", nil
}

// applyPlatformServiceOptions validates -allowed-sid, updates the RPC Named
// Pipe ACL allowlist, and ensures LocalSystem service mode defaults its Named
// Pipe endpoint to \\.\pipe\FlowGate-<UserSID> (matching the desktop client)
// rather than \\.\pipe\FlowGate-S-1-5-18.
func applyPlatformServiceOptions(cfg *config.Config, opts daemonOptions, isService bool, explicitConfigSocket bool) error {
	allowedSID, err := resolveWindowsAllowedSID(opts.AllowedSID, os.Getenv("FLOWGATE_RPC_ALLOWED_SID"), isService)
	if err != nil {
		return err
	}
	if allowedSID != "" {
		if err := rpc.SetAllowedPeerSIDs([]string{allowedSID}); err != nil {
			return err
		}
		// Mirror into the process environment so any diagnostics or child
		// checks reading FLOWGATE_RPC_ALLOWED_SID observe the exact same SID.
		_ = os.Setenv("FLOWGATE_RPC_ALLOWED_SID", allowedSID)

		// When running as a Windows service under LocalSystem without an
		// explicit -socket or explicit config socket_path, bind to the
		// authorized desktop user's per-user Named Pipe path.
		if isService && strings.TrimSpace(opts.SocketPath) == "" && !explicitConfigSocket {
			pipePath, err := config.PipePathForSID(allowedSID)
			if err != nil {
				return err
			}
			cfg.Engine.RPC.SocketPath = pipePath
		}
	} else if isService && strings.TrimSpace(opts.SocketPath) == "" && !explicitConfigSocket {
		log.Printf("flowgated: WARNING -service started without -allowed-sid; Named Pipe defaults to current service account (%s)",
			cfg.Engine.RPC.SocketPath)
	}
	return nil
}

// flowgateServiceHandler implements golang.org/x/sys/windows/svc.Handler.
type flowgateServiceHandler struct {
	runtime serviceRuntime
}

// Execute runs the Windows SCM control loop:
// StartPending -> start engine & Named Pipe RPC -> Running (AcceptStop | AcceptShutdown)
// -> wait for SCM Stop/Shutdown or RPC shutdown -> StopPending -> graceful Close -> return.
func (h *flowgateServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const acceptedCmds = svc.AcceptStop | svc.AcceptShutdown

	changes <- svc.Status{State: svc.StartPending}

	if err := h.runtime.Start(); err != nil {
		log.Printf("flowgated service: startup failed: %v", err)
		return false, 1
	}

	log.Printf("flowgated service: %s", h.runtime.Summary())
	changes <- svc.Status{State: svc.Running, Accepts: acceptedCmds}

	shutdownCh := h.runtime.ShutdownCh()
loop:
	for {
		select {
		case c, ok := <-r:
			if !ok {
				break loop
			}
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				log.Printf("flowgated service: received SCM control %v, stopping...", c.Cmd)
				break loop
			default:
				// Ignore unsupported service control codes cleanly.
			}
		case <-shutdownCh:
			log.Printf("flowgated service: received RPC shutdown request, stopping...")
			break loop
		}
	}

	changes <- svc.Status{State: svc.StopPending}
	if err := h.runtime.Close(); err != nil {
		log.Printf("flowgated service: shutdown error: %v", err)
		return false, 1
	}
	log.Printf("flowgated service: stopped cleanly")
	return false, 0
}

// runServiceMode validates service options and runs flowgated under the Windows
// Service Control Manager (svc.Run). When launched interactively (outside SCM)
// for local diagnostics, it runs the same service configuration cleanly until
// console interrupt or RPC shutdown.
func runServiceMode(opts daemonOptions) error {
	// Pre-validate -allowed-sid and config before handing off to SCM so
	// configuration/flag mistakes fail immediately with an actionable message.
	if _, err := prepareDaemonConfig(opts, true); err != nil {
		return err
	}

	rt := newDaemonInstance(opts, true)

	inService, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect Windows service session: %w", err)
	}
	if inService {
		return svc.Run(defaultWindowsServiceName, &flowgateServiceHandler{runtime: rt})
	}

	// Interactive debug fallback when invoked manually with -service from a console.
	if err := rt.Start(); err != nil {
		return err
	}
	log.Printf("flowgated (interactive -service debug): %s", rt.Summary())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, shutdownSignals()...)
	select {
	case sig := <-sigCh:
		log.Printf("flowgated: received signal %v, shutting down cleanly...", sig)
	case <-rt.ShutdownCh():
		log.Printf("flowgated: received RPC shutdown request, shutting down cleanly...")
	}
	return rt.Close()
}
