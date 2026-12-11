// Command flowgated is the FlowGate dual-gear traffic routing daemon.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/engine"
	"flowgate.local/core/internal/rpc"
)

const version = "0.1.0"

// daemonOptions captures CLI startup options shared by interactive and Windows
// SCM service entry points.
type daemonOptions struct {
	ConfigPath string
	Mode       string
	ListenAddr string
	SocketPath string
	TemplateID string
	AllowedSID string
}

// daemonInstance owns the live Engine and RPC Server pair for both interactive
// mode and Windows SCM service mode.
type daemonInstance struct {
	opts       daemonOptions
	isService  bool
	mu         sync.Mutex
	eng        *engine.Engine
	rpcSrv     *rpc.Server
	shutdownCh chan struct{}
	closed     bool
}

func newDaemonInstance(opts daemonOptions, isService bool) *daemonInstance {
	return &daemonInstance{
		opts:       opts,
		isService:  isService,
		shutdownCh: make(chan struct{}, 1),
	}
}

func (d *daemonInstance) ShutdownCh() <-chan struct{} {
	return d.shutdownCh
}

func (d *daemonInstance) triggerShutdown() {
	select {
	case d.shutdownCh <- struct{}{}:
	default:
	}
}

func (d *daemonInstance) Start() error {
	cfg, err := prepareDaemonConfig(d.opts, d.isService)
	if err != nil {
		return err
	}

	eng, err := engine.New(cfg)
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	if err := eng.Start(); err != nil {
		_ = eng.Close()
		return fmt.Errorf("start engine: %w", err)
	}

	rpcSrv, err := rpc.NewServer(eng, cfg.Engine.RPC.SocketPath, cfg.Engine.RPC.SocketMode, d.triggerShutdown)
	if err != nil {
		_ = eng.Close()
		return fmt.Errorf("init rpc server: %w", err)
	}
	if err := rpcSrv.Start(); err != nil {
		_ = eng.Close()
		return fmt.Errorf("start rpc server: %w", err)
	}

	d.mu.Lock()
	d.eng = eng
	d.rpcSrv = rpcSrv
	d.closed = false
	d.mu.Unlock()
	return nil
}

func (d *daemonInstance) Summary() string {
	d.mu.Lock()
	eng := d.eng
	rpcSrv := d.rpcSrv
	d.mu.Unlock()
	if eng == nil || rpcSrv == nil {
		return fmt.Sprintf("flowgated %s (not started)", version)
	}
	st := eng.Status()
	return fmt.Sprintf("flowgated %s started (mode=%s, gateway=%s, utun=%s, rpc=%s)",
		version, st.Mode, st.GatewayAddr, st.UtunInterface, rpcSrv.SocketPath())
}

func (d *daemonInstance) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	rpcSrv := d.rpcSrv
	eng := d.eng
	d.rpcSrv = nil
	d.eng = nil
	d.mu.Unlock()

	var firstErr error
	if rpcSrv != nil {
		if err := rpcSrv.Close(); err != nil {
			log.Printf("flowgated: rpc close error: %v", err)
			firstErr = err
		}
	}
	if eng != nil {
		if err := eng.Close(); err != nil {
			log.Printf("flowgated: engine close error: %v", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func main() {
	var (
		configPath     = flag.String("config", "", "Path to FlowGate JSON configuration file")
		modeFlag       = flag.String("mode", "", "Override engine mode (local_gateway or utun_tun)")
		listenFlag     = flag.String("listen", "", "Override local_gateway listen address (e.g. 127.0.0.1:7890)")
		socketFlag     = flag.String("socket", "", `Override RPC IPC endpoint path (Unix Domain Socket on macOS/Linux, e.g. /tmp/flowgate-flowgated.sock, or Windows Named Pipe, e.g. \\.\pipe\FlowGate-<SID>)`)
		templateID     = flag.String("template", "", "Initialize from a built-in scenario template ID")
		serviceFlag    = flag.Bool("service", false, "Run under the Windows Service Control Manager (SCM)")
		allowedSIDFlag = flag.String("allowed-sid", "", "Windows user SID authorized for service Named Pipe RPC (e.g. S-1-5-21-...)")
		showVersion    = flag.Bool("version", false, "Print flowgated version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("flowgated %s (clean-room dual-gear engine)\n", version)
		return
	}

	opts := daemonOptions{
		ConfigPath: *configPath,
		Mode:       *modeFlag,
		ListenAddr: *listenFlag,
		SocketPath: *socketFlag,
		TemplateID: *templateID,
		AllowedSID: *allowedSIDFlag,
	}

	if *serviceFlag {
		if err := runServiceMode(opts); err != nil {
			log.Fatalf("flowgated: %v", err)
		}
		return
	}

	d := newDaemonInstance(opts, false)
	if err := d.Start(); err != nil {
		log.Fatalf("flowgated: %v", err)
	}
	log.Print(d.Summary())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, shutdownSignals()...)

	select {
	case sig := <-sigCh:
		log.Printf("flowgated: received signal %v, shutting down cleanly...", sig)
	case <-d.ShutdownCh():
		log.Printf("flowgated: received RPC shutdown request, shutting down cleanly...")
	}

	_ = d.Close()
	log.Printf("flowgated: shutdown complete")
}

func prepareDaemonConfig(opts daemonOptions, isService bool) (*config.Config, error) {
	cfg, explicitConfigSocket, err := loadInitialConfig(opts.ConfigPath, opts.TemplateID)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	if opts.Mode != "" {
		cfg.Engine.Mode = opts.Mode
	}
	if opts.ListenAddr != "" {
		cfg.Engine.LocalGateway.ListenAddr = opts.ListenAddr
	}
	if opts.SocketPath != "" {
		cfg.Engine.RPC.SocketPath = opts.SocketPath
	}
	if err := applyPlatformServiceOptions(cfg, opts, isService, explicitConfigSocket); err != nil {
		return nil, err
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return cfg, nil
}

func loadInitialConfig(configPath, templateID string) (*config.Config, bool, error) {
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return nil, false, err
		}
		explicitSocket := configJSONHasExplicitSocketPath(raw)
		cfg, err := config.ParseJSON(raw)
		if err != nil {
			return nil, false, err
		}
		return cfg, explicitSocket, nil
	}
	if templateID != "" {
		cfg, err := config.BuildTemplate(templateID, config.TemplateOptions{})
		return cfg, false, err
	}
	return config.DefaultConfig(), false, nil
}

func configJSONHasExplicitSocketPath(raw []byte) bool {
	var probe struct {
		Engine struct {
			RPC struct {
				SocketPath string `json:"socket_path"`
			} `json:"rpc"`
		} `json:"engine"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	return strings.TrimSpace(probe.Engine.RPC.SocketPath) != ""
}
