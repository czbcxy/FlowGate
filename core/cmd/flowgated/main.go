// Command flowgated is the FlowGate dual-gear traffic routing daemon.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/engine"
	"flowgate.local/core/internal/rpc"
)

const version = "0.1.0"

func main() {
	var (
		configPath  = flag.String("config", "", "Path to FlowGate JSON configuration file")
		modeFlag    = flag.String("mode", "", "Override engine mode (local_gateway or utun_tun)")
		listenFlag  = flag.String("listen", "", "Override local_gateway listen address (e.g. 127.0.0.1:7890)")
		socketFlag  = flag.String("socket", "", "Override Unix domain socket RPC path")
		templateID  = flag.String("template", "", "Initialize from a built-in scenario template ID")
		serviceFlag = flag.Bool("service", false, "Run under the OS service manager (Windows SCM); reserved for milestone M4")
		showVersion = flag.Bool("version", false, "Print flowgated version and exit")
	)
	flag.Parse()

	if *serviceFlag {
		if err := runServiceMode(); err != nil {
			log.Fatalf("flowgated: %v", err)
		}
		return
	}

	if *showVersion {
		fmt.Printf("flowgated %s (clean-room dual-gear engine)\n", version)
		return
	}

	cfg, err := loadInitialConfig(*configPath, *templateID)
	if err != nil {
		log.Fatalf("flowgated: load config: %v", err)
	}
	if *modeFlag != "" {
		cfg.Engine.Mode = *modeFlag
	}
	if *listenFlag != "" {
		cfg.Engine.LocalGateway.ListenAddr = *listenFlag
	}
	if *socketFlag != "" {
		cfg.Engine.RPC.SocketPath = *socketFlag
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		log.Fatalf("flowgated: invalid config: %v", err)
	}

	eng, err := engine.New(cfg)
	if err != nil {
		log.Fatalf("flowgated: init engine: %v", err)
	}
	if err := eng.Start(); err != nil {
		_ = eng.Close()
		log.Fatalf("flowgated: start engine: %v", err)
	}

	shutdownCh := make(chan struct{}, 1)
	triggerShutdown := func() {
		select {
		case shutdownCh <- struct{}{}:
		default:
		}
	}

	rpcSrv, err := rpc.NewServer(eng, cfg.Engine.RPC.SocketPath, cfg.Engine.RPC.SocketMode, triggerShutdown)
	if err != nil {
		_ = eng.Close()
		log.Fatalf("flowgated: init rpc server: %v", err)
	}
	if err := rpcSrv.Start(); err != nil {
		_ = eng.Close()
		log.Fatalf("flowgated: start rpc server: %v", err)
	}

	st := eng.Status()
	log.Printf("flowgated %s started (mode=%s, gateway=%s, utun=%s, rpc=%s)",
		version, st.Mode, st.GatewayAddr, st.UtunInterface, rpcSrv.SocketPath())

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, shutdownSignals()...)

	select {
	case sig := <-sigCh:
		log.Printf("flowgated: received signal %v, shutting down cleanly...", sig)
	case <-shutdownCh:
		log.Printf("flowgated: received RPC shutdown request, shutting down cleanly...")
	}

	if err := rpcSrv.Close(); err != nil {
		log.Printf("flowgated: rpc close error: %v", err)
	}
	if err := eng.Close(); err != nil {
		log.Printf("flowgated: engine close error: %v", err)
	}
	log.Printf("flowgated: shutdown complete")
}

func loadInitialConfig(configPath, templateID string) (*config.Config, error) {
	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return nil, err
		}
		return config.ParseJSON(raw)
	}
	if templateID != "" {
		return config.BuildTemplate(templateID, config.TemplateOptions{})
	}
	return config.DefaultConfig(), nil
}
