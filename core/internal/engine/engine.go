package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/dialer"
	"flowgate.local/core/internal/dns"
	"flowgate.local/core/internal/platform"
	"flowgate.local/core/internal/policy"
)

// StatusSnapshot describes the live operational state of FlowGate's dual-gear engine.
type StatusSnapshot struct {
	Running         bool           `json:"running"`
	Mode            string         `json:"mode"`
	ProfileName     string         `json:"profile_name"`
	GatewayAddr     string         `json:"gateway_addr,omitempty"`
	UtunInterface   string         `json:"utun_interface,omitempty"`
	PrimaryUplink   string         `json:"primary_uplink,omitempty"`
	TunnelCount     int            `json:"tunnel_count"`
	GroupCount      int            `json:"tunnel_group_count"`
	PolicyCount     int            `json:"policy_count"`
	FakeIPActive    int            `json:"fake_ip_active"`
	Traffic         TrafficSummary `json:"traffic"`
	StartedAt       time.Time      `json:"started_at"`
}

// Option customizes Engine dependency injection (used primarily in unit/integration tests).
type Option func(*Engine)

// WithProcessLookup overrides the default OS ProcessLookup implementation.
func WithProcessLookup(pl platform.ProcessLookup) Option {
	return func(e *Engine) { e.procLookup = pl }
}

// WithSocketBinder overrides the default OS SocketBinder implementation.
func WithSocketBinder(b platform.SocketBinder) Option {
	return func(e *Engine) { e.binder = b }
}

// WithTunDevice injects a custom/mock TunDevice for utun_tun tests without root privileges.
func WithTunDevice(dev platform.TunDevice) Option {
	return func(e *Engine) { e.injectedTun = dev }
}

// Engine is FlowGate's unified Dual-Gear routing core.
type Engine struct {
	mu          sync.RWMutex
	cfg         *config.Config
	binder      platform.SocketBinder
	ownsBinder  bool
	procLookup  platform.ProcessLookup
	dnsRouter   *dns.Router
	registry    *dialer.Registry
	policyEng   *policy.Engine
	tracker     *TrafficTracker
	gateway     *LocalGateway
	tunStack    *TunStack
	injectedTun platform.TunDevice
	running     bool
	startedAt   time.Time
}

// New compiles and initializes an Engine from cfg without starting listeners yet.
func New(cfg *config.Config, opts ...Option) (*Engine, error) {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	cloned, err := cfg.Clone()
	if err != nil {
		return nil, err
	}
	cloned.ApplyDefaults()
	if err := cloned.Validate(); err != nil {
		return nil, err
	}

	e := &Engine{
		cfg:     cloned,
		tracker: NewTrafficTracker(),
	}
	for _, opt := range opts {
		opt(e)
	}

	if e.procLookup == nil {
		e.procLookup = platform.NewProcessLookup()
	}
	if e.binder == nil {
		b, err := platform.NewSocketBinder(cloned.Engine.Utun.BindInterface)
		if err != nil {
			e.tracker.Close()
			return nil, fmt.Errorf("engine init socket binder: %w", err)
		}
		e.binder = b
		e.ownsBinder = true
	}

	if err := e.compileComponentsLocked(cloned); err != nil {
		e.tracker.Close()
		if e.ownsBinder {
			_ = e.binder.Close()
		}
		return nil, err
	}
	return e, nil
}

func (e *Engine) compileComponentsLocked(cfg *config.Config) error {
	polEng, err := policy.NewEngine(cfg.Policies, cfg.DefaultTarget)
	if err != nil {
		return fmt.Errorf("compile policy engine: %w", err)
	}
	reg, err := dialer.NewRegistry(cfg, e.binder)
	if err != nil {
		return fmt.Errorf("compile dialer registry: %w", err)
	}

	proxyDial := func(ctx context.Context, addr string) (net.Conn, error) {
		target, err := dialer.ParseAddr(addr)
		if err != nil {
			return nil, err
		}
		tid := cfg.DNS.UpstreamProxy.TunnelID
		if tid == "" {
			tid = config.TargetDirect
		}
		d, ok := reg.Get(tid)
		if !ok {
			d = reg.Direct()
		}
		return d.DialTCP(ctx, target)
	}
	dnsRouter, err := dns.NewRouter(cfg.DNS, e.binder, proxyDial)
	if err != nil {
		reg.Close()
		return fmt.Errorf("compile dns router: %w", err)
	}

	oldReg := e.registry
	e.policyEng = polEng
	e.registry = reg
	e.dnsRouter = dnsRouter
	if oldReg != nil {
		oldReg.Close()
	}
	return nil
}

// Start activates the configured gear (local_gateway or utun_tun).
func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return nil
	}
	if err := e.startGearLocked(e.cfg); err != nil {
		return err
	}
	e.running = true
	e.startedAt = time.Now()
	return nil
}

func (e *Engine) startGearLocked(cfg *config.Config) error {
	switch cfg.Engine.Mode {
	case config.ModeLocalGateway:
		gw, err := StartLocalGateway(e, cfg.Engine.LocalGateway.ListenAddr)
		if err != nil {
			return err
		}
		e.gateway = gw
		return nil

	case config.ModeUtunTun:
		ts, err := StartTunStack(e, cfg.Engine.Utun, e.injectedTun)
		if err != nil {
			return err
		}
		e.tunStack = ts
		return nil

	default:
		return fmt.Errorf("unsupported engine mode %q", cfg.Engine.Mode)
	}
}

func (e *Engine) stopGearLocked() {
	if e.gateway != nil {
		_ = e.gateway.Close()
		e.gateway = nil
	}
	if e.tunStack != nil {
		_ = e.tunStack.Close()
		e.tunStack = nil
	}
}

// SwitchMode hot-switches between Gear 1 ("local_gateway") and Gear 2 ("utun_tun").
func (e *Engine) SwitchMode(mode string) error {
	if mode != config.ModeLocalGateway && mode != config.ModeUtunTun {
		return fmt.Errorf("invalid engine mode %q", mode)
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.cfg.Engine.Mode == mode && e.running {
		return nil
	}

	prevMode := e.cfg.Engine.Mode
	e.stopGearLocked()
	e.cfg.Engine.Mode = mode
	if e.running {
		if err := e.startGearLocked(e.cfg); err != nil {
			// Roll back to previous gear so the user is never left without connectivity.
			e.cfg.Engine.Mode = prevMode
			_ = e.startGearLocked(e.cfg)
			return err
		}
	}
	return nil
}

// ReloadConfig validates and atomically reloads policies, tunnels, groups, and DNS settings.
func (e *Engine) ReloadConfig(newCfg *config.Config) error {
	if newCfg == nil {
		return fmt.Errorf("nil config")
	}
	cloned, err := newCfg.Clone()
	if err != nil {
		return err
	}
	cloned.ApplyDefaults()
	if err := cloned.Validate(); err != nil {
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	needRestartGear := e.running && (cloned.Engine.Mode != e.cfg.Engine.Mode ||
		cloned.Engine.LocalGateway.ListenAddr != e.cfg.Engine.LocalGateway.ListenAddr)

	if err := e.compileComponentsLocked(cloned); err != nil {
		return err
	}
	prevCfg := e.cfg
	e.cfg = cloned

	if needRestartGear {
		e.stopGearLocked()
		if err := e.startGearLocked(cloned); err != nil {
			_ = e.compileComponentsLocked(prevCfg)
			e.cfg = prevCfg
			_ = e.startGearLocked(prevCfg)
			return err
		}
	}
	return nil
}

// ApplyTemplate builds one of the 6 built-in scenario templates while preserving
// the current active RPC socket and gateway listen address, then reloads the engine.
func (e *Engine) ApplyTemplate(templateID string, opts config.TemplateOptions) (*config.Config, error) {
	e.mu.RLock()
	curRPC := e.cfg.Engine.RPC
	curListen := e.cfg.Engine.LocalGateway.ListenAddr
	curMode := e.cfg.Engine.Mode
	e.mu.RUnlock()

	if opts.Mode == "" {
		opts.Mode = curMode
	}
	tplCfg, err := config.BuildTemplate(templateID, opts)
	if err != nil {
		return nil, err
	}
	tplCfg.Engine.RPC = curRPC
	if curListen != "" {
		tplCfg.Engine.LocalGateway.ListenAddr = curListen
	}
	if err := e.ReloadConfig(tplCfg); err != nil {
		return nil, err
	}
	return tplCfg, nil
}

// Close gracefully stops the active gear, cleans up utun routes, closes dialer probes,
// shuts down the traffic tracker, and releases the socket binder.
func (e *Engine) Close() error {
	e.mu.Lock()
	e.running = false
	e.stopGearLocked()
	reg := e.registry
	e.registry = nil
	binder := e.binder
	ownsBinder := e.ownsBinder
	e.mu.Unlock()

	e.tracker.Close()
	if reg != nil {
		reg.Close()
	}
	if ownsBinder && binder != nil {
		return binder.Close()
	}
	return nil
}

// Explain evaluates flow against the active Policy Engine and returns the step-by-step trace.
func (e *Engine) Explain(flow policy.FlowMetadata) policy.ExplainResult {
	e.mu.RLock()
	pe := e.policyEng
	e.mu.RUnlock()
	return pe.Explain(flow)
}

// DiagnoseTunnel executes the 4-stage connectivity check against tunnelID.
func (e *Engine) DiagnoseTunnel(ctx context.Context, tunnelID, probeTarget string) DiagnosticReport {
	e.mu.RLock()
	reg := e.registry
	e.mu.RUnlock()
	return DiagnoseTunnel(ctx, reg, tunnelID, probeTarget)
}

// DialTCP resolves targetID in the active Dialer Registry and dials dst.
func (e *Engine) DialTCP(ctx context.Context, targetID string, dst dialer.Addr) (net.Conn, error) {
	e.mu.RLock()
	reg := e.registry
	e.mu.RUnlock()
	d, ok := reg.Get(targetID)
	if !ok {
		return nil, fmt.Errorf("unknown target %q", targetID)
	}
	return d.DialTCP(ctx, dst)
}

// DialUDP resolves targetID in the active Dialer Registry and opens a UDP association.
func (e *Engine) DialUDP(ctx context.Context, targetID string, dst dialer.Addr) (dialer.UDPConn, error) {
	e.mu.RLock()
	reg := e.registry
	e.mu.RUnlock()
	d, ok := reg.Get(targetID)
	if !ok {
		return nil, fmt.Errorf("unknown target %q", targetID)
	}
	return d.DialUDP(ctx, dst)
}

// ResolveTargetDomain translates a Fake-IP destination back to its original domain name
// and identifies the domain provenance for ExplainResult.
func (e *Engine) ResolveTargetDomain(target dialer.Addr) (dialer.Addr, string, string) {
	e.mu.RLock()
	router := e.dnsRouter
	e.mu.RUnlock()

	if router != nil && router.Pool() != nil && target.IP.IsValid() && router.Pool().Contains(target.IP) {
		if dom, ok := router.Pool().Lookup(target.IP); ok {
			target.Host = dom
			return target, dom, policy.DomainSourceFakeIP
		}
	}
	if target.IsDomain() {
		return target, target.Host, policy.DomainSourceRequest
	}
	return target, "", policy.DomainSourceNone
}

// LookupProcess queries the platform ProcessLookup for a local socket 4-tuple.
func (e *Engine) LookupProcess(proto string, src, dst netip.AddrPort) (*platform.ProcessInfo, error) {
	if e.procLookup == nil {
		return nil, platform.ErrProcessNotFound
	}
	return e.procLookup.LookupByEndpoint(proto, src, dst)
}

// IsSelfPID checks whether pid is this FlowGate daemon (loop circuit breaker).
func (e *Engine) IsSelfPID(pid int32) bool {
	if e.binder == nil {
		return false
	}
	return e.binder.IsSelfPID(pid)
}

// SniffOptions returns the active protocol sniffing switches.
func (e *Engine) SniffOptions() dns.SniffOptions {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if !e.cfg.DNS.Sniffing.Enabled {
		return dns.SniffOptions{}
	}
	return dns.SniffOptions{
		TLSSNI:   e.cfg.DNS.Sniffing.TLSSNI,
		QUICSNI:  e.cfg.DNS.Sniffing.QUICSNI,
		HTTPHost: e.cfg.DNS.Sniffing.HTTPHost,
	}
}

// DNSRouter returns the active DNS Router.
func (e *Engine) DNSRouter() *dns.Router {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dnsRouter
}

// Tracker returns the Engine's live TrafficTracker.
func (e *Engine) Tracker() *TrafficTracker { return e.tracker }

// GatewayAddr returns the bound address when running in local_gateway mode.
func (e *Engine) GatewayAddr() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.gateway != nil {
		return e.gateway.Addr()
	}
	return ""
}

// Config returns a deep copy of the active configuration.
func (e *Engine) Config() *config.Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp, _ := e.cfg.Clone()
	return cp
}

// Status returns a complete runtime status snapshot for RPC and Swift UI.
func (e *Engine) Status() StatusSnapshot {
	e.mu.RLock()
	cfg := e.cfg
	running := e.running
	startedAt := e.startedAt
	gwAddr := ""
	if e.gateway != nil {
		gwAddr = e.gateway.Addr()
	}
	utunIf := ""
	if e.tunStack != nil {
		utunIf = e.tunStack.InterfaceName()
	}
	fakeActive := 0
	if e.dnsRouter != nil && e.dnsRouter.Pool() != nil {
		fakeActive = e.dnsRouter.Pool().Len()
	}
	uplink := ""
	if e.binder != nil {
		uplink, _ = e.binder.PrimaryInterface()
	}
	e.mu.RUnlock()

	return StatusSnapshot{
		Running:       running,
		Mode:          cfg.Engine.Mode,
		ProfileName:   cfg.ProfileName,
		GatewayAddr:   gwAddr,
		UtunInterface: utunIf,
		PrimaryUplink: uplink,
		TunnelCount:   len(cfg.Tunnels),
		GroupCount:    len(cfg.TunnelGroups),
		PolicyCount:   len(cfg.Policies),
		FakeIPActive:  fakeActive,
		Traffic:       e.tracker.Summary(),
		StartedAt:     startedAt,
	}
}
