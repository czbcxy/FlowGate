// TunnelGroup schedulers (Failover, Lowest-RTT with EWMA, ConsistentHash on eTLD+1)
// and Dialer Registry for compiling FlowGate Tunnel & TunnelGroup configurations.
package dialer

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/platform"
)

const (
	ewmaAlpha      = 0.3
	vnodesPerNode  = 64
	defaultProbeTo = 2 * time.Second
)

type memberHealth struct {
	dialer       Dialer
	failures     int
	openUntil    time.Time
	ewmaRTT      time.Duration
	hasRTT       bool
	lastProbeErr error
}

func (m *memberHealth) isHealthy(now time.Time) bool {
	return m.openUntil.IsZero() || !now.Before(m.openUntil)
}

type hashRingNode struct {
	hash   uint64
	member int
}

// GroupDialer schedules connections across a TunnelGroup's members.
type GroupDialer struct {
	id            string
	strategy      string
	probeTarget   string
	probeInterval time.Duration
	failThreshold int
	cooldown      time.Duration

	mu      sync.RWMutex
	members []*memberHealth

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewGroupDialer creates a TunnelGroup scheduler and starts background probing when needed.
func NewGroupDialer(cfg config.TunnelGroup, members []Dialer) (*GroupDialer, error) {
	if len(members) == 0 {
		return nil, fmt.Errorf("tunnel_group %q has no members", cfg.ID)
	}
	failThresh := cfg.FailThreshold
	if failThresh <= 0 {
		failThresh = 2
	}
	cooldown := time.Duration(cfg.CooldownSec) * time.Second
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	probeInt := time.Duration(cfg.ProbeIntervalSec) * time.Second
	if probeInt <= 0 {
		probeInt = 30 * time.Second
	}

	ms := make([]*memberHealth, len(members))
	for i, d := range members {
		ms[i] = &memberHealth{dialer: d}
	}

	g := &GroupDialer{
		id:            cfg.ID,
		strategy:      cfg.Strategy,
		probeTarget:   cfg.ProbeTarget,
		probeInterval: probeInt,
		failThreshold: failThresh,
		cooldown:      cooldown,
		members:       ms,
		stopCh:        make(chan struct{}),
	}

	if g.strategy == config.StrategyLowestRTT && g.probeTarget != "" {
		g.wg.Add(1)
		go g.probeLoop()
	}
	return g, nil
}

func (g *GroupDialer) ID() string { return g.id }

func (g *GroupDialer) SupportsUDP() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, m := range g.members {
		if m.dialer.SupportsUDP() {
			return true
		}
	}
	return false
}

func (g *GroupDialer) QUICFastReject() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, m := range g.members {
		if m.dialer.QUICFastReject() {
			return true
		}
	}
	return false
}

// Close stops background RTT probing goroutines.
func (g *GroupDialer) Close() {
	select {
	case <-g.stopCh:
	default:
		close(g.stopCh)
	}
	g.wg.Wait()
}

// RecordRTT records a latency sample into a member's EWMA estimator.
func (g *GroupDialer) RecordRTT(memberID string, sample time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, m := range g.members {
		if m.dialer.ID() == memberID {
			if !m.hasRTT {
				m.ewmaRTT = sample
				m.hasRTT = true
			} else {
				m.ewmaRTT = time.Duration(ewmaAlpha*float64(sample) + (1.0-ewmaAlpha)*float64(m.ewmaRTT))
			}
			m.failures = 0
			m.openUntil = time.Time{}
			return
		}
	}
}

// ProbeOnce runs one synchronous RTT probe across all members (useful for startup and tests).
func (g *GroupDialer) ProbeOnce(ctx context.Context) {
	if g.probeTarget == "" {
		return
	}
	addr, err := ParseAddr(g.probeTarget)
	if err != nil {
		return
	}
	g.mu.RLock()
	snapshot := append([]*memberHealth(nil), g.members...)
	g.mu.RUnlock()

	for _, m := range snapshot {
		if ctx.Err() != nil {
			return
		}
		pctx, cancel := context.WithTimeout(ctx, defaultProbeTo)
		start := time.Now()
		conn, err := m.dialer.DialTCP(pctx, addr)
		elapsed := time.Since(start)
		cancel()
		if err != nil {
			g.recordFailure(m, err)
			continue
		}
		_ = conn.Close()
		g.recordSuccess(m, elapsed)
	}
}

func (g *GroupDialer) probeLoop() {
	defer g.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-g.stopCh
		cancel()
	}()
	g.ProbeOnce(ctx)

	ticker := time.NewTicker(g.probeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-g.stopCh:
			return
		case <-ticker.C:
			g.ProbeOnce(ctx)
		}
	}
}

// SelectOrder returns members ordered by the group's scheduling strategy.
func (g *GroupDialer) SelectOrder(target Addr) []*memberHealth {
	now := time.Now()
	g.mu.RLock()
	defer g.mu.RUnlock()

	healthy := make([]int, 0, len(g.members))
	unhealthy := make([]int, 0, len(g.members))
	for i, m := range g.members {
		if m.isHealthy(now) {
			healthy = append(healthy, i)
		} else {
			unhealthy = append(unhealthy, i)
		}
	}
	pool := healthy
	if len(pool) == 0 {
		// All circuits open: fall back to trying all members so recovery can happen.
		pool = unhealthy
		unhealthy = nil
	}

	switch g.strategy {
	case config.StrategyLowestRTT:
		sort.SliceStable(pool, func(i, j int) bool {
			mi, mj := g.members[pool[i]], g.members[pool[j]]
			if mi.hasRTT && !mj.hasRTT {
				return true
			}
			if !mi.hasRTT && mj.hasRTT {
				return false
			}
			if !mi.hasRTT && !mj.hasRTT {
				return pool[i] < pool[j]
			}
			return mi.ewmaRTT < mj.ewmaRTT
		})

	case config.StrategyConsistentHash:
		key := ConsistentHashKey(target)
		primary := pickConsistentHashMember(key, pool, g.members)
		ordered := make([]int, 0, len(pool))
		ordered = append(ordered, primary)
		for _, idx := range pool {
			if idx != primary {
				ordered = append(ordered, idx)
			}
		}
		pool = ordered

	default: // StrategyFailover preserves configured member order.
	}

	res := make([]*memberHealth, 0, len(pool)+len(unhealthy))
	for _, idx := range pool {
		res = append(res, g.members[idx])
	}
	for _, idx := range unhealthy {
		res = append(res, g.members[idx])
	}
	return res
}

// SelectMemberID returns the top-ranked member ID for target without dialing.
func (g *GroupDialer) SelectMemberID(target Addr) string {
	order := g.SelectOrder(target)
	if len(order) == 0 {
		return ""
	}
	return order[0].dialer.ID()
}

// DialTCP tries members in scheduled order with hot failover and circuit-breaker updates.
func (g *GroupDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	order := g.SelectOrder(target)
	var lastErr error
	for _, m := range order {
		start := time.Now()
		conn, err := m.dialer.DialTCP(ctx, target)
		if err == nil {
			g.recordSuccess(m, time.Since(start))
			return conn, nil
		}
		lastErr = err
		if errors.Is(err, ErrRejected) {
			return nil, err
		}
		g.recordFailure(m, err)
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("tunnel_group %q has no usable members", g.id)
	}
	return nil, lastErr
}

// DialUDP tries UDP-capable members in scheduled order; applies QUIC fast-reject when none support UDP.
func (g *GroupDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	if err := checkQUICOrUDP(g, target); err != nil {
		return nil, err
	}
	order := g.SelectOrder(target)
	var lastErr error
	for _, m := range order {
		if !m.dialer.SupportsUDP() {
			continue
		}
		conn, err := m.dialer.DialUDP(ctx, target)
		if err == nil {
			g.recordSuccess(m, 0)
			return conn, nil
		}
		lastErr = err
		g.recordFailure(m, err)
	}
	if lastErr == nil {
		return nil, checkQUICOrUDP(g, target)
	}
	return nil, lastErr
}

func (g *GroupDialer) recordSuccess(m *memberHealth, rtt time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	m.failures = 0
	m.openUntil = time.Time{}
	m.lastProbeErr = nil
	if rtt > 0 {
		if !m.hasRTT {
			m.ewmaRTT = rtt
			m.hasRTT = true
		} else {
			m.ewmaRTT = time.Duration(ewmaAlpha*float64(rtt) + (1.0-ewmaAlpha)*float64(m.ewmaRTT))
		}
	}
}

func (g *GroupDialer) recordFailure(m *memberHealth, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	m.failures++
	m.lastProbeErr = err
	if m.failures >= g.failThreshold {
		m.openUntil = time.Now().Add(g.cooldown)
	}
}

// ConsistentHashKey extracts eTLD+1 for domain targets so all subdomains of a site
// (e.g. api.example.com, cdn.example.com) hash consistently to the same exit tunnel.
func ConsistentHashKey(target Addr) string {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target.Host)), ".")
	if host == "" && target.IP.IsValid() {
		return target.IP.Unmap().String()
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host
	}
	if etld1, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil && etld1 != "" {
		return etld1
	}
	return host
}

func pickConsistentHashMember(key string, candidates []int, members []*memberHealth) int {
	if len(candidates) == 1 {
		return candidates[0]
	}
	ring := make([]hashRingNode, 0, len(candidates)*vnodesPerNode)
	var idxBuf [4]byte
	for _, mIdx := range candidates {
		id := members[mIdx].dialer.ID()
		for v := 0; v < vnodesPerNode; v++ {
			h := fnv.New64a()
			_, _ = h.Write([]byte(id))
			binary.LittleEndian.PutUint32(idxBuf[:], uint32(v))
			_, _ = h.Write(idxBuf[:])
			ring = append(ring, hashRingNode{hash: h.Sum64(), member: mIdx})
		}
	}
	sort.Slice(ring, func(i, j int) bool { return ring[i].hash < ring[j].hash })

	kh := fnv.New64a()
	_, _ = kh.Write([]byte(key))
	targetHash := kh.Sum64()

	pos := sort.Search(len(ring), func(i int) bool { return ring[i].hash >= targetHash })
	if pos == len(ring) {
		pos = 0
	}
	return ring[pos].member
}

// Registry compiles and owns all live Dialers (DIRECT, REJECT, Tunnels, Chains, TunnelGroups).
type Registry struct {
	mu      sync.RWMutex
	direct  *DirectDialer
	reject  *RejectDialer
	dialers map[string]Dialer
	groups  []*GroupDialer
	tunnels map[string]config.Tunnel
}

// NewRegistry compiles tunnels and tunnel groups from cfg using binder for physical uplink pinning.
func NewRegistry(cfg *config.Config, binder platform.SocketBinder) (*Registry, error) {
	direct := NewDirectDialer(config.TargetDirect, binder, 5*time.Second)
	reject := NewRejectDialer(config.TargetReject)

	r := &Registry{
		direct:  direct,
		reject:  reject,
		dialers: map[string]Dialer{
			config.TargetDirect: direct,
			config.TargetReject: reject,
		},
		tunnels: make(map[string]config.Tunnel, len(cfg.Tunnels)),
	}

	// Pass 1: build all non-chain single-hop tunnels.
	hopMap := make(map[string]HopDialer)
	for _, t := range cfg.Tunnels {
		r.tunnels[t.ID] = t
		if t.Type == config.TunnelTypeChain {
			continue
		}
		timeout := time.Duration(t.DialTimeoutMS) * time.Millisecond
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		switch t.Type {
		case config.TunnelTypeDirect:
			r.dialers[t.ID] = NewDirectDialer(t.ID, binder, timeout)
		case config.TunnelTypeReject:
			r.dialers[t.ID] = NewRejectDialer(t.ID)
		case config.TunnelTypeSOCKS5:
			d := NewSOCKS5Dialer(t.ID, t.Address, t.Username, t.Password, t.UDPEnabled, t.QUICFastReject, timeout, direct)
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		case config.TunnelTypeSOCKS4:
			d := NewSOCKS4Dialer(t.ID, t.Address, t.Username, false, t.QUICFastReject, timeout, direct)
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		case config.TunnelTypeSOCKS4a:
			d := NewSOCKS4Dialer(t.ID, t.Address, t.Username, true, t.QUICFastReject, timeout, direct)
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		case config.TunnelTypeHTTP:
			d := NewHTTPConnectDialer(t.ID, t.Address, t.Username, t.Password, t.TLS, t.QUICFastReject, timeout, direct)
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		case config.TunnelTypeHTTPS:
			tlsCfg := t.TLS
			tlsCfg.Enabled = true
			d := NewHTTPConnectDialer(t.ID, t.Address, t.Username, t.Password, tlsCfg, t.QUICFastReject, timeout, direct)
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		case config.TunnelTypeShadowsocks:
			d, err := NewShadowsocksDialer(t.ID, t.Address, t.Cipher, t.Password, t.UDPEnabled, t.QUICFastReject, timeout, direct)
			if err != nil {
				r.Close()
				return nil, fmt.Errorf("registry: tunnel %q: %w", t.ID, err)
			}
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		case config.TunnelTypeTrojan:
			d, err := NewTrojanDialer(t.ID, t.Address, t.Password, t.TLS, t.Transport, t.UDPEnabled, t.QUICFastReject, timeout, direct)
			if err != nil {
				r.Close()
				return nil, fmt.Errorf("registry: tunnel %q: %w", t.ID, err)
			}
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		case config.TunnelTypeVLESS:
			d, err := NewVLESSDialer(t.ID, t.Address, t.UUID, t.TLS, t.Transport, t.UDPEnabled, t.QUICFastReject, timeout, direct)
			if err != nil {
				r.Close()
				return nil, fmt.Errorf("registry: tunnel %q: %w", t.ID, err)
			}
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		case config.TunnelTypeVMess:
			d, err := NewVMessDialer(t.ID, t.Address, t.UUID, t.Cipher, t.TLS, t.Transport, t.QUICFastReject, timeout, direct)
			if err != nil {
				r.Close()
				return nil, fmt.Errorf("registry: tunnel %q: %w", t.ID, err)
			}
			r.dialers[t.ID] = d
			hopMap[t.ID] = d
		default:
			r.Close()
			return nil, fmt.Errorf("registry: unknown tunnel type %q for %q", t.Type, t.ID)
		}
	}

	// Pass 2: flatten and build arbitrary N-hop chain tunnels (including nested chains).
	var expandHops func(id string, depth int) ([]HopDialer, error)
	expandHops = func(id string, depth int) ([]HopDialer, error) {
		if depth > 16 {
			return nil, fmt.Errorf("registry: chain %q exceeds max nesting depth", id)
		}
		if h, ok := hopMap[id]; ok {
			return []HopDialer{h}, nil
		}
		t, ok := r.tunnels[id]
		if !ok || t.Type != config.TunnelTypeChain {
			return nil, fmt.Errorf("registry: tunnel %q cannot be used as chain hop", id)
		}
		var out []HopDialer
		for _, subID := range t.Chain {
			subHops, err := expandHops(subID, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, subHops...)
		}
		return out, nil
	}

	for _, t := range cfg.Tunnels {
		if t.Type != config.TunnelTypeChain {
			continue
		}
		hops, err := expandHops(t.ID, 0)
		if err != nil {
			r.Close()
			return nil, err
		}
		cd, err := NewChainDialer(t.ID, hops, t.QUICFastReject, direct)
		if err != nil {
			r.Close()
			return nil, err
		}
		r.dialers[t.ID] = cd
	}

	// Pass 3: build TunnelGroups.
	for _, g := range cfg.TunnelGroups {
		members := make([]Dialer, 0, len(g.Members))
		for _, mid := range g.Members {
			d, ok := r.dialers[mid]
			if !ok {
				r.Close()
				return nil, fmt.Errorf("registry: tunnel_group %q unknown member %q", g.ID, mid)
			}
			members = append(members, d)
		}
		gd, err := NewGroupDialer(g, members)
		if err != nil {
			r.Close()
			return nil, err
		}
		r.dialers[g.ID] = gd
		r.groups = append(r.groups, gd)
	}

	return r, nil
}

// Get looks up a Dialer by target ID (DIRECT, REJECT, tunnel ID, or tunnel group ID).
func (r *Registry) Get(id string) (Dialer, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.dialers[id]
	return d, ok
}

// TunnelSpec returns the original config.Tunnel definition for diagnostics.
func (r *Registry) TunnelSpec(id string) (config.Tunnel, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tunnels[id]
	return t, ok
}

// Direct returns the Registry's physical-interface-bound DirectDialer.
func (r *Registry) Direct() *DirectDialer { return r.direct }

// Close terminates all background probe goroutines owned by TunnelGroups.
func (r *Registry) Close() {
	r.mu.Lock()
	groups := r.groups
	r.groups = nil
	r.mu.Unlock()
	for _, g := range groups {
		g.Close()
	}
}
