// Package config defines the FlowGate declarative configuration model,
// validation rules, and built-in scenario template generators.
// Schema reference: spec/flowgate-config.schema.json.
package config

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	SchemaVersion = "1.0"

	ModeLocalGateway = "local_gateway"
	ModeUtunTun      = "utun_tun"

	TargetDirect = "DIRECT"
	TargetReject = "REJECT"

	TunnelTypeDirect      = "direct"
	TunnelTypeReject      = "reject"
	TunnelTypeSOCKS5      = "socks5"
	TunnelTypeSOCKS4      = "socks4"
	TunnelTypeSOCKS4a     = "socks4a"
	TunnelTypeHTTP        = "http"
	TunnelTypeHTTPS       = "https"
	TunnelTypeShadowsocks = "shadowsocks"
	TunnelTypeTrojan      = "trojan"
	TunnelTypeVLESS       = "vless"
	TunnelTypeVMess       = "vmess"
	TunnelTypeChain       = "chain"

	TransportTCP = "tcp"
	TransportWS  = "ws"

	StrategyFailover       = "failover"
	StrategyLowestRTT      = "lowest_rtt"
	StrategyConsistentHash = "consistent_hash"

	DNSModeTCP = "tcp"
	DNSModeDoH = "doh"
)

// Config is the root FlowGate declarative configuration document.
type Config struct {
	SchemaVersion    string               `json:"schema_version"`
	ProfileName      string               `json:"profile_name,omitempty"`
	Engine           EngineConfig         `json:"engine"`
	DNS              DNSConfig            `json:"dns"`
	LocalDirectCIDRs []string             `json:"local_direct_cidrs,omitempty"`
	Subscriptions    []SubscriptionConfig `json:"subscriptions,omitempty"`
	Tunnels          []Tunnel             `json:"tunnels"`
	TunnelGroups     []TunnelGroup        `json:"tunnel_groups,omitempty"`
	Policies         []Policy             `json:"policies"`
	DefaultTarget    string               `json:"default_target"`
}

// UnsupportedNode describes a node encountered during subscription parsing whose protocol,
// cipher, or transport is not natively supported by FlowGate's clean-room dialers.
type UnsupportedNode struct {
	Name              string `json:"name"`
	Protocol          string `json:"protocol"`
	UnsupportedReason string `json:"unsupported_reason"`
}

// SubscriptionConfig stores a persisted remote or text-imported subscription profile
// along with parsed traffic quota, expiration, and node counts.
type SubscriptionConfig struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	URL               string            `json:"url,omitempty"`
	NodePrefix        string            `json:"node_prefix,omitempty"`
	GroupID           string            `json:"group_id,omitempty"`
	UploadBytes       uint64            `json:"upload_bytes,omitempty"`
	DownloadBytes     uint64            `json:"download_bytes,omitempty"`
	UsedBytes         uint64            `json:"used_bytes,omitempty"`
	TotalBytes        uint64            `json:"total_bytes,omitempty"`
	ExpireUnix        int64             `json:"expire_unix,omitempty"`
	UpdateIntervalHrs int               `json:"update_interval_hrs,omitempty"`
	UpdatedAt         string            `json:"updated_at,omitempty"`
	NodeCount         int               `json:"node_count"`
	SupportedCount    int               `json:"supported_count"`
	UnsupportedCount  int               `json:"unsupported_count"`
	UnsupportedNodes  []UnsupportedNode `json:"unsupported_nodes,omitempty"`
}

// EngineConfig configures the dual-gear routing runtime and RPC server.
type EngineConfig struct {
	Mode         string             `json:"mode"`
	LocalGateway LocalGatewayConfig `json:"local_gateway,omitempty"`
	Utun         UtunConfig         `json:"utun,omitempty"`
	RPC          RPCConfig          `json:"rpc,omitempty"`
}

// LocalGatewayConfig configures Gear 1 (unprivileged local HTTP + SOCKS5 mixed gateway).
type LocalGatewayConfig struct {
	ListenAddr string `json:"listen_addr,omitempty"`
	AllowLAN   bool   `json:"allow_lan,omitempty"`
}

// UtunConfig configures Gear 2 (macOS utun virtual interface + gVisor userspace stack).
type UtunConfig struct {
	InterfaceName string   `json:"interface_name,omitempty"`
	MTU           int      `json:"mtu,omitempty"`
	IPv4CIDR      string   `json:"ipv4_cidr,omitempty"`
	IPv6CIDR      string   `json:"ipv6_cidr,omitempty"`
	AutoRoute     bool     `json:"auto_route"`
	BypassRFC1918 bool     `json:"bypass_rfc1918"`
	BypassCIDRs   []string `json:"bypass_cidrs,omitempty"`
	BindInterface string   `json:"bind_interface,omitempty"`
}

// RPCConfig configures the local RPC IPC control plane (Unix Domain Socket on
// macOS/Linux or Named Pipe on Windows).
type RPCConfig struct {
	// SocketPath is the Unix Domain Socket path on POSIX platforms or the local
	// Named Pipe path (\\.\pipe\FlowGate-<SID>) on Windows.
	SocketPath string `json:"socket_path,omitempty"`
	// SocketMode configures the POSIX octal permission bits for the Unix Domain
	// Socket (default "0660"). It has no effect on Windows, where Named Pipe
	// access is enforced via a restricted SDDL DACL instead of POSIX mode bits.
	SocketMode string `json:"socket_mode,omitempty"`
}

// DNSConfig configures Fake-IP allocation, direct/proxied upstreams, and sniffing.
type DNSConfig struct {
	FakeIP         FakeIPConfig   `json:"fake_ip"`
	UpstreamDirect []string       `json:"upstream_direct,omitempty"`
	UpstreamProxy  ProxyDNSConfig `json:"upstream_proxy"`
	Sniffing       SniffingConfig `json:"sniffing"`
}

// FakeIPConfig configures the RFC 2544 (198.18.0.0/15) Fake-IP address pool.
type FakeIPConfig struct {
	Enabled       bool     `json:"enabled"`
	CIDR          string   `json:"cidr,omitempty"`
	PoolSize      int      `json:"pool_size,omitempty"`
	TTLSeconds    int      `json:"ttl_seconds,omitempty"`
	BypassDomains []string `json:"bypass_domains,omitempty"`
}

// ProxyDNSConfig configures remote DNS resolution through a tunnel (RFC 1035 TCP or RFC 8484 DoH).
type ProxyDNSConfig struct {
	Mode     string `json:"mode,omitempty"`
	Server   string `json:"server,omitempty"`
	TunnelID string `json:"tunnel_id,omitempty"`
}

// SniffingConfig configures read-only first-packet protocol host sniffing.
type SniffingConfig struct {
	Enabled  bool `json:"enabled"`
	TLSSNI   bool `json:"tls_sni"`
	QUICSNI  bool `json:"quic_sni"`
	HTTPHost bool `json:"http_host"`
}

// TLSConfig configures upstream TLS for HTTPS CONNECT or secure tunnels.
type TLSConfig struct {
	Enabled            bool     `json:"enabled"`
	ServerName         string   `json:"server_name,omitempty"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify,omitempty"`
	ALPN               []string `json:"alpn,omitempty"`
}

// TransportConfig configures optional stream framing such as WebSocket for Trojan/VLESS/VMess.
type TransportConfig struct {
	Type    string            `json:"type,omitempty"` // "tcp" (default) or "ws"
	Path    string            `json:"path,omitempty"`
	Host    string            `json:"host,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

// Tunnel defines an outbound exit tunnel (出口通道) or an N-hop chain.
type Tunnel struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Type           string           `json:"type"`
	Address        string           `json:"address,omitempty"`
	Username       string           `json:"username,omitempty"`
	Password       string           `json:"password,omitempty"`
	Cipher         string           `json:"cipher,omitempty"`
	UUID           string           `json:"uuid,omitempty"`
	AlterID        int              `json:"alter_id,omitempty"`
	Flow           string           `json:"flow,omitempty"`
	TLS            TLSConfig        `json:"tls,omitempty"`
	Transport      *TransportConfig `json:"transport,omitempty"`
	UDPEnabled     bool             `json:"udp_enabled,omitempty"`
	QUICFastReject bool             `json:"quic_fast_reject,omitempty"`
	Chain          []string         `json:"chain,omitempty"`
	DialTimeoutMS  int              `json:"dial_timeout_ms,omitempty"`
	SubscriptionID string           `json:"subscription_id,omitempty"`
}

// TunnelGroup defines a logical group of exit tunnels (通道组) with scheduling policy.
type TunnelGroup struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Strategy         string   `json:"strategy"`
	Members          []string `json:"members"`
	ProbeTarget      string   `json:"probe_target,omitempty"`
	ProbeIntervalSec int      `json:"probe_interval_sec,omitempty"`
	FailThreshold    int      `json:"fail_threshold,omitempty"`
	CooldownSec      int      `json:"cooldown_sec,omitempty"`
}

// Policy defines a single ordered routing policy (流向策略).
type Policy struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Enabled     bool        `json:"enabled"`
	Description string      `json:"description,omitempty"`
	Match       PolicyMatch `json:"match"`
	Target      string      `json:"target"`
}

// PolicyMatch specifies match criteria; non-empty dimensions are ANDed together.
type PolicyMatch struct {
	Processes          []string `json:"processes,omitempty"`
	IncludeDescendants *bool    `json:"include_descendants,omitempty"`
	Domains            []string `json:"domains,omitempty"`
	DomainSuffixes     []string `json:"domain_suffixes,omitempty"`
	DomainWildcards    []string `json:"domain_wildcards,omitempty"`
	CIDRs              []string `json:"cidrs,omitempty"`
	Ports              []string `json:"ports,omitempty"`
	Protocols          []string `json:"protocols,omitempty"`
}

// ShouldIncludeDescendants returns whether ancestor process matching is enabled (default true).
func (m PolicyMatch) ShouldIncludeDescendants() bool {
	if m.IncludeDescendants == nil {
		return true
	}
	return *m.IncludeDescendants
}

// DefaultLocalDirectCIDRs returns standard private, loopback, and link-local ranges
// per RFC 1918, RFC 3927, RFC 4193, and RFC 6598.
func DefaultLocalDirectCIDRs() []string {
	return []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"100.64.0.0/10",
		"::1/128",
		"fe80::/10",
		"fc00::/7",
	}
}

// DefaultConfig returns a valid baseline configuration in local_gateway mode.
func DefaultConfig() *Config {
	return &Config{
		SchemaVersion: SchemaVersion,
		ProfileName:   "Default Profile",
		Engine: EngineConfig{
			Mode: ModeLocalGateway,
			LocalGateway: LocalGatewayConfig{
				ListenAddr: "127.0.0.1:7890",
				AllowLAN:   false,
			},
			Utun: UtunConfig{
				MTU:           1500,
				IPv4CIDR:      "198.18.0.1/15",
				AutoRoute:     true,
				BypassRFC1918: true,
			},
			RPC: RPCConfig{
				SocketPath: DefaultUserSocketPath(),
				SocketMode: "0660",
			},
		},
		DNS: DNSConfig{
			FakeIP: FakeIPConfig{
				Enabled:    true,
				CIDR:       "198.18.0.0/15",
				PoolSize:   32768,
				TTLSeconds: 60,
				BypassDomains: []string{
					"localhost",
					"*.local",
					"*.lan",
					"*.home.arpa",
					"*.internal",
				},
			},
			UpstreamDirect: []string{"223.5.5.5:53", "114.114.114.114:53"},
			UpstreamProxy: ProxyDNSConfig{
				Mode:   DNSModeTCP,
				Server: "1.1.1.1:53",
			},
			Sniffing: SniffingConfig{
				Enabled:  true,
				TLSSNI:   true,
				QUICSNI:  true,
				HTTPHost: true,
			},
		},
		LocalDirectCIDRs: DefaultLocalDirectCIDRs(),
		Tunnels:          []Tunnel{},
		TunnelGroups:     []TunnelGroup{},
		Policies:         []Policy{},
		DefaultTarget:    TargetDirect,
	}
}

// ApplyDefaults populates omitted optional fields with safe defaults.
func (c *Config) ApplyDefaults() {
	if c.SchemaVersion == "" {
		c.SchemaVersion = SchemaVersion
	}
	if c.Engine.Mode == "" {
		c.Engine.Mode = ModeLocalGateway
	}
	if c.Engine.LocalGateway.ListenAddr == "" {
		c.Engine.LocalGateway.ListenAddr = "127.0.0.1:7890"
	}
	if c.Engine.Utun.MTU == 0 {
		c.Engine.Utun.MTU = 1500
	}
	if c.Engine.Utun.IPv4CIDR == "" {
		c.Engine.Utun.IPv4CIDR = "198.18.0.1/15"
	}
	if c.Engine.RPC.SocketPath == "" {
		c.Engine.RPC.SocketPath = DefaultUserSocketPath()
	}
	if c.Engine.RPC.SocketMode == "" {
		c.Engine.RPC.SocketMode = "0660"
	}
	if c.DNS.FakeIP.CIDR == "" {
		c.DNS.FakeIP.CIDR = "198.18.0.0/15"
	}
	if c.DNS.FakeIP.PoolSize == 0 {
		c.DNS.FakeIP.PoolSize = 32768
	}
	if c.DNS.FakeIP.TTLSeconds == 0 {
		c.DNS.FakeIP.TTLSeconds = 60
	}
	if c.DNS.UpstreamProxy.Mode == "" {
		c.DNS.UpstreamProxy.Mode = DNSModeTCP
	}
	if c.DNS.UpstreamProxy.Server == "" {
		c.DNS.UpstreamProxy.Server = "1.1.1.1:53"
	}
	if c.LocalDirectCIDRs == nil {
		c.LocalDirectCIDRs = DefaultLocalDirectCIDRs()
	}
	if c.DefaultTarget == "" {
		c.DefaultTarget = TargetDirect
	}
	for i := range c.Tunnels {
		if c.Tunnels[i].DialTimeoutMS == 0 {
			c.Tunnels[i].DialTimeoutMS = 5000
		}
	}
	for i := range c.TunnelGroups {
		if c.TunnelGroups[i].ProbeIntervalSec == 0 {
			c.TunnelGroups[i].ProbeIntervalSec = 30
		}
		if c.TunnelGroups[i].FailThreshold == 0 {
			c.TunnelGroups[i].FailThreshold = 2
		}
		if c.TunnelGroups[i].CooldownSec == 0 {
			c.TunnelGroups[i].CooldownSec = 30
		}
	}
}

// ParseJSON decodes JSON bytes into a Config, applies defaults, and validates it.
func ParseJSON(data []byte) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Clone deep-copies the configuration via JSON round-trip.
func (c *Config) Clone() (*Config, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var out Config
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Validate checks all structural, referential, and network constraints.
func (c *Config) Validate() error {
	if c.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %q (want %q)", c.SchemaVersion, SchemaVersion)
	}
	switch c.Engine.Mode {
	case ModeLocalGateway, ModeUtunTun:
	default:
		return fmt.Errorf("invalid engine.mode %q", c.Engine.Mode)
	}
	if !c.Engine.LocalGateway.AllowLAN && c.Engine.LocalGateway.ListenAddr != "" {
		if err := validateLoopbackListenAddr(c.Engine.LocalGateway.ListenAddr); err != nil {
			return fmt.Errorf("engine.local_gateway.listen_addr %q rejected when allow_lan is false: %w", c.Engine.LocalGateway.ListenAddr, err)
		}
	}
	if c.Engine.Utun.MTU < 576 || c.Engine.Utun.MTU > 9000 {
		return fmt.Errorf("invalid engine.utun.mtu %d (must be 576..9000)", c.Engine.Utun.MTU)
	}
	if c.Engine.Utun.IPv4CIDR != "" {
		if _, err := netip.ParsePrefix(c.Engine.Utun.IPv4CIDR); err != nil {
			return fmt.Errorf("invalid engine.utun.ipv4_cidr %q: %w", c.Engine.Utun.IPv4CIDR, err)
		}
	}
	if c.Engine.Utun.IPv6CIDR != "" {
		if _, err := netip.ParsePrefix(c.Engine.Utun.IPv6CIDR); err != nil {
			return fmt.Errorf("invalid engine.utun.ipv6_cidr %q: %w", c.Engine.Utun.IPv6CIDR, err)
		}
	}
	if c.Engine.RPC.SocketMode != "" {
		if len(c.Engine.RPC.SocketMode) != 4 || c.Engine.RPC.SocketMode[0] != '0' {
			return fmt.Errorf("invalid engine.rpc.socket_mode %q", c.Engine.RPC.SocketMode)
		}
		if _, err := strconv.ParseUint(c.Engine.RPC.SocketMode, 8, 32); err != nil {
			return fmt.Errorf("invalid engine.rpc.socket_mode %q: %w", c.Engine.RPC.SocketMode, err)
		}
	}
	if c.DNS.FakeIP.CIDR != "" {
		pfx, err := netip.ParsePrefix(c.DNS.FakeIP.CIDR)
		if err != nil || !pfx.Addr().Is4() {
			return fmt.Errorf("invalid dns.fake_ip.cidr %q: must be IPv4 CIDR", c.DNS.FakeIP.CIDR)
		}
	}
	switch c.DNS.UpstreamProxy.Mode {
	case DNSModeTCP, DNSModeDoH:
	default:
		return fmt.Errorf("invalid dns.upstream_proxy.mode %q", c.DNS.UpstreamProxy.Mode)
	}

	for _, cidr := range c.LocalDirectCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid local_direct_cidrs entry %q: %w", cidr, err)
		}
	}
	for _, cidr := range c.Engine.Utun.BypassCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return fmt.Errorf("invalid engine.utun.bypass_cidrs entry %q: %w", cidr, err)
		}
	}

	tunnelMap := make(map[string]Tunnel, len(c.Tunnels))
	for _, t := range c.Tunnels {
		if t.ID == "" {
			return fmt.Errorf("tunnel id must not be empty")
		}
		if strings.EqualFold(t.ID, TargetDirect) || strings.EqualFold(t.ID, TargetReject) {
			return fmt.Errorf("tunnel id %q conflicts with builtin target", t.ID)
		}
		if _, exists := tunnelMap[t.ID]; exists {
			return fmt.Errorf("duplicate tunnel id %q", t.ID)
		}
		switch t.Type {
		case TunnelTypeDirect, TunnelTypeReject:
		case TunnelTypeSOCKS5, TunnelTypeSOCKS4, TunnelTypeSOCKS4a, TunnelTypeHTTP, TunnelTypeHTTPS:
			if t.Address == "" {
				return fmt.Errorf("tunnel %q (%s) requires address", t.ID, t.Type)
			}
		case TunnelTypeShadowsocks:
			if t.Address == "" {
				return fmt.Errorf("tunnel %q (shadowsocks) requires address", t.ID)
			}
			if _, ok := NormalizeShadowsocksCipher(t.Cipher); !ok {
				return fmt.Errorf("tunnel %q (shadowsocks) has unsupported cipher %q", t.ID, t.Cipher)
			}
			if t.Password == "" {
				return fmt.Errorf("tunnel %q (shadowsocks) requires password", t.ID)
			}
		case TunnelTypeTrojan:
			if t.Address == "" {
				return fmt.Errorf("tunnel %q (trojan) requires address", t.ID)
			}
			if t.Password == "" {
				return fmt.Errorf("tunnel %q (trojan) requires password", t.ID)
			}
			if err := validateTransport(t.ID, t.Transport); err != nil {
				return err
			}
		case TunnelTypeVLESS:
			if t.Address == "" {
				return fmt.Errorf("tunnel %q (vless) requires address", t.ID)
			}
			if _, err := ParseUUID(t.UUID); err != nil {
				return fmt.Errorf("tunnel %q (vless) invalid uuid: %w", t.ID, err)
			}
			if err := validateTransport(t.ID, t.Transport); err != nil {
				return err
			}
		case TunnelTypeVMess:
			if t.Address == "" {
				return fmt.Errorf("tunnel %q (vmess) requires address", t.ID)
			}
			if _, err := ParseUUID(t.UUID); err != nil {
				return fmt.Errorf("tunnel %q (vmess) invalid uuid: %w", t.ID, err)
			}
			if _, ok := NormalizeVMessCipher(t.Cipher); !ok {
				return fmt.Errorf("tunnel %q (vmess) has unsupported cipher %q", t.ID, t.Cipher)
			}
			if err := validateTransport(t.ID, t.Transport); err != nil {
				return err
			}
		case TunnelTypeChain:
			if len(t.Chain) < 2 {
				return fmt.Errorf("chain tunnel %q requires at least 2 hops", t.ID)
			}
		default:
			return fmt.Errorf("tunnel %q has unknown type %q", t.ID, t.Type)
		}
		tunnelMap[t.ID] = t
	}

	seenSub := make(map[string]bool, len(c.Subscriptions))
	for _, s := range c.Subscriptions {
		if s.ID == "" {
			return fmt.Errorf("subscription id must not be empty")
		}
		if seenSub[s.ID] {
			return fmt.Errorf("duplicate subscription id %q", s.ID)
		}
		seenSub[s.ID] = true
		if strings.TrimSpace(s.Name) == "" {
			return fmt.Errorf("subscription %q requires name", s.ID)
		}
	}

	// Validate chain tunnel references and detect cycles.
	for _, t := range c.Tunnels {
		if t.Type != TunnelTypeChain {
			continue
		}
		visited := map[string]bool{t.ID: true}
		if err := validateChain(t.ID, tunnelMap, visited); err != nil {
			return err
		}
	}

	groupMap := make(map[string]TunnelGroup, len(c.TunnelGroups))
	for _, g := range c.TunnelGroups {
		if g.ID == "" {
			return fmt.Errorf("tunnel_group id must not be empty")
		}
		if _, exists := tunnelMap[g.ID]; exists {
			return fmt.Errorf("tunnel_group id %q conflicts with tunnel id", g.ID)
		}
		if _, exists := groupMap[g.ID]; exists {
			return fmt.Errorf("duplicate tunnel_group id %q", g.ID)
		}
		switch g.Strategy {
		case StrategyFailover, StrategyLowestRTT, StrategyConsistentHash:
		default:
			return fmt.Errorf("tunnel_group %q has invalid strategy %q", g.ID, g.Strategy)
		}
		if len(g.Members) == 0 {
			return fmt.Errorf("tunnel_group %q requires at least one member", g.ID)
		}
		for _, m := range g.Members {
			if !isValidTunnelTarget(m, tunnelMap, nil) {
				return fmt.Errorf("tunnel_group %q references unknown member %q", g.ID, m)
			}
		}
		groupMap[g.ID] = g
	}

	if c.DNS.UpstreamProxy.TunnelID != "" && !isValidTunnelTarget(c.DNS.UpstreamProxy.TunnelID, tunnelMap, groupMap) {
		return fmt.Errorf("dns.upstream_proxy.tunnel_id %q does not exist", c.DNS.UpstreamProxy.TunnelID)
	}

	seenPolicy := make(map[string]bool, len(c.Policies))
	for _, p := range c.Policies {
		if p.ID == "" {
			return fmt.Errorf("policy id must not be empty")
		}
		if seenPolicy[p.ID] {
			return fmt.Errorf("duplicate policy id %q", p.ID)
		}
		seenPolicy[p.ID] = true
		if !isValidTunnelTarget(p.Target, tunnelMap, groupMap) {
			return fmt.Errorf("policy %q references unknown target %q", p.ID, p.Target)
		}
		for _, cidr := range p.Match.CIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("policy %q has invalid CIDR %q: %w", p.ID, cidr, err)
			}
		}
		for _, pr := range p.Match.Ports {
			if _, _, err := ParsePortRange(pr); err != nil {
				return fmt.Errorf("policy %q has invalid port %q: %w", p.ID, pr, err)
			}
		}
		for _, proto := range p.Match.Protocols {
			switch strings.ToLower(proto) {
			case "tcp", "udp":
			default:
				return fmt.Errorf("policy %q has invalid protocol %q", p.ID, proto)
			}
		}
	}

	if !isValidTunnelTarget(c.DefaultTarget, tunnelMap, groupMap) {
		return fmt.Errorf("default_target %q does not exist", c.DefaultTarget)
	}
	return nil
}

func validateChain(id string, tunnels map[string]Tunnel, visiting map[string]bool) error {
	t := tunnels[id]
	for _, hop := range t.Chain {
		if visiting[hop] {
			return fmt.Errorf("chain tunnel %q contains cycle through %q", id, hop)
		}
		next, ok := tunnels[hop]
		if !ok {
			return fmt.Errorf("chain tunnel %q references unknown hop %q", id, hop)
		}
		if next.Type == TunnelTypeDirect || next.Type == TunnelTypeReject {
			return fmt.Errorf("chain tunnel %q cannot include %q (%s) as a hop", id, hop, next.Type)
		}
		if next.Type == TunnelTypeChain {
			visiting[hop] = true
			if err := validateChain(hop, tunnels, visiting); err != nil {
				return err
			}
			delete(visiting, hop)
		}
	}
	return nil
}

func isValidTunnelTarget(target string, tunnels map[string]Tunnel, groups map[string]TunnelGroup) bool {
	if target == TargetDirect || target == TargetReject {
		return true
	}
	if _, ok := tunnels[target]; ok {
		return true
	}
	if groups != nil {
		if _, ok := groups[target]; ok {
			return true
		}
	}
	return false
}

// validateLoopbackListenAddr ensures listenAddr binds exclusively to a loopback host
// ("127.0.0.1", "::1", any 127.0.0.0/8 loopback IP, or "localhost").
func validateLoopbackListenAddr(listenAddr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return fmt.Errorf("invalid host:port: %w", err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("wildcard bind address is not loopback")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("host %q is not a loopback address", host)
	}
	if !ip.Unmap().IsLoopback() {
		return fmt.Errorf("host %q is not a loopback address", host)
	}
	return nil
}

// ParsePortRange parses either a single port ("443") or an inclusive range ("8000-8999").
func ParsePortRange(spec string) (uint16, uint16, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, fmt.Errorf("empty port spec")
	}
	parts := strings.Split(spec, "-")
	switch len(parts) {
	case 1:
		p, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil || p < 1 || p > 65535 {
			return 0, 0, fmt.Errorf("port out of range: %q", spec)
		}
		return uint16(p), uint16(p), nil
	case 2:
		start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
			return 0, 0, fmt.Errorf("invalid port range: %q", spec)
		}
		return uint16(start), uint16(end), nil
	default:
		return 0, 0, fmt.Errorf("invalid port spec: %q", spec)
	}
}

// ParseUUID parses a canonical 36-char hyphenated or 32-char hex UUID into 16 raw bytes.
func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(cleaned) != 32 {
		return out, fmt.Errorf("expected 32 hex chars in UUID, got %d", len(cleaned))
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil || len(b) != 16 {
		return out, fmt.Errorf("invalid hex in UUID %q", s)
	}
	copy(out[:], b)
	return out, nil
}

// NormalizeShadowsocksCipher validates and canonicalizes supported AEAD Shadowsocks ciphers.
func NormalizeShadowsocksCipher(cipher string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(cipher)) {
	case "aes-128-gcm":
		return "aes-128-gcm", true
	case "aes-256-gcm":
		return "aes-256-gcm", true
	case "chacha20-poly1305", "chacha20-ietf-poly1305":
		return "chacha20-poly1305", true
	default:
		return "", false
	}
}

// NormalizeVMessCipher validates and canonicalizes supported VMess AEAD ciphers.
func NormalizeVMessCipher(cipher string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(cipher)) {
	case "", "auto", "aes-128-gcm":
		return "aes-128-gcm", true
	case "chacha20-poly1305", "chacha20-ietf-poly1305":
		return "chacha20-poly1305", true
	case "none", "zero":
		return "none", true
	default:
		return "", false
	}
}

func validateTransport(tunnelID string, tr *TransportConfig) error {
	if tr == nil || tr.Type == "" {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(tr.Type)) {
	case TransportTCP, TransportWS:
		return nil
	default:
		return fmt.Errorf("tunnel %q has unsupported transport %q (supported: tcp, ws)", tunnelID, tr.Type)
	}
}
