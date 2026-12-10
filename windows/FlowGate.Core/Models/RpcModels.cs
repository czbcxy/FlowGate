using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FlowGate.Core.Models;

/// <summary>
/// Shared JSON serializer options aligned with FlowGate Go core NDJSON RPC
/// and config schema v1.0 (snake_case properties, omit null optional fields).
/// </summary>
public static class FlowGateJson
{
    public static readonly JsonSerializerOptions WireOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    public static readonly JsonSerializerOptions PrettyOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = true,
    };
}

public static class FlowGateConstants
{
    public const string SchemaVersion = "1.0";
    public const string ModeLocalGateway = "local_gateway";
    public const string ModeUtunTun = "utun_tun";
    public const string TargetDirect = "DIRECT";
    public const string TargetReject = "REJECT";
    public const string StrategyLowestRtt = "lowest_rtt";
    public const string StrategyFailover = "failover";
    public const string StrategyConsistentHash = "consistent_hash";
}

// MARK: - NDJSON RPC Envelopes

public sealed class RpcRequest
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("method")]
    public string Method { get; set; } = string.Empty;

    [JsonPropertyName("params")]
    public object? Params { get; set; }
}

public sealed class RpcResponse<T>
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("ok")]
    public bool Ok { get; set; }

    [JsonPropertyName("result")]
    public T? Result { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }
}

// MARK: - Configuration Schema v1.0 (aligned with core/internal/config/config.go)

public sealed class FlowGateConfig
{
    [JsonPropertyName("schema_version")]
    public string SchemaVersion { get; set; } = FlowGateConstants.SchemaVersion;

    [JsonPropertyName("profile_name")]
    public string? ProfileName { get; set; } = "Default Profile";

    [JsonPropertyName("engine")]
    public EngineConfig Engine { get; set; } = new();

    [JsonPropertyName("dns")]
    public DnsConfig Dns { get; set; } = new();

    [JsonPropertyName("local_direct_cidrs")]
    public List<string>? LocalDirectCidrs { get; set; }

    [JsonPropertyName("subscriptions")]
    public List<SubscriptionConfig>? Subscriptions { get; set; }

    [JsonPropertyName("tunnels")]
    public List<TunnelConfig> Tunnels { get; set; } = [];

    [JsonPropertyName("tunnel_groups")]
    public List<TunnelGroupConfig>? TunnelGroups { get; set; }

    [JsonPropertyName("policies")]
    public List<PolicyConfig> Policies { get; set; } = [];

    [JsonPropertyName("default_target")]
    public string DefaultTarget { get; set; } = FlowGateConstants.TargetDirect;

    public string ResolveTargetDisplayName(string? targetId)
    {
        if (string.IsNullOrWhiteSpace(targetId))
        {
            return "未设置";
        }
        if (string.Equals(targetId, FlowGateConstants.TargetDirect, StringComparison.OrdinalIgnoreCase))
        {
            return "不走代理 (DIRECT)";
        }
        if (string.Equals(targetId, FlowGateConstants.TargetReject, StringComparison.OrdinalIgnoreCase))
        {
            return "拦截 (REJECT)";
        }
        var tunnel = Tunnels.FirstOrDefault(t => string.Equals(t.Id, targetId, StringComparison.Ordinal));
        if (tunnel is not null)
        {
            return string.IsNullOrWhiteSpace(tunnel.Name) ? tunnel.Id : tunnel.Name;
        }
        var group = TunnelGroups?.FirstOrDefault(g => string.Equals(g.Id, targetId, StringComparison.Ordinal));
        if (group is not null)
        {
            return string.IsNullOrWhiteSpace(group.Name) ? group.Id : group.Name;
        }
        return targetId;
    }
}

public sealed class EngineConfig
{
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = FlowGateConstants.ModeLocalGateway;

    [JsonPropertyName("local_gateway")]
    public LocalGatewayConfig LocalGateway { get; set; } = new();

    [JsonPropertyName("utun")]
    public UtunConfig Utun { get; set; } = new();

    [JsonPropertyName("rpc")]
    public RpcConfig Rpc { get; set; } = new();
}

public sealed class LocalGatewayConfig
{
    [JsonPropertyName("listen_addr")]
    public string ListenAddr { get; set; } = "127.0.0.1:7890";

    [JsonPropertyName("allow_lan")]
    public bool AllowLan { get; set; }
}

public sealed class UtunConfig
{
    [JsonPropertyName("interface_name")]
    public string? InterfaceName { get; set; }

    [JsonPropertyName("mtu")]
    public int Mtu { get; set; } = 1500;

    [JsonPropertyName("ipv4_cidr")]
    public string Ipv4Cidr { get; set; } = "198.18.0.1/15";

    [JsonPropertyName("ipv6_cidr")]
    public string? Ipv6Cidr { get; set; }

    [JsonPropertyName("auto_route")]
    public bool AutoRoute { get; set; } = true;

    [JsonPropertyName("bypass_rfc1918")]
    public bool BypassRfc1918 { get; set; } = true;

    [JsonPropertyName("bypass_cidrs")]
    public List<string>? BypassCidrs { get; set; }

    [JsonPropertyName("bind_interface")]
    public string? BindInterface { get; set; }
}

public sealed class RpcConfig
{
    [JsonPropertyName("socket_path")]
    public string SocketPath { get; set; } = string.Empty;

    [JsonPropertyName("socket_mode")]
    public string SocketMode { get; set; } = "0660";
}

public sealed class DnsConfig
{
    [JsonPropertyName("fake_ip")]
    public FakeIpConfig FakeIp { get; set; } = new();

    [JsonPropertyName("upstream_direct")]
    public List<string>? UpstreamDirect { get; set; }

    [JsonPropertyName("upstream_proxy")]
    public ProxyDnsConfig UpstreamProxy { get; set; } = new();

    [JsonPropertyName("sniffing")]
    public SniffingConfig Sniffing { get; set; } = new();
}

public sealed class FakeIpConfig
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    [JsonPropertyName("cidr")]
    public string Cidr { get; set; } = "198.18.0.0/15";

    [JsonPropertyName("pool_size")]
    public int PoolSize { get; set; } = 32768;

    [JsonPropertyName("ttl_seconds")]
    public int TtlSeconds { get; set; } = 60;

    [JsonPropertyName("bypass_domains")]
    public List<string>? BypassDomains { get; set; }
}

public sealed class ProxyDnsConfig
{
    [JsonPropertyName("mode")]
    public string Mode { get; set; } = "tcp";

    [JsonPropertyName("server")]
    public string Server { get; set; } = "1.1.1.1:53";

    [JsonPropertyName("tunnel_id")]
    public string? TunnelId { get; set; }
}

public sealed class SniffingConfig
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    [JsonPropertyName("tls_sni")]
    public bool TlsSni { get; set; } = true;

    [JsonPropertyName("quic_sni")]
    public bool QuicSni { get; set; } = true;

    [JsonPropertyName("http_host")]
    public bool HttpHost { get; set; } = true;
}

public sealed class TlsConfig
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("server_name")]
    public string? ServerName { get; set; }

    [JsonPropertyName("insecure_skip_verify")]
    public bool InsecureSkipVerify { get; set; }

    [JsonPropertyName("alpn")]
    public List<string>? Alpn { get; set; }
}

public sealed class TransportConfig
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = "tcp";

    [JsonPropertyName("path")]
    public string? Path { get; set; }

    [JsonPropertyName("host")]
    public string? Host { get; set; }

    [JsonPropertyName("headers")]
    public Dictionary<string, string>? Headers { get; set; }
}

public sealed class UnsupportedNode
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;

    [JsonPropertyName("unsupported_reason")]
    public string UnsupportedReason { get; set; } = string.Empty;
}

public sealed class SubscriptionConfig
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("url")]
    public string? Url { get; set; }

    [JsonPropertyName("node_prefix")]
    public string? NodePrefix { get; set; }

    [JsonPropertyName("group_id")]
    public string? GroupId { get; set; }

    [JsonPropertyName("upload_bytes")]
    public ulong UploadBytes { get; set; }

    [JsonPropertyName("download_bytes")]
    public ulong DownloadBytes { get; set; }

    [JsonPropertyName("used_bytes")]
    public ulong UsedBytes { get; set; }

    [JsonPropertyName("total_bytes")]
    public ulong TotalBytes { get; set; }

    [JsonPropertyName("expire_unix")]
    public long ExpireUnix { get; set; }

    [JsonPropertyName("update_interval_hrs")]
    public int UpdateIntervalHrs { get; set; }

    [JsonPropertyName("updated_at")]
    public string? UpdatedAt { get; set; }

    [JsonPropertyName("node_count")]
    public int NodeCount { get; set; }

    [JsonPropertyName("supported_count")]
    public int SupportedCount { get; set; }

    [JsonPropertyName("unsupported_count")]
    public int UnsupportedCount { get; set; }

    [JsonPropertyName("unsupported_nodes")]
    public List<UnsupportedNode>? UnsupportedNodes { get; set; }

    [JsonIgnore]
    public double UsageFraction => TotalBytes > 0 ? Math.Clamp((double)UsedBytes / TotalBytes, 0.0, 1.0) : 0.0;
}

public sealed class ImportSubscriptionRequest
{
    [JsonPropertyName("url")]
    public string? Url { get; set; }

    [JsonPropertyName("raw_text")]
    public string? RawText { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("strategy")]
    public string? Strategy { get; set; } = FlowGateConstants.StrategyLowestRtt;

    [JsonPropertyName("set_as_default")]
    public bool SetAsDefault { get; set; } = true;

    [JsonPropertyName("user_agent")]
    public string? UserAgent { get; set; }
}

public sealed class SubscriptionImportResult
{
    [JsonPropertyName("subscription")]
    public SubscriptionConfig Subscription { get; set; } = new();

    [JsonPropertyName("imported_tunnels")]
    public List<TunnelConfig> ImportedTunnels { get; set; } = [];

    [JsonPropertyName("group")]
    public TunnelGroupConfig? Group { get; set; }

    [JsonPropertyName("unsupported_nodes")]
    public List<UnsupportedNode>? UnsupportedNodes { get; set; }

    [JsonPropertyName("config")]
    public FlowGateConfig Config { get; set; } = new();
}

public sealed class LocalProxyCandidate
{
    [JsonPropertyName("address")]
    public string Address { get; set; } = string.Empty;

    [JsonPropertyName("port")]
    public int Port { get; set; }

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;

    [JsonPropertyName("mixed")]
    public bool Mixed { get; set; }

    [JsonPropertyName("latency_ms")]
    public long LatencyMs { get; set; }

    [JsonPropertyName("label")]
    public string Label { get; set; } = string.Empty;
}

public sealed class TunnelConfig
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty;

    [JsonPropertyName("address")]
    public string? Address { get; set; }

    [JsonPropertyName("username")]
    public string? Username { get; set; }

    [JsonPropertyName("password")]
    public string? Password { get; set; }

    [JsonPropertyName("cipher")]
    public string? Cipher { get; set; }

    [JsonPropertyName("uuid")]
    public string? Uuid { get; set; }

    [JsonPropertyName("alter_id")]
    public int? AlterId { get; set; }

    [JsonPropertyName("flow")]
    public string? Flow { get; set; }

    [JsonPropertyName("tls")]
    public TlsConfig? Tls { get; set; }

    [JsonPropertyName("transport")]
    public TransportConfig? Transport { get; set; }

    [JsonPropertyName("udp_enabled")]
    public bool UdpEnabled { get; set; }

    [JsonPropertyName("quic_fast_reject")]
    public bool QuicFastReject { get; set; }

    [JsonPropertyName("chain")]
    public List<string>? Chain { get; set; }

    [JsonPropertyName("dial_timeout_ms")]
    public int DialTimeoutMs { get; set; } = 5000;

    [JsonPropertyName("subscription_id")]
    public string? SubscriptionId { get; set; }
}

public sealed class TunnelGroupConfig
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("strategy")]
    public string Strategy { get; set; } = FlowGateConstants.StrategyLowestRtt;

    [JsonPropertyName("members")]
    public List<string> Members { get; set; } = [];

    [JsonPropertyName("probe_target")]
    public string? ProbeTarget { get; set; }

    [JsonPropertyName("probe_interval_sec")]
    public int ProbeIntervalSec { get; set; } = 30;

    [JsonPropertyName("fail_threshold")]
    public int FailThreshold { get; set; } = 2;

    [JsonPropertyName("cooldown_sec")]
    public int CooldownSec { get; set; } = 30;
}

public sealed class PolicyConfig
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; } = true;

    [JsonPropertyName("description")]
    public string? Description { get; set; }

    [JsonPropertyName("match")]
    public PolicyMatchConfig Match { get; set; } = new();

    [JsonPropertyName("target")]
    public string Target { get; set; } = FlowGateConstants.TargetDirect;
}

public sealed class PolicyMatchConfig
{
    [JsonPropertyName("processes")]
    public List<string>? Processes { get; set; }

    [JsonPropertyName("include_descendants")]
    public bool? IncludeDescendants { get; set; }

    [JsonPropertyName("domains")]
    public List<string>? Domains { get; set; }

    [JsonPropertyName("domain_suffixes")]
    public List<string>? DomainSuffixes { get; set; }

    [JsonPropertyName("domain_wildcards")]
    public List<string>? DomainWildcards { get; set; }

    [JsonPropertyName("cidrs")]
    public List<string>? Cidrs { get; set; }

    [JsonPropertyName("ports")]
    public List<string>? Ports { get; set; }

    [JsonPropertyName("protocols")]
    public List<string>? Protocols { get; set; }
}

// MARK: - Templates

public sealed class TemplateInfo
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("category")]
    public string Category { get; set; } = string.Empty;
}

public sealed class TemplateOptions
{
    [JsonPropertyName("mode")]
    public string? Mode { get; set; }

    [JsonPropertyName("proxy_address")]
    public string? ProxyAddress { get; set; }

    [JsonPropertyName("proxy_type")]
    public string? ProxyType { get; set; }

    [JsonPropertyName("corp_address")]
    public string? CorpAddress { get; set; }

    [JsonPropertyName("target_apps")]
    public List<string>? TargetApps { get; set; }

    [JsonPropertyName("blocked_apps")]
    public List<string>? BlockedApps { get; set; }

    [JsonPropertyName("primary_tunnel_id")]
    public string? PrimaryTunnelId { get; set; }

    [JsonPropertyName("corp_tunnel_id")]
    public string? CorpTunnelId { get; set; }
}

// MARK: - Process, Explain, Diagnostics & Live Telemetry

public sealed class AncestorInfo
{
    [JsonPropertyName("pid")]
    public int Pid { get; set; }

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("path")]
    public string Path { get; set; } = string.Empty;

    [JsonPropertyName("bundle_name")]
    public string? BundleName { get; set; }
}

public sealed class ProcessInfoSnapshot
{
    [JsonPropertyName("pid")]
    public int Pid { get; set; }

    [JsonPropertyName("ppid")]
    public int Ppid { get; set; }

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("path")]
    public string Path { get; set; } = string.Empty;

    [JsonPropertyName("bundle_name")]
    public string? BundleName { get; set; }

    [JsonPropertyName("start_time_sec")]
    public ulong? StartTimeSec { get; set; }

    [JsonPropertyName("start_time_usec")]
    public ulong? StartTimeUsec { get; set; }

    [JsonPropertyName("ancestors")]
    public List<AncestorInfo>? Ancestors { get; set; }
}

public sealed class FlowMetadata
{
    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = "tcp";

    [JsonPropertyName("domain")]
    public string? Domain { get; set; }

    [JsonPropertyName("domain_source")]
    public string? DomainSource { get; set; }

    [JsonPropertyName("dest_ip")]
    public string? DestIp { get; set; }

    [JsonPropertyName("dest_port")]
    public ushort DestPort { get; set; } = 443;

    [JsonPropertyName("process")]
    public ProcessInfoSnapshot? Process { get; set; }
}

public sealed class PolicyEvalStep
{
    [JsonPropertyName("index")]
    public int Index { get; set; }

    [JsonPropertyName("policy_id")]
    public string PolicyId { get; set; } = string.Empty;

    [JsonPropertyName("policy_name")]
    public string PolicyName { get; set; } = string.Empty;

    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("target")]
    public string Target { get; set; } = string.Empty;

    [JsonPropertyName("matched")]
    public bool Matched { get; set; }

    [JsonPropertyName("reason")]
    public string Reason { get; set; } = string.Empty;
}

public sealed class ExplainResult
{
    [JsonPropertyName("final_target")]
    public string FinalTarget { get; set; } = string.Empty;

    [JsonPropertyName("matched_policy_id")]
    public string? MatchedPolicyId { get; set; }

    [JsonPropertyName("matched_policy_name")]
    public string? MatchedPolicyName { get; set; }

    [JsonPropertyName("used_default")]
    public bool UsedDefault { get; set; }

    [JsonPropertyName("domain")]
    public string? Domain { get; set; }

    [JsonPropertyName("domain_source")]
    public string DomainSource { get; set; } = "none";

    [JsonPropertyName("steps")]
    public List<PolicyEvalStep> Steps { get; set; } = [];
}

public sealed class DiagnosticStage
{
    [JsonPropertyName("key")]
    public string Key { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    [JsonPropertyName("latency_ms")]
    public long LatencyMs { get; set; }

    [JsonPropertyName("detail")]
    public string Detail { get; set; } = string.Empty;

    [JsonPropertyName("error")]
    public string? Error { get; set; }
}

public sealed class DiagnosticReport
{
    [JsonPropertyName("tunnel_id")]
    public string TunnelId { get; set; } = string.Empty;

    [JsonPropertyName("tunnel_name")]
    public string? TunnelName { get; set; }

    [JsonPropertyName("tunnel_type")]
    public string? TunnelType { get; set; }

    [JsonPropertyName("probe_target")]
    public string ProbeTarget { get; set; } = string.Empty;

    [JsonPropertyName("healthy")]
    public bool Healthy { get; set; }

    [JsonPropertyName("total_latency_ms")]
    public long TotalLatencyMs { get; set; }

    [JsonPropertyName("summary")]
    public string Summary { get; set; } = string.Empty;

    [JsonPropertyName("stages")]
    public List<DiagnosticStage> Stages { get; set; } = [];
}

public sealed class RateSample
{
    [JsonPropertyName("timestamp")]
    public DateTimeOffset Timestamp { get; set; }

    [JsonPropertyName("tx_bytes_per_sec")]
    public ulong TxBytesPerSec { get; set; }

    [JsonPropertyName("rx_bytes_per_sec")]
    public ulong RxBytesPerSec { get; set; }

    [JsonPropertyName("active_conns")]
    public int ActiveConns { get; set; }
}

public sealed class ProcessTrafficStats
{
    [JsonPropertyName("pid")]
    public int Pid { get; set; }

    [JsonPropertyName("process_name")]
    public string ProcessName { get; set; } = string.Empty;

    [JsonPropertyName("bundle_name")]
    public string? BundleName { get; set; }

    [JsonPropertyName("process_path")]
    public string? ProcessPath { get; set; }

    [JsonPropertyName("active_conns")]
    public int ActiveConns { get; set; }

    [JsonPropertyName("total_conns")]
    public ulong TotalConns { get; set; }

    [JsonPropertyName("tx_bytes")]
    public ulong TxBytes { get; set; }

    [JsonPropertyName("rx_bytes")]
    public ulong RxBytes { get; set; }

    [JsonPropertyName("tx_bytes_per_sec")]
    public ulong TxBytesPerSec { get; set; }

    [JsonPropertyName("rx_bytes_per_sec")]
    public ulong RxBytesPerSec { get; set; }
}

public sealed class TrafficSummary
{
    [JsonPropertyName("total_tx_bytes")]
    public ulong TotalTxBytes { get; set; }

    [JsonPropertyName("total_rx_bytes")]
    public ulong TotalRxBytes { get; set; }

    [JsonPropertyName("tx_bytes_per_sec")]
    public ulong TxBytesPerSec { get; set; }

    [JsonPropertyName("rx_bytes_per_sec")]
    public ulong RxBytesPerSec { get; set; }

    [JsonPropertyName("active_conns")]
    public int ActiveConns { get; set; }

    [JsonPropertyName("history")]
    public List<RateSample> History { get; set; } = [];

    [JsonPropertyName("by_process")]
    public List<ProcessTrafficStats> ByProcess { get; set; } = [];
}

public sealed class StatusSnapshot
{
    [JsonPropertyName("running")]
    public bool Running { get; set; }

    [JsonPropertyName("mode")]
    public string Mode { get; set; } = FlowGateConstants.ModeLocalGateway;

    [JsonPropertyName("profile_name")]
    public string ProfileName { get; set; } = "未连接引擎";

    [JsonPropertyName("gateway_addr")]
    public string? GatewayAddr { get; set; }

    [JsonPropertyName("utun_interface")]
    public string? UtunInterface { get; set; }

    [JsonPropertyName("primary_uplink")]
    public string? PrimaryUplink { get; set; }

    [JsonPropertyName("tunnel_count")]
    public int TunnelCount { get; set; }

    [JsonPropertyName("tunnel_group_count")]
    public int TunnelGroupCount { get; set; }

    [JsonPropertyName("policy_count")]
    public int PolicyCount { get; set; }

    [JsonPropertyName("fake_ip_active")]
    public int FakeIpActive { get; set; }

    [JsonPropertyName("process_lookup_healthy")]
    public bool? ProcessLookupHealthy { get; set; }

    [JsonPropertyName("process_lookup_warning")]
    public string? ProcessLookupWarning { get; set; }

    [JsonPropertyName("traffic")]
    public TrafficSummary Traffic { get; set; } = new();

    [JsonPropertyName("started_at")]
    public DateTimeOffset? StartedAt { get; set; }

    public static StatusSnapshot Offline() => new()
    {
        Running = false,
        Mode = FlowGateConstants.ModeLocalGateway,
        ProfileName = "未连接引擎",
        Traffic = new TrafficSummary(),
    };
}

public sealed class ConnectionSnapshot
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("gear")]
    public string Gear { get; set; } = string.Empty;

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;

    [JsonPropertyName("status")]
    public string Status { get; set; } = string.Empty;

    [JsonPropertyName("started_at")]
    public DateTimeOffset StartedAt { get; set; }

    [JsonPropertyName("ended_at")]
    public DateTimeOffset? EndedAt { get; set; }

    [JsonPropertyName("source_addr")]
    public string SourceAddr { get; set; } = string.Empty;

    [JsonPropertyName("dest_host")]
    public string DestHost { get; set; } = string.Empty;

    [JsonPropertyName("dest_ip")]
    public string? DestIp { get; set; }

    [JsonPropertyName("dest_port")]
    public ushort DestPort { get; set; }

    [JsonPropertyName("target")]
    public string Target { get; set; } = string.Empty;

    [JsonPropertyName("matched_policy_id")]
    public string? MatchedPolicyId { get; set; }

    [JsonPropertyName("matched_policy_name")]
    public string? MatchedPolicyName { get; set; }

    [JsonPropertyName("tx_bytes")]
    public ulong TxBytes { get; set; }

    [JsonPropertyName("rx_bytes")]
    public ulong RxBytes { get; set; }

    [JsonPropertyName("process")]
    public ProcessInfoSnapshot? Process { get; set; }

    [JsonPropertyName("explain")]
    public ExplainResult? Explain { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }
}

public sealed class TrafficStreamFrame
{
    [JsonPropertyName("status")]
    public StatusSnapshot Status { get; set; } = StatusSnapshot.Offline();

    [JsonPropertyName("connections")]
    public List<ConnectionSnapshot> Connections { get; set; } = [];
}
