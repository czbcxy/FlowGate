using FlowGate.Core.Models;

namespace FlowGate.Core.Rpc;

public enum FlowGateRpcErrorKind
{
    ConnectionFailed,
    Timeout,
    UnexpectedEof,
    InvalidResponse,
    DaemonError,
}

public sealed class FlowGateRpcException : Exception
{
    public FlowGateRpcErrorKind Kind { get; }

    public FlowGateRpcException(FlowGateRpcErrorKind kind, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Kind = kind;
    }
}

/// <summary>
/// Full NDJSON RPC contract aligned 1:1 with core/internal/rpc/server.go and
/// macos/FlowGateCore/FlowGateRPCClient.swift.
/// </summary>
public interface IFlowGateRpcClient
{
    string PipePath { get; set; }

    Task<bool> IsReachableAsync(CancellationToken cancellationToken = default);
    Task<StatusSnapshot> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<FlowGateConfig> GetConfigAsync(CancellationToken cancellationToken = default);
    Task<StatusSnapshot> ReloadConfigAsync(FlowGateConfig config, CancellationToken cancellationToken = default);
    Task<StatusSnapshot> SwitchModeAsync(string mode, CancellationToken cancellationToken = default);
    Task<StatusSnapshot> SetEnabledAsync(bool enabled, CancellationToken cancellationToken = default);
    Task<StatusSnapshot> SetDefaultTargetAsync(string target, CancellationToken cancellationToken = default);
    Task<FlowGateConfig> UpsertPolicyAsync(PolicyConfig policy, bool prepend = false, CancellationToken cancellationToken = default);
    Task<FlowGateConfig> DeletePolicyAsync(string id, CancellationToken cancellationToken = default);
    Task<List<ConnectionSnapshot>> ListConnectionsAsync(bool includeClosed = true, CancellationToken cancellationToken = default);
    Task<bool> DisconnectConnectionAsync(string id, CancellationToken cancellationToken = default);
    Task<int> DisconnectAllAsync(CancellationToken cancellationToken = default);
    Task<ExplainResult> ExplainAsync(FlowMetadata flow, CancellationToken cancellationToken = default);
    Task<DiagnosticReport> DiagnoseTunnelAsync(string tunnelId, string probeTarget = "1.1.1.1:443", int timeoutMs = 8000, CancellationToken cancellationToken = default);
    Task<List<TemplateInfo>> ListTemplatesAsync(CancellationToken cancellationToken = default);
    Task<FlowGateConfig> ApplyTemplateAsync(string templateId, TemplateOptions? options = null, CancellationToken cancellationToken = default);
    Task<SubscriptionImportResult> ImportSubscriptionAsync(ImportSubscriptionRequest request, CancellationToken cancellationToken = default);
    Task<SubscriptionImportResult> RefreshSubscriptionAsync(string id, CancellationToken cancellationToken = default);
    Task<FlowGateConfig> DeleteSubscriptionAsync(string id, CancellationToken cancellationToken = default);
    Task<List<LocalProxyCandidate>> ProbeLocalProxiesAsync(List<int>? ports = null, CancellationToken cancellationToken = default);
    Task<List<DiagnosticReport>> DiagnoseAllAsync(List<string>? tunnelIds = null, string probeTarget = "1.1.1.1:443", int timeoutMs = 6000, CancellationToken cancellationToken = default);
    Task ShutdownAsync(CancellationToken cancellationToken = default);

    IAsyncEnumerable<TrafficStreamFrame> StreamTrafficAsync(
        int intervalMs = 1000,
        bool includeClosed = true,
        CancellationToken cancellationToken = default);
}
