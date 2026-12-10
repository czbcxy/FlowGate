using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using FlowGate.Core.Models;

namespace FlowGate.Core.Rpc;

/// <summary>
/// Helpers for Windows per-user Named Pipe endpoints (\\.\pipe\FlowGate-&lt;UserSID&gt;),
/// matching core/internal/config/socket_windows.go.
/// </summary>
public static class PipeNameHelper
{
    public const string LocalPipePrefix = @"\\.\pipe\";

    public static string GetDefaultUserPipePath()
    {
        var sid = "default";
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var value = identity.User?.Value?.Trim();
            if (!string.IsNullOrEmpty(value))
            {
                sid = value;
            }
        }
        catch
        {
            // Fall back to "default" when user SID lookup is unavailable.
        }
        return LocalPipePrefix + "FlowGate-" + sid;
    }

    /// <summary>
    /// Extracts the bare pipe name expected by NamedPipeClientStream(".", name)
    /// from either a full \\.\pipe\Name path or a bare Name.
    /// </summary>
    public static string NormalizePipeName(string pipePathOrName)
    {
        if (string.IsNullOrWhiteSpace(pipePathOrName))
        {
            throw new ArgumentException("Named pipe path must not be empty.", nameof(pipePathOrName));
        }

        var trimmed = pipePathOrName.Trim();
        if (trimmed.StartsWith(LocalPipePrefix, StringComparison.OrdinalIgnoreCase))
        {
            var bare = trimmed[LocalPipePrefix.Length..];
            if (string.IsNullOrWhiteSpace(bare))
            {
                throw new ArgumentException($"Invalid named pipe path: {pipePathOrName}", nameof(pipePathOrName));
            }
            return bare;
        }
        return trimmed;
    }
}

/// <summary>
/// Pure .NET 8 Windows Named Pipe NDJSON RPC client communicating with flowgated.exe.
/// Wire format: UTF-8 (no BOM) JSON line terminated by LF ('\n').
/// </summary>
public sealed class NamedPipeRpcClient : IFlowGateRpcClient
{
    public const int MaxLineBytes = 4 * 1024 * 1024;
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly object _pipeLock = new();
    private string _pipePath;
    private long _sequence;

    public TimeSpan DefaultTimeout { get; set; } = TimeSpan.FromSeconds(8);

    public string PipePath
    {
        get
        {
            lock (_pipeLock)
            {
                return _pipePath;
            }
        }
        set
        {
            lock (_pipeLock)
            {
                _pipePath = value;
            }
        }
    }

    public NamedPipeRpcClient(string? pipePath = null)
    {
        _pipePath = string.IsNullOrWhiteSpace(pipePath)
            ? PipeNameHelper.GetDefaultUserPipePath()
            : pipePath;
    }

    private string NextRequestId()
    {
        var seq = Interlocked.Increment(ref _sequence);
        return $"win-{seq}";
    }

    internal static byte[] EncodeRequestLine(string id, string method, object? parameters)
    {
        var envelope = new RpcRequest
        {
            Id = id,
            Method = method,
            Params = parameters,
        };
        var json = JsonSerializer.Serialize(envelope, FlowGateJson.WireOptions);
        var payload = Utf8NoBom.GetBytes(json + "\n");
        return payload;
    }

    internal static T DecodeResponseLine<T>(string line, string method)
    {
        RpcResponse<T>? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<RpcResponse<T>>(line, FlowGateJson.WireOptions);
        }
        catch (JsonException ex)
        {
            throw new FlowGateRpcException(
                FlowGateRpcErrorKind.InvalidResponse,
                $"无法解析 flowgated 响应（{method}）：{ex.Message}",
                ex);
        }

        if (envelope is null)
        {
            throw new FlowGateRpcException(
                FlowGateRpcErrorKind.InvalidResponse,
                $"flowgated 返回空响应（{method}）");
        }

        if (!envelope.Ok)
        {
            throw new FlowGateRpcException(
                FlowGateRpcErrorKind.DaemonError,
                string.IsNullOrWhiteSpace(envelope.Error) ? "引擎返回未知错误" : envelope.Error);
        }

        if (envelope.Result is null)
        {
            throw new FlowGateRpcException(
                FlowGateRpcErrorKind.InvalidResponse,
                $"flowgated 返回空 result 字段（{method}）");
        }

        return envelope.Result;
    }

    private async Task<TResult> CallAsync<TResult>(
        string method,
        object? parameters,
        TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        var effectiveTimeout = timeout ?? DefaultTimeout;
        var pipeName = PipeNameHelper.NormalizePipeName(PipePath);
        var reqId = NextRequestId();
        var payload = EncodeRequestLine(reqId, method, parameters);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);
        var ct = timeoutCts.Token;

        try
        {
            await using var pipe = new NamedPipeClientStream(
                serverName: ".",
                pipeName: pipeName,
                direction: PipeDirection.InOut,
                options: PipeOptions.Asynchronous,
                impersonationLevel: TokenImpersonationLevel.Identification);

            await pipe.ConnectAsync(ct).ConfigureAwait(false);
            await pipe.WriteAsync(payload, ct).ConfigureAwait(false);
            await pipe.FlushAsync(ct).ConfigureAwait(false);

            var line = await ReadLineUtf8Async(pipe, MaxLineBytes, ct).ConfigureAwait(false);
            if (line is null)
            {
                throw new FlowGateRpcException(
                    FlowGateRpcErrorKind.UnexpectedEof,
                    "与 flowgated 的命名管道连接意外断开");
            }

            return DecodeResponseLine<TResult>(line, method);
        }
        catch (FlowGateRpcException)
        {
            throw;
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new FlowGateRpcException(
                FlowGateRpcErrorKind.Timeout,
                $"调用 {method} 超时（超过 {effectiveTimeout.TotalSeconds:0.#} 秒）",
                ex);
        }
        catch (IOException ex)
        {
            throw new FlowGateRpcException(
                FlowGateRpcErrorKind.ConnectionFailed,
                $"无法通过命名管道连接 flowgated（{PipePath}）：{ex.Message}",
                ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new FlowGateRpcException(
                FlowGateRpcErrorKind.ConnectionFailed,
                $"命名管道权限不足（{PipePath}）：{ex.Message}",
                ex);
        }
    }

    private static async Task<string?> ReadLineUtf8Async(
        Stream stream,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        using var ms = new MemoryStream(capacity: 512);
        var single = new byte[1];
        while (true)
        {
            var read = await stream.ReadAsync(single.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                if (ms.Length == 0)
                {
                    return null;
                }
                break;
            }

            var b = single[0];
            if (b == (byte)'\n')
            {
                break;
            }
            if (b == (byte)'\r')
            {
                continue;
            }

            if (ms.Length >= maxBytes)
            {
                throw new FlowGateRpcException(
                    FlowGateRpcErrorKind.InvalidResponse,
                    $"NDJSON 响应行超过最大限制 {maxBytes} 字节");
            }
            ms.WriteByte(b);
        }

        return Utf8NoBom.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    // MARK: - Typed RPC Methods (1:1 with core/internal/rpc/server.go)

    public async Task<bool> IsReachableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            _ = await CallAsync<StatusSnapshot>("status", null, TimeSpan.FromSeconds(2), cancellationToken)
                .ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public Task<StatusSnapshot> GetStatusAsync(CancellationToken cancellationToken = default) =>
        CallAsync<StatusSnapshot>("status", null, null, cancellationToken);

    public Task<FlowGateConfig> GetConfigAsync(CancellationToken cancellationToken = default) =>
        CallAsync<FlowGateConfig>("get_config", null, null, cancellationToken);

    public Task<StatusSnapshot> ReloadConfigAsync(FlowGateConfig config, CancellationToken cancellationToken = default) =>
        CallAsync<StatusSnapshot>("reload_config", config, null, cancellationToken);

    public Task<StatusSnapshot> SwitchModeAsync(string mode, CancellationToken cancellationToken = default) =>
        CallAsync<StatusSnapshot>("switch_mode", new ModeParams(mode), null, cancellationToken);

    public Task<StatusSnapshot> SetEnabledAsync(bool enabled, CancellationToken cancellationToken = default) =>
        CallAsync<StatusSnapshot>("set_enabled", new EnabledParams(enabled), null, cancellationToken);

    public Task<StatusSnapshot> SetDefaultTargetAsync(string target, CancellationToken cancellationToken = default) =>
        CallAsync<StatusSnapshot>("set_default_target", new TargetParams(target), null, cancellationToken);

    public Task<FlowGateConfig> UpsertPolicyAsync(
        PolicyConfig policy,
        bool prepend = false,
        CancellationToken cancellationToken = default) =>
        CallAsync<FlowGateConfig>("upsert_policy", new UpsertPolicyParams(policy, prepend ? true : null), null, cancellationToken);

    public Task<FlowGateConfig> DeletePolicyAsync(string id, CancellationToken cancellationToken = default) =>
        CallAsync<FlowGateConfig>("delete_policy", new IdParams(id), null, cancellationToken);

    public Task<List<ConnectionSnapshot>> ListConnectionsAsync(
        bool includeClosed = true,
        CancellationToken cancellationToken = default) =>
        CallAsync<List<ConnectionSnapshot>>("list_connections", new ListConnectionsParams(includeClosed), null, cancellationToken);

    public async Task<bool> DisconnectConnectionAsync(string id, CancellationToken cancellationToken = default)
    {
        var res = await CallAsync<DisconnectResult>("disconnect_connection", new IdParams(id), null, cancellationToken)
            .ConfigureAwait(false);
        return res.Disconnected;
    }

    public async Task<int> DisconnectAllAsync(CancellationToken cancellationToken = default)
    {
        var res = await CallAsync<DisconnectAllResult>("disconnect_all", null, null, cancellationToken)
            .ConfigureAwait(false);
        return res.DisconnectedCount;
    }

    public Task<ExplainResult> ExplainAsync(FlowMetadata flow, CancellationToken cancellationToken = default) =>
        CallAsync<ExplainResult>("explain", flow, null, cancellationToken);

    public Task<DiagnosticReport> DiagnoseTunnelAsync(
        string tunnelId,
        string probeTarget = "1.1.1.1:443",
        int timeoutMs = 8000,
        CancellationToken cancellationToken = default)
    {
        var callTimeout = TimeSpan.FromMilliseconds(Math.Max(5000, timeoutMs + 3000));
        return CallAsync<DiagnosticReport>(
            "diagnose_tunnel",
            new DiagnoseTunnelParams(tunnelId, probeTarget, timeoutMs),
            callTimeout,
            cancellationToken);
    }

    public Task<List<TemplateInfo>> ListTemplatesAsync(CancellationToken cancellationToken = default) =>
        CallAsync<List<TemplateInfo>>("list_templates", null, null, cancellationToken);

    public Task<FlowGateConfig> ApplyTemplateAsync(
        string templateId,
        TemplateOptions? options = null,
        CancellationToken cancellationToken = default) =>
        CallAsync<FlowGateConfig>(
            "apply_template",
            new ApplyTemplateParams(templateId, options ?? new TemplateOptions()),
            null,
            cancellationToken);

    public Task<SubscriptionImportResult> ImportSubscriptionAsync(
        ImportSubscriptionRequest request,
        CancellationToken cancellationToken = default) =>
        CallAsync<SubscriptionImportResult>(
            "import_subscription",
            request,
            TimeSpan.FromSeconds(35),
            cancellationToken);

    public Task<SubscriptionImportResult> RefreshSubscriptionAsync(
        string id,
        CancellationToken cancellationToken = default) =>
        CallAsync<SubscriptionImportResult>(
            "refresh_subscription",
            new IdParams(id),
            TimeSpan.FromSeconds(35),
            cancellationToken);

    public Task<FlowGateConfig> DeleteSubscriptionAsync(
        string id,
        CancellationToken cancellationToken = default) =>
        CallAsync<FlowGateConfig>(
            "delete_subscription",
            new IdParams(id),
            TimeSpan.FromSeconds(10),
            cancellationToken);

    public Task<List<LocalProxyCandidate>> ProbeLocalProxiesAsync(
        List<int>? ports = null,
        CancellationToken cancellationToken = default) =>
        CallAsync<List<LocalProxyCandidate>>(
            "probe_local_proxies",
            new ProbeLocalProxiesParams(ports),
            TimeSpan.FromSeconds(8),
            cancellationToken);

    public Task<List<DiagnosticReport>> DiagnoseAllAsync(
        List<string>? tunnelIds = null,
        string probeTarget = "1.1.1.1:443",
        int timeoutMs = 6000,
        CancellationToken cancellationToken = default) =>
        CallAsync<List<DiagnosticReport>>(
            "diagnose_all",
            new DiagnoseAllParams(tunnelIds, probeTarget, timeoutMs),
            TimeSpan.FromSeconds(35),
            cancellationToken);

    public async Task ShutdownAsync(CancellationToken cancellationToken = default)
    {
        _ = await CallAsync<ShutdownResult>("shutdown", null, TimeSpan.FromSeconds(3), cancellationToken)
            .ConfigureAwait(false);
    }

    public async IAsyncEnumerable<TrafficStreamFrame> StreamTrafficAsync(
        int intervalMs = 1000,
        bool includeClosed = true,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var pipeName = PipeNameHelper.NormalizePipeName(PipePath);
        var reqId = NextRequestId();
        var payload = EncodeRequestLine(reqId, "stream_traffic", new StreamTrafficParams(intervalMs, includeClosed));
        var frameTimeout = TimeSpan.FromMilliseconds(Math.Max(5000, intervalMs + 4000));

        await using var pipe = new NamedPipeClientStream(
            serverName: ".",
            pipeName: pipeName,
            direction: PipeDirection.InOut,
            options: PipeOptions.Asynchronous,
            impersonationLevel: TokenImpersonationLevel.Identification);

        using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            connectCts.CancelAfter(DefaultTimeout);
            try
            {
                await pipe.ConnectAsync(connectCts.Token).ConfigureAwait(false);
                await pipe.WriteAsync(payload, connectCts.Token).ConfigureAwait(false);
                await pipe.FlushAsync(connectCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new FlowGateRpcException(FlowGateRpcErrorKind.Timeout, "订阅实时流量超时", ex);
            }
            catch (IOException ex)
            {
                throw new FlowGateRpcException(FlowGateRpcErrorKind.ConnectionFailed, $"订阅实时流量连接失败：{ex.Message}", ex);
            }
        }

        while (!cancellationToken.IsCancellationRequested)
        {
            string? line;
            using (var readCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                readCts.CancelAfter(frameTimeout);
                try
                {
                    line = await ReadLineUtf8Async(pipe, MaxLineBytes, readCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
                {
                    throw new FlowGateRpcException(FlowGateRpcErrorKind.Timeout, "等待实时流量推送超时", ex);
                }
                catch (IOException ex)
                {
                    throw new FlowGateRpcException(FlowGateRpcErrorKind.UnexpectedEof, $"实时流量管道中断：{ex.Message}", ex);
                }
            }

            if (line is null)
            {
                yield break;
            }
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            yield return DecodeResponseLine<TrafficStreamFrame>(line, "stream_traffic");
        }
    }

    /// <summary>
    /// Continuously subscribes to stream_traffic with bounded exponential backoff
    /// reconnection on transient disconnects.
    /// </summary>
    public async Task StreamTrafficWithReconnectAsync(
        Func<TrafficStreamFrame, Task> onFrame,
        Action<bool, string?>? onConnectionStateChanged = null,
        int intervalMs = 1000,
        bool includeClosed = false,
        TimeSpan? initialRetryDelay = null,
        TimeSpan? maxRetryDelay = null,
        CancellationToken cancellationToken = default)
    {
        var minDelay = initialRetryDelay ?? TimeSpan.FromMilliseconds(500);
        var capDelay = maxRetryDelay ?? TimeSpan.FromSeconds(5);
        var delay = minDelay;

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await foreach (var frame in StreamTrafficAsync(intervalMs, includeClosed, cancellationToken)
                    .ConfigureAwait(false))
                {
                    delay = minDelay;
                    onConnectionStateChanged?.Invoke(true, null);
                    await onFrame(frame).ConfigureAwait(false);
                }
                onConnectionStateChanged?.Invoke(false, "与核心引擎的连接已断开，正在重连...");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                onConnectionStateChanged?.Invoke(false, ex.Message);
            }

            try
            {
                await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            delay = TimeSpan.FromMilliseconds(Math.Min(capDelay.TotalMilliseconds, delay.TotalMilliseconds * 2));
        }
    }

    // MARK: - Wire Parameter DTOs

    private sealed record ModeParams([property: JsonPropertyName("mode")] string Mode);
    private sealed record EnabledParams([property: JsonPropertyName("enabled")] bool Enabled);
    private sealed record TargetParams([property: JsonPropertyName("target")] string Target);
    private sealed record IdParams([property: JsonPropertyName("id")] string Id);
    private sealed record ListConnectionsParams([property: JsonPropertyName("include_closed")] bool IncludeClosed);
    private sealed record UpsertPolicyParams(
        [property: JsonPropertyName("policy")] PolicyConfig Policy,
        [property: JsonPropertyName("prepend")] bool? Prepend);
    private sealed record DiagnoseTunnelParams(
        [property: JsonPropertyName("tunnel_id")] string TunnelId,
        [property: JsonPropertyName("probe_target")] string ProbeTarget,
        [property: JsonPropertyName("timeout_ms")] int TimeoutMs);
    private sealed record ApplyTemplateParams(
        [property: JsonPropertyName("template_id")] string TemplateId,
        [property: JsonPropertyName("options")] TemplateOptions Options);
    private sealed record ProbeLocalProxiesParams([property: JsonPropertyName("ports")] List<int>? Ports);
    private sealed record DiagnoseAllParams(
        [property: JsonPropertyName("tunnel_ids")] List<string>? TunnelIds,
        [property: JsonPropertyName("probe_target")] string ProbeTarget,
        [property: JsonPropertyName("timeout_ms")] int TimeoutMs);
    private sealed record StreamTrafficParams(
        [property: JsonPropertyName("interval_ms")] int IntervalMs,
        [property: JsonPropertyName("include_closed")] bool IncludeClosed);

    private sealed class DisconnectResult
    {
        [JsonPropertyName("disconnected")]
        public bool Disconnected { get; set; }
    }

    private sealed class DisconnectAllResult
    {
        [JsonPropertyName("disconnected_count")]
        public int DisconnectedCount { get; set; }
    }

    private sealed class ShutdownResult
    {
        [JsonPropertyName("status")]
        public string Status { get; set; } = string.Empty;
    }
}
