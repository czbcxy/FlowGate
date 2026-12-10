using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace FlowGate.Core.Services;

public enum DaemonServiceState
{
    Unknown,
    NotInstalled,
    Stopped,
    Starting,
    Running,
    ElevationRequired,
    ElevationDenied,
    Failed,
}

public enum ServiceBackendStatus
{
    NotInstalled,
    Stopped,
    StartPending,
    Running,
    StopPending,
    AccessDenied,
    Error,
}

public enum ElevatedServiceAction
{
    InstallAndStart,
    Start,
    Stop,
}

public enum ElevatedActionOutcome
{
    Succeeded,
    UserCancelledUac,
    ExecutableMissing,
    Failed,
}

public sealed record ElevatedActionResult(
    ElevatedActionOutcome Outcome,
    string? ErrorMessage = null);

public sealed record DaemonServiceSnapshot(
    DaemonServiceState State,
    bool RequiresBanner,
    string Headline,
    string DetailMessage,
    string PrimaryActionLabel,
    bool CanInstallOrStart,
    bool CanStop,
    string? LastError = null);

public interface IServiceControlBackend
{
    Task<(ServiceBackendStatus Status, string? Detail)> QueryServiceAsync(
        string serviceName,
        CancellationToken cancellationToken = default);

    Task<ElevatedActionResult> RunElevatedActionAsync(
        ElevatedServiceAction action,
        string serviceName,
        string? daemonExecutablePath,
        string? allowedUserSid,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Pure validation and command-line builders for registering FlowGateDaemon
/// with Windows SCM, strictly aligned with Go's flowgated -service -allowed-sid
/// contract (core/internal/config/sid.go &amp; core/cmd/flowgated/service_windows.go).
/// </summary>
public static class ServiceCommandBuilder
{
    private const ulong MaxSidAuthority = (1UL << 48) - 1;
    private const int MaxSidSubAuthorities = 15;
    private static readonly char[] IllegalPathChars = ['"', '\r', '\n', '\0'];
    private static readonly char[] IllegalServiceNameChars = ['"', '&', '|', ';', '\r', '\n', '\0'];

    internal static void ValidateNoIllegalPathChars(string value, string paramName)
    {
        if (value.IndexOfAny(IllegalPathChars) >= 0)
        {
            throw new ArgumentException(
                $"{paramName} contains illegal characters (double quote, newline, or NUL).",
                paramName);
        }
    }

    public static string ValidateServiceName(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName) || serviceName.IndexOfAny(IllegalServiceNameChars) >= 0)
        {
            throw new ArgumentException($"Invalid Windows service name: {serviceName}", nameof(serviceName));
        }
        return serviceName.Trim();
    }

    private static readonly HashSet<string> BroadWellKnownSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-0-0",      // Null SID
        "S-1-1-0",      // Everyone
        "S-1-5-7",      // Anonymous Logon
        "S-1-5-11",     // Authenticated Users
        "S-1-5-32-545", // Builtin Users
        "S-1-5-32-546", // Builtin Guests
    };

    /// <summary>
    /// Validates a Windows user SID intended for -allowed-sid authorization.
    /// Rejects empty values, wildcards, SDDL abbreviations/injection characters,
    /// and broad well-known group SIDs (Everyone, Authenticated Users, etc.).
    /// </summary>
    public static bool TryValidateAllowedUserSid(string? rawSid, out string canonicalSid, out string? error)
    {
        canonicalSid = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(rawSid))
        {
            error = "用户 SID 不能为空。";
            return false;
        }

        var upper = rawSid.Trim().ToUpperInvariant();
        var parts = upper.Split('-');
        if (parts.Length < 4 || parts[0] != "S" || parts[1] != "1")
        {
            error = $"无效的 Windows SID：{rawSid}（应以 S-1- 开头）。";
            return false;
        }

        var subCount = parts.Length - 3;
        if (subCount > MaxSidSubAuthorities)
        {
            error = $"无效的 Windows SID：{rawSid}（子权限段超过 {MaxSidSubAuthorities}）。";
            return false;
        }

        if (!IsCanonicalDecimal(parts[2]) || !ulong.TryParse(parts[2], out var auth) || auth > MaxSidAuthority)
        {
            error = $"无效的 Windows SID 标识权限段：{rawSid}。";
            return false;
        }

        for (var i = 3; i < parts.Length; i++)
        {
            if (!IsCanonicalDecimal(parts[i]) || !uint.TryParse(parts[i], out _))
            {
                error = $"无效的 Windows SID 子权限段：{rawSid}。";
                return false;
            }
        }

        if (BroadWellKnownSids.Contains(upper))
        {
            error = $"出于最小权限安全要求，禁止使用通配/宽泛组 SID：{upper}。";
            return false;
        }

        canonicalSid = upper;
        return true;
    }

    /// <summary>
    /// Builds the Windows service binPath command line:
    /// "C:\...\flowgated.exe" -service -allowed-sid &lt;UserSID&gt; [-config "..."]
    /// </summary>
    public static string BuildServiceBinPath(string daemonExecutablePath, string allowedUserSid, string? configPath = null)
    {
        if (string.IsNullOrWhiteSpace(daemonExecutablePath))
        {
            throw new ArgumentException("Daemon executable path must not be empty.", nameof(daemonExecutablePath));
        }
        var exe = daemonExecutablePath.Trim();
        ValidateNoIllegalPathChars(exe, nameof(daemonExecutablePath));

        if (!TryValidateAllowedUserSid(allowedUserSid, out var canonicalSid, out var sidError))
        {
            throw new ArgumentException(sidError ?? $"Invalid Windows SID: {allowedUserSid}", nameof(allowedUserSid));
        }

        var binPath = $"\"{exe}\" -service -allowed-sid {canonicalSid}";
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            var cfg = configPath.Trim();
            ValidateNoIllegalPathChars(cfg, nameof(configPath));
            binPath += $" -config \"{cfg}\"";
        }
        return binPath;
    }

    /// <summary>
    /// Builds the elevated cmd.exe /c command that creates (or updates via sc config
    /// if already registered), configures crash-restart failure actions, and starts
    /// the FlowGateDaemon service.
    /// </summary>
    public static string BuildInstallAndStartCmdArguments(
        string serviceName,
        string daemonExecutablePath,
        string allowedUserSid,
        string? configPath = null)
    {
        var validatedServiceName = ValidateServiceName(serviceName);
        var binPath = BuildServiceBinPath(daemonExecutablePath, allowedUserSid, configPath);
        var escapedBinPath = binPath.Replace("\"", "\\\"");
        return $"/c (sc.exe create \"{validatedServiceName}\" binPath= \"{escapedBinPath}\" start= auto DisplayName= \"FlowGate Network Service\" || sc.exe config \"{validatedServiceName}\" binPath= \"{escapedBinPath}\" start= auto DisplayName= \"FlowGate Network Service\") && sc.exe failure \"{validatedServiceName}\" reset= 86400 actions= restart/5000/restart/10000/\"\"/0 && sc.exe start \"{validatedServiceName}\"";
    }

    /// <summary>
    /// Builds the elevated cmd.exe /c command used when FlowGate runs from an MSIX
    /// <c>WindowsApps</c> directory: copies <c>flowgated.exe</c> and its sibling
    /// <c>wintun.dll</c> into a stable service directory (e.g.
    /// <c>%ProgramData%\FlowGate\bin</c>) so <c>LocalSystem</c> avoids WindowsApps
    /// ACL and versioned-path issues, then registers and starts the service.
    /// </summary>
    public static string BuildStageAndInstallCmdArguments(
        string serviceName,
        string sourceDaemonExecutablePath,
        string serviceDeploymentDir,
        string allowedUserSid,
        string? configPath = null)
    {
        var validatedServiceName = ValidateServiceName(serviceName);
        if (string.IsNullOrWhiteSpace(sourceDaemonExecutablePath))
        {
            throw new ArgumentException("Source daemon executable path must not be empty.", nameof(sourceDaemonExecutablePath));
        }
        if (string.IsNullOrWhiteSpace(serviceDeploymentDir))
        {
            throw new ArgumentException("Service deployment directory must not be empty.", nameof(serviceDeploymentDir));
        }

        var srcExe = sourceDaemonExecutablePath.Trim();
        var deployDir = serviceDeploymentDir.Trim();
        ValidateNoIllegalPathChars(srcExe, nameof(sourceDaemonExecutablePath));
        ValidateNoIllegalPathChars(deployDir, nameof(serviceDeploymentDir));

        var srcWintun = ResolveSiblingWintunDllPath(srcExe);
        ValidateNoIllegalPathChars(srcWintun, nameof(sourceDaemonExecutablePath));

        var stagedExe = Path.Combine(deployDir, FlowGateBinaryLocator.DaemonFileName);
        var stagedWintun = Path.Combine(deployDir, FlowGateBinaryLocator.WintunFileName);
        var binPath = BuildServiceBinPath(stagedExe, allowedUserSid, configPath);
        var escapedBinPath = binPath.Replace("\"", "\\\"");

        return $"/c (sc.exe stop \"{validatedServiceName}\" >nul 2>&1 || ver >nul) && if not exist \"{deployDir}\" mkdir \"{deployDir}\" && copy /Y \"{srcExe}\" \"{stagedExe}\" >nul && (if exist \"{srcWintun}\" copy /Y \"{srcWintun}\" \"{stagedWintun}\" >nul) && (sc.exe create \"{validatedServiceName}\" binPath= \"{escapedBinPath}\" start= auto DisplayName= \"FlowGate Network Service\" || sc.exe config \"{validatedServiceName}\" binPath= \"{escapedBinPath}\" start= auto DisplayName= \"FlowGate Network Service\") && sc.exe failure \"{validatedServiceName}\" reset= 86400 actions= restart/5000/restart/10000/\"\"/0 && sc.exe start \"{validatedServiceName}\"";
    }

    public static string BuildServiceControlArguments(string verb, string serviceName)
    {
        if (verb != "start" && verb != "stop")
        {
            throw new ArgumentException($"Unsupported sc.exe verb: {verb}", nameof(verb));
        }
        var validatedServiceName = ValidateServiceName(serviceName);
        return $"{verb} \"{validatedServiceName}\"";
    }

    /// <summary>
    /// Resolves the expected wintun.dll path alongside flowgated.exe.
    /// </summary>
    public static string ResolveSiblingWintunDllPath(string daemonExecutablePath)
    {
        var dir = Path.GetDirectoryName(daemonExecutablePath);
        return string.IsNullOrEmpty(dir) ? "wintun.dll" : Path.Combine(dir, "wintun.dll");
    }

    private static bool IsCanonicalDecimal(string segment)
    {
        if (segment.Length == 0)
        {
            return false;
        }
        if (segment.Length > 1 && segment[0] == '0')
        {
            return false;
        }
        foreach (var ch in segment)
        {
            if (ch < '0' || ch > '9')
            {
                return false;
            }
        }
        return true;
    }
}

/// <summary>
/// Route A Windows Service &amp; UAC elevation state machine for FlowGateDaemon.
/// Guarantees every missing-service, access-denied, UAC-cancelled, or SCM failure
/// surfaces an explicit actionable state and never fails silently.
/// </summary>
public sealed class DaemonServiceCoordinator
{
    public const string DefaultServiceName = "FlowGateDaemon";

    /// <summary>
    /// Upper bound (&gt; 8s) to wait for an existing/foreign user-mode flowgated.exe
    /// process to release the per-user Named Pipe after ShutdownAsync before
    /// installing or starting the FlowGateDaemon Windows service.
    /// </summary>
    public static readonly TimeSpan DefaultPipeReleaseTimeout = TimeSpan.FromSeconds(10);

    private readonly IServiceControlBackend _backend;
    private readonly string _serviceName;
    private readonly Func<string?> _resolveDaemonExecutablePath;
    private readonly Func<string?> _resolveCurrentUserSid;
    private readonly Func<string, bool> _fileExists;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<TimeSpan, CancellationToken, Task> _delayAsync;

    public DaemonServiceSnapshot Current { get; private set; }

    public event EventHandler<DaemonServiceSnapshot>? StateChanged;

    public DaemonServiceCoordinator(
        IServiceControlBackend? backend = null,
        string serviceName = DefaultServiceName,
        Func<string?>? resolveDaemonExecutablePath = null,
        Func<string?>? resolveCurrentUserSid = null,
        Func<string, bool>? fileExists = null,
        Func<DateTimeOffset>? clock = null,
        Func<TimeSpan, CancellationToken, Task>? delayAsync = null)
    {
        _backend = backend ?? new WindowsServiceControlBackend();
        _serviceName = string.IsNullOrWhiteSpace(serviceName) ? DefaultServiceName : serviceName;
        _resolveDaemonExecutablePath = resolveDaemonExecutablePath ?? ResolveDefaultDaemonExecutablePath;
        _resolveCurrentUserSid = resolveCurrentUserSid ?? ResolveDefaultCurrentUserSid;
        _fileExists = fileExists ?? File.Exists;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _delayAsync = delayAsync ?? ((delay, ct) => Task.Delay(delay, ct));
        Current = BuildSnapshot(DaemonServiceState.Unknown, null);
    }

    public string? ResolveDaemonExecutablePath() => _resolveDaemonExecutablePath();

    public string? ResolveWintunDllPath() =>
        FlowGateBinaryLocator.ResolveWintunDllPath(_resolveDaemonExecutablePath(), fileExists: _fileExists);

    public bool IsWintunAvailable() => ValidateWintunReady() is null;

    /// <summary>
    /// Validates that both flowgated.exe and its sibling wintun.dll exist before
    /// attempting to enter Gear 2 (utun_tun) mode. Returns null when ready, or an
    /// actionable user-facing error message when either binary is missing.
    /// </summary>
    public string? ValidateWintunReady()
    {
        var daemonPath = _resolveDaemonExecutablePath();
        if (string.IsNullOrWhiteSpace(daemonPath))
        {
            return "未找到核心程序 flowgated.exe，请重新安装 FlowGate 或将其放到应用目录后重试。";
        }
        var wintunPath = ServiceCommandBuilder.ResolveSiblingWintunDllPath(daemonPath);
        if (!_fileExists(wintunPath))
        {
            return $"未在 flowgated.exe 同目录找到 wintun.dll（期望路径：{wintunPath}），请放置官方签名的 wintun.dll 后再开启全局 TUN 模式。";
        }
        return null;
    }

    public async Task<DaemonServiceSnapshot> RefreshStateAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var (status, detail) = await _backend.QueryServiceAsync(_serviceName, cancellationToken)
                .ConfigureAwait(false);

            var nextState = status switch
            {
                ServiceBackendStatus.Running => DaemonServiceState.Running,
                ServiceBackendStatus.StartPending => DaemonServiceState.Starting,
                ServiceBackendStatus.Stopped or ServiceBackendStatus.StopPending => DaemonServiceState.Stopped,
                ServiceBackendStatus.NotInstalled => DaemonServiceState.NotInstalled,
                ServiceBackendStatus.AccessDenied => DaemonServiceState.ElevationRequired,
                _ => DaemonServiceState.Failed,
            };

            return SetSnapshot(BuildSnapshot(nextState, detail));
        }
        catch (Exception ex)
        {
            return SetSnapshot(BuildSnapshot(DaemonServiceState.Failed, $"查询 {_serviceName} 服务状态失败：{ex.Message}"));
        }
    }

    public async Task<DaemonServiceSnapshot> InstallAndStartAsync(CancellationToken cancellationToken = default)
    {
        var daemonPath = _resolveDaemonExecutablePath();
        if (string.IsNullOrWhiteSpace(daemonPath))
        {
            return SetSnapshot(BuildSnapshot(
                DaemonServiceState.Failed,
                "未找到核心程序 flowgated.exe，请重新安装 FlowGate 或将其放到应用目录后重试。"));
        }

        var rawSid = _resolveCurrentUserSid();
        string? validatedSid = null;
        if (!string.IsNullOrWhiteSpace(rawSid))
        {
            if (!ServiceCommandBuilder.TryValidateAllowedUserSid(rawSid, out var canonicalSid, out var sidError))
            {
                return SetSnapshot(BuildSnapshot(
                    DaemonServiceState.Failed,
                    $"当前用户 SID 校验失败，已中止服务安装：{sidError}"));
            }
            validatedSid = canonicalSid;
        }

        SetSnapshot(BuildSnapshot(DaemonServiceState.Starting, "正在请求管理员权限以安装并启动 FlowGateDaemon 服务..."));
        var result = await _backend.RunElevatedActionAsync(
            ElevatedServiceAction.InstallAndStart,
            _serviceName,
            daemonPath,
            validatedSid,
            cancellationToken).ConfigureAwait(false);

        return await HandleElevatedResultAsync(result, "安装并启动服务", cancellationToken).ConfigureAwait(false);
    }

    public async Task<DaemonServiceSnapshot> StartServiceAsync(CancellationToken cancellationToken = default)
    {
        SetSnapshot(BuildSnapshot(DaemonServiceState.Starting, "正在请求管理员权限以启动 FlowGateDaemon 服务..."));
        var result = await _backend.RunElevatedActionAsync(
            ElevatedServiceAction.Start,
            _serviceName,
            _resolveDaemonExecutablePath(),
            _resolveCurrentUserSid(),
            cancellationToken).ConfigureAwait(false);

        return await HandleElevatedResultAsync(result, "启动服务", cancellationToken).ConfigureAwait(false);
    }

    public async Task<DaemonServiceSnapshot> StopServiceAsync(CancellationToken cancellationToken = default)
    {
        var result = await _backend.RunElevatedActionAsync(
            ElevatedServiceAction.Stop,
            _serviceName,
            null,
            null,
            cancellationToken).ConfigureAwait(false);

        return await HandleElevatedResultAsync(result, "停止服务", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Polls with bounded backoff until an existing/foreign user-mode daemon
    /// releases the per-user Named Pipe, up to <paramref name="timeout"/>
    /// (defaults to 10s, strictly &gt; 8s).
    /// </summary>
    public async Task<bool> WaitForPipeReleaseAsync(
        Func<CancellationToken, Task<bool>> isPipeOccupiedAsync,
        TimeSpan? timeout = null,
        TimeSpan? initialPollInterval = null,
        TimeSpan? maxPollInterval = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(isPipeOccupiedAsync);

        var effectiveTimeout = timeout ?? DefaultPipeReleaseTimeout;
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "Pipe release timeout must be positive.");
        }

        var pollInterval = initialPollInterval ?? TimeSpan.FromMilliseconds(150);
        if (pollInterval <= TimeSpan.Zero)
        {
            pollInterval = TimeSpan.FromMilliseconds(50);
        }
        var maxInterval = maxPollInterval ?? TimeSpan.FromMilliseconds(800);
        if (maxInterval < pollInterval)
        {
            maxInterval = pollInterval;
        }

        var deadline = _clock() + effectiveTimeout;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!await isPipeOccupiedAsync(cancellationToken).ConfigureAwait(false))
            {
                return true;
            }

            var remaining = deadline - _clock();
            if (remaining <= TimeSpan.Zero)
            {
                return false;
            }

            var step = pollInterval <= remaining ? pollInterval : remaining;
            await _delayAsync(step, cancellationToken).ConfigureAwait(false);

            var nextMs = Math.Min(maxInterval.TotalMilliseconds, pollInterval.TotalMilliseconds * 1.5);
            pollInterval = TimeSpan.FromMilliseconds(nextMs);
        }
    }

    /// <summary>
    /// Safely transitions from an existing or foreign user-mode daemon occupying
    /// the Named Pipe to the <c>FlowGateDaemon</c> Windows service:
    /// sends shutdown, stops any owned child process, waits up to
    /// <paramref name="pipeReleaseTimeout"/> (default 10s, &gt; 8s) for the pipe to
    /// be released, and ONLY then installs/starts the Windows service. If the old
    /// daemon still holds the pipe after timeout, aborts with an explicit actionable
    /// failure state instead of blindly colliding in SCM.
    /// </summary>
    public async Task<DaemonServiceSnapshot> TransitionFromUserDaemonToServiceAsync(
        Func<CancellationToken, Task<bool>> isPipeOccupiedAsync,
        Func<CancellationToken, Task> shutdownExistingDaemonAsync,
        Func<CancellationToken, Task>? stopOwnedProcessAsync = null,
        TimeSpan? pipeReleaseTimeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(isPipeOccupiedAsync);
        ArgumentNullException.ThrowIfNull(shutdownExistingDaemonAsync);

        var svcSnap = await RefreshStateAsync(cancellationToken).ConfigureAwait(false);
        if (svcSnap.State == DaemonServiceState.Running)
        {
            return svcSnap;
        }

        var effectiveTimeout = pipeReleaseTimeout ?? DefaultPipeReleaseTimeout;
        if (await isPipeOccupiedAsync(cancellationToken).ConfigureAwait(false))
        {
            SetSnapshot(BuildSnapshot(
                DaemonServiceState.Starting,
                "检测到既有用户态 flowgated.exe 正在占用命名管道，正在等待其平滑退出并释放管道..."));

            try
            {
                await shutdownExistingDaemonAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // Existing daemon may already be exiting or closing the pipe.
            }

            if (stopOwnedProcessAsync is not null)
            {
                await stopOwnedProcessAsync(cancellationToken).ConfigureAwait(false);
            }

            var released = await WaitForPipeReleaseAsync(
                isPipeOccupiedAsync,
                timeout: effectiveTimeout,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (!released)
            {
                return SetSnapshot(BuildSnapshot(
                    DaemonServiceState.Failed,
                    $"等待既有用户态 flowgated.exe 释放命名管道超时（已等待 {effectiveTimeout.TotalSeconds:0.#} 秒），" +
                    $"为避免与 {_serviceName} 服务发生管道冲突已中止启动。请在任务管理器中结束残留的 flowgated.exe 进程后重试。"));
            }
        }
        else if (stopOwnedProcessAsync is not null)
        {
            await stopOwnedProcessAsync(cancellationToken).ConfigureAwait(false);
        }

        return svcSnap.State == DaemonServiceState.Stopped
            ? await StartServiceAsync(cancellationToken).ConfigureAwait(false)
            : await InstallAndStartAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<DaemonServiceSnapshot> HandleElevatedResultAsync(
        ElevatedActionResult result,
        string actionLabel,
        CancellationToken cancellationToken)
    {
        switch (result.Outcome)
        {
            case ElevatedActionOutcome.Succeeded:
                return await RefreshStateAsync(cancellationToken).ConfigureAwait(false);

            case ElevatedActionOutcome.UserCancelledUac:
                return SetSnapshot(BuildSnapshot(
                    DaemonServiceState.ElevationDenied,
                    result.ErrorMessage ?? $"已取消管理员授权（UAC），未能{actionLabel}。点击下方按钮可随时重新授权。"));

            case ElevatedActionOutcome.ExecutableMissing:
                return SetSnapshot(BuildSnapshot(
                    DaemonServiceState.Failed,
                    result.ErrorMessage ?? "未找到核心服务可执行文件 flowgated.exe。"));

            default:
                return SetSnapshot(BuildSnapshot(
                    DaemonServiceState.Failed,
                    result.ErrorMessage ?? $"{actionLabel}失败，请确认当前账户具有管理员权限后重试。"));
        }
    }

    private DaemonServiceSnapshot SetSnapshot(DaemonServiceSnapshot snapshot)
    {
        Current = snapshot;
        StateChanged?.Invoke(this, snapshot);
        return snapshot;
    }

    private DaemonServiceSnapshot BuildSnapshot(DaemonServiceState state, string? detail) => state switch
    {
        DaemonServiceState.Running => new DaemonServiceSnapshot(
            State: DaemonServiceState.Running,
            RequiresBanner: false,
            Headline: "后台服务运行正常",
            DetailMessage: detail ?? $"{_serviceName} 服务已运行，可通过本机命名管道免 UAC 切换本地代理与全局 TUN 模式。",
            PrimaryActionLabel: "刷新状态",
            CanInstallOrStart: false,
            CanStop: true,
            LastError: null),

        DaemonServiceState.NotInstalled => new DaemonServiceSnapshot(
            State: DaemonServiceState.NotInstalled,
            RequiresBanner: true,
            Headline: "需要先安装 FlowGate 后台服务",
            DetailMessage: detail ?? $"未检测到 {_serviceName} Windows 服务。一挡本地代理可免提权运行；启用二挡全局 TUN 模式需一次性管理员权限（UAC）安装并启动服务。",
            PrimaryActionLabel: "以管理员权限安装并启动服务",
            CanInstallOrStart: true,
            CanStop: false,
            LastError: detail),

        DaemonServiceState.Stopped => new DaemonServiceSnapshot(
            State: DaemonServiceState.Stopped,
            RequiresBanner: true,
            Headline: "FlowGate 后台服务未启动",
            DetailMessage: detail ?? $"{_serviceName} 服务当前已停止，需要启动后才能使用全局 TUN 模式。",
            PrimaryActionLabel: "以管理员权限启动服务",
            CanInstallOrStart: true,
            CanStop: false,
            LastError: detail),

        DaemonServiceState.Starting => new DaemonServiceSnapshot(
            State: DaemonServiceState.Starting,
            RequiresBanner: true,
            Headline: "正在启动 FlowGate 后台服务",
            DetailMessage: detail ?? "正在等待 Windows 服务控制管理器完成启动...",
            PrimaryActionLabel: "刷新状态",
            CanInstallOrStart: false,
            CanStop: false,
            LastError: null),

        DaemonServiceState.ElevationRequired => new DaemonServiceSnapshot(
            State: DaemonServiceState.ElevationRequired,
            RequiresBanner: true,
            Headline: "需要管理员权限（UAC）",
            DetailMessage: detail ?? $"当前账户无权直接操作 {_serviceName} 服务，请点击下方按钮通过 Windows UAC 授权。",
            PrimaryActionLabel: "立即授权并启动",
            CanInstallOrStart: true,
            CanStop: false,
            LastError: detail),

        DaemonServiceState.ElevationDenied => new DaemonServiceSnapshot(
            State: DaemonServiceState.ElevationDenied,
            RequiresBanner: true,
            Headline: "管理员授权（UAC）已被取消",
            DetailMessage: detail ?? "你取消了 Windows 管理员授权弹窗，后台服务尚未启动。如需继续，请点击重新授权。",
            PrimaryActionLabel: "重新授权并重试",
            CanInstallOrStart: true,
            CanStop: false,
            LastError: detail),

        DaemonServiceState.Failed => new DaemonServiceSnapshot(
            State: DaemonServiceState.Failed,
            RequiresBanner: true,
            Headline: "后台服务启动或检查失败",
            DetailMessage: detail ?? $"操作 {_serviceName} 服务时出现错误，请检查服务权限或重新安装后重试。",
            PrimaryActionLabel: "重试安装 / 启动",
            CanInstallOrStart: true,
            CanStop: false,
            LastError: detail),

        _ => new DaemonServiceSnapshot(
            State: DaemonServiceState.Unknown,
            RequiresBanner: true,
            Headline: "正在检查 FlowGate 后台服务",
            DetailMessage: detail ?? $"正在检查 {_serviceName} 服务状态...",
            PrimaryActionLabel: "刷新状态",
            CanInstallOrStart: true,
            CanStop: false,
            LastError: null),
    };

    private static string? ResolveDefaultDaemonExecutablePath() =>
        FlowGateBinaryLocator.ResolveDaemonExecutablePath();

    private static string? ResolveDefaultCurrentUserSid()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value;
        }
        catch
        {
            return null;
        }
    }
}

/// <summary>
/// Native Windows Service Control Manager (SCM) query via advapi32.dll P/Invoke
/// and UAC-elevated sc.exe runner (zero external NuGet dependencies).
/// </summary>
public sealed class WindowsServiceControlBackend : IServiceControlBackend
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ErrorAccessDenied = 5;
    private const int ErrorServiceDoesNotExist = 1060;
    private const int ErrorCancelled = 1223;

    private const uint ServiceStopped = 1;
    private const uint ServiceStartPending = 2;
    private const uint ServiceStopPending = 3;
    private const uint ServiceRunning = 4;

    public Task<(ServiceBackendStatus Status, string? Detail)> QueryServiceAsync(
        string serviceName,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero)
        {
            var err = Marshal.GetLastWin32Error();
            return Task.FromResult<(ServiceBackendStatus, string?)>(err == ErrorAccessDenied
                ? (ServiceBackendStatus.AccessDenied, "无权访问 Windows 服务控制管理器（SCM）。")
                : (ServiceBackendStatus.Error, $"OpenSCManagerW 失败（错误码 {err}）。"));
        }

        try
        {
            var svc = OpenServiceW(scm, serviceName, ServiceQueryStatus);
            if (svc == IntPtr.Zero)
            {
                var err = Marshal.GetLastWin32Error();
                if (err == ErrorServiceDoesNotExist)
                {
                    return Task.FromResult<(ServiceBackendStatus, string?)>((ServiceBackendStatus.NotInstalled, null));
                }
                if (err == ErrorAccessDenied)
                {
                    return Task.FromResult<(ServiceBackendStatus, string?)>((ServiceBackendStatus.AccessDenied, $"无权查询 {serviceName} 服务状态。"));
                }
                return Task.FromResult<(ServiceBackendStatus, string?)>((ServiceBackendStatus.Error, $"OpenServiceW 失败（错误码 {err}）。"));
            }

            try
            {
                if (!QueryServiceStatus(svc, out var status))
                {
                    var err = Marshal.GetLastWin32Error();
                    return Task.FromResult<(ServiceBackendStatus, string?)>((ServiceBackendStatus.Error, $"QueryServiceStatus 失败（错误码 {err}）。"));
                }

                var mapped = status.dwCurrentState switch
                {
                    ServiceRunning => ServiceBackendStatus.Running,
                    ServiceStartPending => ServiceBackendStatus.StartPending,
                    ServiceStopPending => ServiceBackendStatus.StopPending,
                    ServiceStopped => ServiceBackendStatus.Stopped,
                    _ => ServiceBackendStatus.Stopped,
                };
                return Task.FromResult<(ServiceBackendStatus, string?)>((mapped, null));
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    public async Task<ElevatedActionResult> RunElevatedActionAsync(
        ElevatedServiceAction action,
        string serviceName,
        string? daemonExecutablePath,
        string? allowedUserSid,
        CancellationToken cancellationToken = default)
    {
        if (action == ElevatedServiceAction.InstallAndStart &&
            (string.IsNullOrWhiteSpace(daemonExecutablePath) || !File.Exists(daemonExecutablePath)))
        {
            return new ElevatedActionResult(
                ElevatedActionOutcome.ExecutableMissing,
                "未找到 flowgated.exe 可执行文件，无法注册 Windows 服务。");
        }

        string fileName;
        string arguments;
        switch (action)
        {
            case ElevatedServiceAction.InstallAndStart:
                if (!ServiceCommandBuilder.TryValidateAllowedUserSid(allowedUserSid, out var canonicalSid, out var sidError))
                {
                    return new ElevatedActionResult(
                        ElevatedActionOutcome.Failed,
                        sidError ?? "无法获取当前 Windows 用户 SID，无法安全注册服务命名管道权限。");
                }
                fileName = "cmd.exe";
                arguments = FlowGateBinaryLocator.IsInsideWindowsApps(daemonExecutablePath)
                    ? ServiceCommandBuilder.BuildStageAndInstallCmdArguments(
                        serviceName,
                        daemonExecutablePath!,
                        FlowGateBinaryLocator.GetServiceDeploymentDirectory(),
                        canonicalSid)
                    : ServiceCommandBuilder.BuildInstallAndStartCmdArguments(
                        serviceName,
                        daemonExecutablePath!,
                        canonicalSid);
                break;

            case ElevatedServiceAction.Start:
                fileName = "sc.exe";
                arguments = ServiceCommandBuilder.BuildServiceControlArguments("start", serviceName);
                break;

            case ElevatedServiceAction.Stop:
                fileName = "sc.exe";
                arguments = ServiceCommandBuilder.BuildServiceControlArguments("stop", serviceName);
                break;

            default:
                return new ElevatedActionResult(ElevatedActionOutcome.Failed, $"未知的服务操作：{action}");
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
            };
            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return new ElevatedActionResult(ElevatedActionOutcome.Failed, "未能拉起提权安装进程。");
            }
            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            if (proc.ExitCode != 0)
            {
                return new ElevatedActionResult(
                    ElevatedActionOutcome.Failed,
                    $"管理员操作返回退出码 {proc.ExitCode}，请确认服务配置或重试。");
            }
            return new ElevatedActionResult(ElevatedActionOutcome.Succeeded);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
        {
            return new ElevatedActionResult(
                ElevatedActionOutcome.UserCancelledUac,
                "你取消了 Windows 管理员授权（UAC）弹窗。");
        }
        catch (Exception ex)
        {
            return new ElevatedActionResult(
                ElevatedActionOutcome.Failed,
                $"拉起管理员提权操作失败：{ex.Message}");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenServiceW(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(IntPtr hService, out ServiceStatus lpServiceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);
}
