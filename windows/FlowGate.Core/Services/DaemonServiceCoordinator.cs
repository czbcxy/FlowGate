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
/// Route A Windows Service &amp; UAC elevation state machine for FlowGateDaemon.
/// Guarantees every missing-service, access-denied, UAC-cancelled, or SCM failure
/// surfaces an explicit actionable state and never fails silently.
/// </summary>
public sealed class DaemonServiceCoordinator
{
    public const string DefaultServiceName = "FlowGateDaemon";

    private readonly IServiceControlBackend _backend;
    private readonly string _serviceName;
    private readonly Func<string?> _resolveDaemonExecutablePath;
    private readonly Func<string?> _resolveCurrentUserSid;

    public DaemonServiceSnapshot Current { get; private set; }

    public event EventHandler<DaemonServiceSnapshot>? StateChanged;

    public DaemonServiceCoordinator(
        IServiceControlBackend? backend = null,
        string serviceName = DefaultServiceName,
        Func<string?>? resolveDaemonExecutablePath = null,
        Func<string?>? resolveCurrentUserSid = null)
    {
        _backend = backend ?? new WindowsServiceControlBackend();
        _serviceName = string.IsNullOrWhiteSpace(serviceName) ? DefaultServiceName : serviceName;
        _resolveDaemonExecutablePath = resolveDaemonExecutablePath ?? ResolveDefaultDaemonExecutablePath;
        _resolveCurrentUserSid = resolveCurrentUserSid ?? ResolveDefaultCurrentUserSid;
        Current = BuildSnapshot(DaemonServiceState.Unknown, null);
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

        SetSnapshot(BuildSnapshot(DaemonServiceState.Starting, "正在请求管理员权限以安装并启动 FlowGateDaemon 服务..."));
        var result = await _backend.RunElevatedActionAsync(
            ElevatedServiceAction.InstallAndStart,
            _serviceName,
            daemonPath,
            _resolveCurrentUserSid(),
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
            DetailMessage: detail ?? $"{_serviceName} 服务已运行，可以通过本机命名管道连接。",
            PrimaryActionLabel: "刷新状态",
            CanInstallOrStart: false,
            CanStop: true,
            LastError: null),

        DaemonServiceState.NotInstalled => new DaemonServiceSnapshot(
            State: DaemonServiceState.NotInstalled,
            RequiresBanner: true,
            Headline: "需要先安装 FlowGate 后台服务",
            DetailMessage: detail ?? $"未检测到 {_serviceName} Windows 服务。首次使用需要一次管理员权限（UAC）完成安装并启动。",
            PrimaryActionLabel: "以管理员权限安装并启动服务",
            CanInstallOrStart: true,
            CanStop: false,
            LastError: detail),

        DaemonServiceState.Stopped => new DaemonServiceSnapshot(
            State: DaemonServiceState.Stopped,
            RequiresBanner: true,
            Headline: "FlowGate 后台服务未启动",
            DetailMessage: detail ?? $"{_serviceName} 服务当前已停止，需要启动后才能接管流量。",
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

    private static string? ResolveDefaultDaemonExecutablePath()
    {
        var baseDir = AppContext.BaseDirectory;
        var candidate = Path.Combine(baseDir, "flowgated.exe");
        return File.Exists(candidate) ? candidate : null;
    }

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
                var binPath = $"\"{daemonExecutablePath}\" -service";
                if (!string.IsNullOrWhiteSpace(allowedUserSid))
                {
                    binPath += $" -allowed-sid {allowedUserSid}";
                }
                fileName = "cmd.exe";
                arguments = $"/c sc.exe create \"{serviceName}\" binPath= \"{binPath.Replace("\"", "\\\"")}\" start= auto DisplayName= \"FlowGate Network Service\" & sc.exe start \"{serviceName}\"";
                break;

            case ElevatedServiceAction.Start:
                fileName = "sc.exe";
                arguments = $"start \"{serviceName}\"";
                break;

            case ElevatedServiceAction.Stop:
                fileName = "sc.exe";
                arguments = $"stop \"{serviceName}\"";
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
