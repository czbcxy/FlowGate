using System.Diagnostics;

namespace FlowGate.Core.Services;

public sealed record LocalDaemonLaunchResult(
    bool Succeeded,
    int? ProcessId = null,
    string? ErrorMessage = null);

/// <summary>
/// Manages an unprivileged, user-mode flowgated.exe child process for Gear 1
/// (local_gateway), delivering zero-UAC startup on Windows.
/// </summary>
public interface ILocalDaemonLauncher
{
    bool IsRunningOwnedProcess { get; }

    Task<LocalDaemonLaunchResult> StartLocalGatewayAsync(
        string daemonExecutablePath,
        string? pipePath = null,
        string? configPath = null,
        CancellationToken cancellationToken = default);

    Task StopOwnedProcessAsync(CancellationToken cancellationToken = default);
}

public sealed class ProcessLocalDaemonLauncher : ILocalDaemonLauncher
{
    private readonly object _lock = new();
    private Process? _ownedProcess;

    public bool IsRunningOwnedProcess
    {
        get
        {
            lock (_lock)
            {
                return _ownedProcess is not null && !_ownedProcess.HasExited;
            }
        }
    }

    public static string BuildLocalGatewayArguments(string? pipePath = null, string? configPath = null)
    {
        var args = new List<string> { "-mode", "local_gateway" };
        if (!string.IsNullOrWhiteSpace(pipePath))
        {
            args.Add("-socket");
            args.Add($"\"{pipePath.Trim()}\"");
        }
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            args.Add("-config");
            args.Add($"\"{configPath.Trim()}\"");
        }
        return string.Join(' ', args);
    }

    public Task<LocalDaemonLaunchResult> StartLocalGatewayAsync(
        string daemonExecutablePath,
        string? pipePath = null,
        string? configPath = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(daemonExecutablePath) || !File.Exists(daemonExecutablePath))
        {
            return Task.FromResult(new LocalDaemonLaunchResult(
                Succeeded: false,
                ErrorMessage: "未找到 flowgated.exe 可执行文件，无法以用户态启动本地代理模式。"));
        }

        lock (_lock)
        {
            if (_ownedProcess is not null && !_ownedProcess.HasExited)
            {
                return Task.FromResult(new LocalDaemonLaunchResult(Succeeded: true, ProcessId: _ownedProcess.Id));
            }
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = daemonExecutablePath,
                Arguments = BuildLocalGatewayArguments(pipePath, configPath),
                WorkingDirectory = Path.GetDirectoryName(daemonExecutablePath) ?? AppContext.BaseDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            var proc = Process.Start(psi);
            if (proc is null)
            {
                return Task.FromResult(new LocalDaemonLaunchResult(
                    Succeeded: false,
                    ErrorMessage: "无法启动用户态 flowgated.exe 进程。"));
            }

            lock (_lock)
            {
                _ownedProcess?.Dispose();
                _ownedProcess = proc;
            }
            return Task.FromResult(new LocalDaemonLaunchResult(Succeeded: true, ProcessId: proc.Id));
        }
        catch (Exception ex)
        {
            return Task.FromResult(new LocalDaemonLaunchResult(
                Succeeded: false,
                ErrorMessage: $"启动用户态 flowgated.exe 失败：{ex.Message}"));
        }
    }

    public async Task StopOwnedProcessAsync(CancellationToken cancellationToken = default)
    {
        Process? proc;
        lock (_lock)
        {
            proc = _ownedProcess;
            _ownedProcess = null;
        }
        if (proc is null)
        {
            return;
        }

        try
        {
            if (!proc.HasExited)
            {
                using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                waitCts.CancelAfter(TimeSpan.FromSeconds(2));
                try
                {
                    await proc.WaitForExitAsync(waitCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                        await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                    }
                }
            }
        }
        catch
        {
            // Process may already have exited cleanly via RPC shutdown.
        }
        finally
        {
            proc.Dispose();
        }
    }
}
