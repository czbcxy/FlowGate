using FlowGate.Core.Services;
using Xunit;

namespace FlowGate.Tests;

public sealed class DaemonServiceCoordinatorTests
{
    private sealed class FakeServiceBackend : IServiceControlBackend
    {
        public ServiceBackendStatus QueryStatus { get; set; } = ServiceBackendStatus.NotInstalled;
        public string? QueryDetail { get; set; }
        public ElevatedActionResult NextActionResult { get; set; } = new(ElevatedActionOutcome.Succeeded);
        public ElevatedServiceAction? LastAction { get; private set; }
        public bool ThrowOnQuery { get; set; }

        public Task<(ServiceBackendStatus Status, string? Detail)> QueryServiceAsync(
            string serviceName,
            CancellationToken cancellationToken = default)
        {
            if (ThrowOnQuery)
            {
                throw new InvalidOperationException("SCM handle failed");
            }
            return Task.FromResult((QueryStatus, QueryDetail));
        }

        public Task<ElevatedActionResult> RunElevatedActionAsync(
            ElevatedServiceAction action,
            string serviceName,
            string? daemonExecutablePath,
            string? allowedUserSid,
            CancellationToken cancellationToken = default)
        {
            LastAction = action;
            if (NextActionResult.Outcome == ElevatedActionOutcome.Succeeded)
            {
                QueryStatus = action == ElevatedServiceAction.Stop
                    ? ServiceBackendStatus.Stopped
                    : ServiceBackendStatus.Running;
            }
            return Task.FromResult(NextActionResult);
        }
    }

    [Fact]
    public async Task RefreshState_NotInstalled_SurfacesInstallBanner()
    {
        var backend = new FakeServiceBackend { QueryStatus = ServiceBackendStatus.NotInstalled };
        var coord = new DaemonServiceCoordinator(backend, resolveDaemonExecutablePath: () => @"C:\Program Files\FlowGate\flowgated.exe");

        var snap = await coord.RefreshStateAsync();

        Assert.Equal(DaemonServiceState.NotInstalled, snap.State);
        Assert.True(snap.RequiresBanner);
        Assert.True(snap.CanInstallOrStart);
        Assert.Contains("安装", snap.PrimaryActionLabel);
    }

    [Fact]
    public async Task InstallAndStart_Success_TransitionsToRunningWithoutBanner()
    {
        var backend = new FakeServiceBackend { QueryStatus = ServiceBackendStatus.NotInstalled };
        var coord = new DaemonServiceCoordinator(
            backend,
            resolveDaemonExecutablePath: () => @"C:\Program Files\FlowGate\flowgated.exe",
            resolveCurrentUserSid: () => "S-1-5-21-1-2-3-1001");

        var snap = await coord.InstallAndStartAsync();

        Assert.Equal(ElevatedServiceAction.InstallAndStart, backend.LastAction);
        Assert.Equal(DaemonServiceState.Running, snap.State);
        Assert.False(snap.RequiresBanner);
        Assert.True(snap.CanStop);
    }

    [Fact]
    public async Task InstallAndStart_UserCancelsUac_TransitionsToElevationDeniedWithRetry()
    {
        var backend = new FakeServiceBackend
        {
            QueryStatus = ServiceBackendStatus.NotInstalled,
            NextActionResult = new ElevatedActionResult(ElevatedActionOutcome.UserCancelledUac, "用户取消了 UAC 提权"),
        };
        var coord = new DaemonServiceCoordinator(
            backend,
            resolveDaemonExecutablePath: () => @"C:\Program Files\FlowGate\flowgated.exe");

        var snap = await coord.InstallAndStartAsync();

        Assert.Equal(DaemonServiceState.ElevationDenied, snap.State);
        Assert.True(snap.RequiresBanner);
        Assert.True(snap.CanInstallOrStart);
        Assert.Contains("UAC", snap.DetailMessage);
        Assert.Contains("重试", snap.PrimaryActionLabel);
    }

    [Fact]
    public async Task InstallAndStart_MissingExecutable_NeverFailsSilently()
    {
        var backend = new FakeServiceBackend { QueryStatus = ServiceBackendStatus.NotInstalled };
        var coord = new DaemonServiceCoordinator(
            backend,
            resolveDaemonExecutablePath: () => null);

        var snap = await coord.InstallAndStartAsync();

        Assert.Equal(DaemonServiceState.Failed, snap.State);
        Assert.True(snap.RequiresBanner);
        Assert.Contains("flowgated.exe", snap.DetailMessage);
    }

    [Fact]
    public async Task RefreshState_AccessDeniedAndExceptions_AlwaysSurfaceExplicitErrorState()
    {
        var backend = new FakeServiceBackend { QueryStatus = ServiceBackendStatus.AccessDenied };
        var coord = new DaemonServiceCoordinator(backend);

        var denied = await coord.RefreshStateAsync();
        Assert.Equal(DaemonServiceState.ElevationRequired, denied.State);
        Assert.True(denied.RequiresBanner);
        Assert.True(denied.CanInstallOrStart);

        backend.ThrowOnQuery = true;
        var failed = await coord.RefreshStateAsync();
        Assert.Equal(DaemonServiceState.Failed, failed.State);
        Assert.True(failed.RequiresBanner);
        Assert.Contains("SCM handle failed", failed.DetailMessage);
    }

    [Fact]
    public async Task TransitionFromForeignUserDaemon_WaitsOver8SecondsUntilPipeReleased_ThenStartsService()
    {
        var now = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var elapsed = TimeSpan.Zero;
        var shutdownCalled = false;
        var pipeOccupied = true;

        var backend = new FakeServiceBackend { QueryStatus = ServiceBackendStatus.Stopped };
        var coord = new DaemonServiceCoordinator(
            backend,
            resolveDaemonExecutablePath: () => @"C:\Program Files\FlowGate\flowgated.exe",
            resolveCurrentUserSid: () => "S-1-5-21-1-2-3-1001",
            clock: () => now,
            delayAsync: (step, _) =>
            {
                now += step;
                elapsed += step;
                // Simulate a slow foreign user-mode flowgated.exe taking 9 seconds (> 8s) to release the pipe.
                if (shutdownCalled && elapsed >= TimeSpan.FromSeconds(9))
                {
                    pipeOccupied = false;
                }
                return Task.CompletedTask;
            });

        Assert.True(DaemonServiceCoordinator.DefaultPipeReleaseTimeout > TimeSpan.FromSeconds(8));

        var snap = await coord.TransitionFromUserDaemonToServiceAsync(
            isPipeOccupiedAsync: _ => Task.FromResult(pipeOccupied),
            shutdownExistingDaemonAsync: _ =>
            {
                shutdownCalled = true;
                return Task.CompletedTask;
            });

        Assert.True(shutdownCalled);
        Assert.True(elapsed >= TimeSpan.FromSeconds(9), $"Expected coordinator to wait >= 9s, waited {elapsed}");
        Assert.Equal(ElevatedServiceAction.Start, backend.LastAction);
        Assert.Equal(DaemonServiceState.Running, snap.State);
    }

    [Fact]
    public async Task TransitionFromForeignUserDaemon_PipeStaysOccupiedPastTimeout_AbortsWithoutStartingService()
    {
        var now = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var elapsed = TimeSpan.Zero;
        var shutdownCalls = 0;

        var backend = new FakeServiceBackend { QueryStatus = ServiceBackendStatus.NotInstalled };
        var coord = new DaemonServiceCoordinator(
            backend,
            resolveDaemonExecutablePath: () => @"C:\Program Files\FlowGate\flowgated.exe",
            resolveCurrentUserSid: () => "S-1-5-21-1-2-3-1001",
            clock: () => now,
            delayAsync: (step, _) =>
            {
                now += step;
                elapsed += step;
                return Task.CompletedTask;
            });

        var snap = await coord.TransitionFromUserDaemonToServiceAsync(
            isPipeOccupiedAsync: _ => Task.FromResult(true),
            shutdownExistingDaemonAsync: _ =>
            {
                shutdownCalls++;
                return Task.CompletedTask;
            });

        Assert.Equal(1, shutdownCalls);
        Assert.True(elapsed >= TimeSpan.FromSeconds(10), $"Expected full 10s (> 8s) wait, waited {elapsed}");
        Assert.Null(backend.LastAction); // Must NEVER blindly invoke SCM install/start!
        Assert.Equal(DaemonServiceState.Failed, snap.State);
        Assert.Contains("超时", snap.DetailMessage);
        Assert.Contains("flowgated.exe", snap.DetailMessage);
    }
}
