using System.Runtime.CompilerServices;
using FlowGate.Core.Models;
using FlowGate.Core.Rpc;
using FlowGate.Core.Services;
using FlowGate.Core.ViewModels;
using Xunit;

namespace FlowGate.Tests;

public sealed class DualGearCoordinationTests
{
    private sealed class RecordingServiceBackend : IServiceControlBackend
    {
        public ServiceBackendStatus QueryStatus { get; set; } = ServiceBackendStatus.NotInstalled;
        public ElevatedActionResult NextActionResult { get; set; } = new(ElevatedActionOutcome.Succeeded);
        public int ElevatedActionCount { get; private set; }
        public ElevatedServiceAction? LastAction { get; private set; }
        public string? LastDaemonPath { get; private set; }
        public string? LastAllowedSid { get; private set; }
        public Action? OnServiceStarted { get; set; }

        public Task<(ServiceBackendStatus Status, string? Detail)> QueryServiceAsync(
            string serviceName,
            CancellationToken cancellationToken = default) =>
            Task.FromResult((QueryStatus, (string?)null));

        public Task<ElevatedActionResult> RunElevatedActionAsync(
            ElevatedServiceAction action,
            string serviceName,
            string? daemonExecutablePath,
            string? allowedUserSid,
            CancellationToken cancellationToken = default)
        {
            ElevatedActionCount++;
            LastAction = action;
            LastDaemonPath = daemonExecutablePath;
            LastAllowedSid = allowedUserSid;
            if (NextActionResult.Outcome == ElevatedActionOutcome.Succeeded)
            {
                QueryStatus = action == ElevatedServiceAction.Stop
                    ? ServiceBackendStatus.Stopped
                    : ServiceBackendStatus.Running;
                if (action != ElevatedServiceAction.Stop)
                {
                    OnServiceStarted?.Invoke();
                }
            }
            return Task.FromResult(NextActionResult);
        }
    }

    private sealed class FakeLocalDaemonLauncher : ILocalDaemonLauncher
    {
        public bool IsRunningOwnedProcess { get; private set; }
        public int StartCalls { get; private set; }
        public int StopCalls { get; private set; }
        public string? LastDaemonPath { get; private set; }
        public string? LastPipePath { get; private set; }
        public Action? OnStarted { get; set; }
        public Action? OnStopped { get; set; }

        public Task<LocalDaemonLaunchResult> StartLocalGatewayAsync(
            string daemonExecutablePath,
            string? pipePath = null,
            string? configPath = null,
            CancellationToken cancellationToken = default)
        {
            StartCalls++;
            LastDaemonPath = daemonExecutablePath;
            LastPipePath = pipePath;
            IsRunningOwnedProcess = true;
            OnStarted?.Invoke();
            return Task.FromResult(new LocalDaemonLaunchResult(Succeeded: true, ProcessId: 4242));
        }

        public Task StopOwnedProcessAsync(CancellationToken cancellationToken = default)
        {
            StopCalls++;
            IsRunningOwnedProcess = false;
            OnStopped?.Invoke();
            return Task.CompletedTask;
        }
    }

    private sealed class DualGearFakeRpcClient : IFlowGateRpcClient
    {
        public string PipePath { get; set; } = @"\\.\pipe\FlowGate-S-1-5-21-100-200-300-1001";
        public bool Reachable { get; set; }
        public StatusSnapshot Status { get; set; } = new()
        {
            Running = true,
            Mode = FlowGateConstants.ModeLocalGateway,
            ProfileName = "Dual Gear Test",
            GatewayAddr = "127.0.0.1:7890",
        };
        public FlowGateConfig Config { get; set; } = new();
        public List<string> SwitchModeHistory { get; } = [];
        public int ShutdownCalls { get; private set; }

        public Task<bool> IsReachableAsync(CancellationToken ct = default) => Task.FromResult(Reachable);

        public Task<StatusSnapshot> GetStatusAsync(CancellationToken ct = default)
        {
            if (!Reachable) throw new FlowGateRpcException(FlowGateRpcErrorKind.ConnectionFailed, "pipe offline");
            return Task.FromResult(Status);
        }

        public Task<FlowGateConfig> GetConfigAsync(CancellationToken ct = default)
        {
            if (!Reachable) throw new FlowGateRpcException(FlowGateRpcErrorKind.ConnectionFailed, "pipe offline");
            return Task.FromResult(Config);
        }

        public Task<StatusSnapshot> ReloadConfigAsync(FlowGateConfig config, CancellationToken ct = default)
        {
            Config = config;
            return Task.FromResult(Status);
        }

        public Task<StatusSnapshot> SwitchModeAsync(string mode, CancellationToken ct = default)
        {
            if (!Reachable) throw new FlowGateRpcException(FlowGateRpcErrorKind.ConnectionFailed, "pipe offline");
            SwitchModeHistory.Add(mode);
            Status.Mode = mode;
            Status.UtunInterface = mode == FlowGateConstants.ModeUtunTun ? "FlowGate" : null;
            Status.GatewayAddr = mode == FlowGateConstants.ModeLocalGateway ? "127.0.0.1:7890" : null;
            Config.Engine.Mode = mode;
            return Task.FromResult(Status);
        }

        public Task<StatusSnapshot> SetEnabledAsync(bool enabled, CancellationToken ct = default)
        {
            Status.Running = enabled;
            return Task.FromResult(Status);
        }

        public Task<StatusSnapshot> SetDefaultTargetAsync(string target, CancellationToken ct = default)
        {
            Config.DefaultTarget = target;
            return Task.FromResult(Status);
        }

        public Task<FlowGateConfig> UpsertPolicyAsync(PolicyConfig policy, bool prepend = false, CancellationToken ct = default) =>
            Task.FromResult(Config);

        public Task<FlowGateConfig> DeletePolicyAsync(string id, CancellationToken ct = default) =>
            Task.FromResult(Config);

        public Task<List<ConnectionSnapshot>> ListConnectionsAsync(bool includeClosed = true, CancellationToken ct = default) =>
            Task.FromResult(new List<ConnectionSnapshot>());

        public Task<bool> DisconnectConnectionAsync(string id, CancellationToken ct = default) => Task.FromResult(true);
        public Task<int> DisconnectAllAsync(CancellationToken ct = default) => Task.FromResult(0);
        public Task<ExplainResult> ExplainAsync(FlowMetadata flow, CancellationToken ct = default) => Task.FromResult(new ExplainResult());
        public Task<DiagnosticReport> DiagnoseTunnelAsync(string tunnelId, string probeTarget = "1.1.1.1:443", int timeoutMs = 8000, CancellationToken ct = default) =>
            Task.FromResult(new DiagnosticReport { TunnelId = tunnelId, Healthy = true, TotalLatencyMs = 42 });
        public Task<List<TemplateInfo>> ListTemplatesAsync(CancellationToken ct = default) => Task.FromResult(new List<TemplateInfo>());
        public Task<FlowGateConfig> ApplyTemplateAsync(string templateId, TemplateOptions? options = null, CancellationToken ct = default) => Task.FromResult(Config);
        public Task<SubscriptionImportResult> ImportSubscriptionAsync(ImportSubscriptionRequest request, CancellationToken ct = default) =>
            Task.FromResult(new SubscriptionImportResult { Config = Config });
        public Task<SubscriptionImportResult> RefreshSubscriptionAsync(string id, CancellationToken ct = default) =>
            Task.FromResult(new SubscriptionImportResult { Config = Config });
        public Task<FlowGateConfig> DeleteSubscriptionAsync(string id, CancellationToken ct = default) => Task.FromResult(Config);
        public Task<List<LocalProxyCandidate>> ProbeLocalProxiesAsync(List<int>? ports = null, CancellationToken ct = default) =>
            Task.FromResult(new List<LocalProxyCandidate>());
        public Task<List<DiagnosticReport>> DiagnoseAllAsync(List<string>? tunnelIds = null, string probeTarget = "1.1.1.1:443", int timeoutMs = 6000, CancellationToken ct = default) =>
            Task.FromResult(new List<DiagnosticReport>());

        public Task ShutdownAsync(CancellationToken ct = default)
        {
            ShutdownCalls++;
            Reachable = false;
            return Task.CompletedTask;
        }

        public async IAsyncEnumerable<TrafficStreamFrame> StreamTrafficAsync(
            int intervalMs = 1000,
            bool includeClosed = true,
            [EnumeratorCancellation] CancellationToken ct = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    private sealed class InMemoryProxyStore : ISystemProxyStore
    {
        public SystemProxySnapshot Current { get; set; } = new(0, null, null, null);
        public SystemProxyBackup? Backup { get; set; }
        public SystemProxySnapshot ReadCurrent() => Current;
        public void WriteSettings(SystemProxySnapshot snapshot) => Current = snapshot;
        public void NotifySystemProxyChanged() { }
        public SystemProxyBackup? LoadBackup() => Backup;
        public void SaveBackup(SystemProxyBackup backup) => Backup = backup;
        public void DeleteBackup() => Backup = null;
    }

    [Fact]
    public void ServiceCommandBuilder_GeneratesAlignedServiceBinPath_AndRejectsInvalidOrBroadSids()
    {
        const string exe = @"C:\Program Files\FlowGate\flowgated.exe";
        const string sid = "s-1-5-21-3623811015-3361044348-30300820-1013";

        var binPath = ServiceCommandBuilder.BuildServiceBinPath(exe, sid);
        Assert.Equal("\"C:\\Program Files\\FlowGate\\flowgated.exe\" -service -allowed-sid S-1-5-21-3623811015-3361044348-30300820-1013", binPath);

        var scArgs = ServiceCommandBuilder.BuildInstallAndStartCmdArguments("FlowGateDaemon", exe, sid);
        Assert.Contains("sc.exe create \"FlowGateDaemon\"", scArgs);
        Assert.Contains("sc.exe config \"FlowGateDaemon\"", scArgs);
        Assert.Contains("-service -allowed-sid S-1-5-21-3623811015-3361044348-30300820-1013", scArgs);
        Assert.Contains("sc.exe start \"FlowGateDaemon\"", scArgs);

        // Azure AD / Entra ID SID is valid.
        Assert.True(ServiceCommandBuilder.TryValidateAllowedUserSid("S-1-12-1-100-200-300-400", out var aadSid, out _));
        Assert.Equal("S-1-12-1-100-200-300-400", aadSid);

        // Wildcard, SDDL abbreviations, broad groups, and injection attempts must fail.
        var badSids = new[]
        {
            "", " ", "*", "WD", "AU",
            "S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545",
            "S-1-5-21-100-200)(A;;GA;;;WD",
            "S-1-5-21-100;S-1-1-0",
            "S-2-5-21-1-2-3-1001",
            "S-1-5-021-100",
        };
        foreach (var bad in badSids)
        {
            Assert.False(ServiceCommandBuilder.TryValidateAllowedUserSid(bad, out _, out _), $"Expected SID {bad} to fail");
            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildServiceBinPath(exe, bad));
        }

        // Local gateway arguments must not pass -service or -allowed-sid.
        var localArgs = ProcessLocalDaemonLauncher.BuildLocalGatewayArguments(@"\\.\pipe\FlowGate-S-1-5-21-1-2-3-1001");
        Assert.Contains("-mode local_gateway", localArgs);
        Assert.DoesNotContain("-service", localArgs);
    }

    [Fact]
    public async Task Gear1_StartsUserModeDaemon_WithZeroUac_AndBlocksTunIfWintunMissing()
    {
        const string exe = @"C:\Program Files\FlowGate\flowgated.exe";
        var rpc = new DualGearFakeRpcClient { Reachable = false };
        var svcBackend = new RecordingServiceBackend { QueryStatus = ServiceBackendStatus.NotInstalled };
        var launcher = new FakeLocalDaemonLauncher
        {
            OnStarted = () => rpc.Reachable = true,
            OnStopped = () => rpc.Reachable = false,
        };
        var coord = new DaemonServiceCoordinator(
            svcBackend,
            resolveDaemonExecutablePath: () => exe,
            resolveCurrentUserSid: () => "S-1-5-21-100-200-300-1001",
            fileExists: _ => false); // wintun.dll absent
        var vm = new MainViewModel(rpc, coord, new SystemProxyManager(new InMemoryProxyStore()), localDaemonLauncher: launcher);

        await vm.InitializeAsync();

        // Gear 1 started user-mode flowgated.exe with ZERO UAC!
        Assert.Equal(1, launcher.StartCalls);
        Assert.Equal(0, svcBackend.ElevatedActionCount);
        Assert.True(vm.IsDaemonConnected);
        Assert.False(vm.IsTunMode);
        Assert.False(vm.ShowServiceBanner);

        // Switching to TUN without sibling wintun.dll fails explicitly without triggering UAC.
        var switched = await vm.SwitchEngineModeAsync(FlowGateConstants.ModeUtunTun);
        Assert.False(switched);
        Assert.Equal(0, svcBackend.ElevatedActionCount);
        Assert.Contains("wintun.dll", vm.BannerMessage);
        Assert.False(vm.IsTunMode);
    }

    [Fact]
    public async Task DualGear_OneTimeUacInstallsService_ThenHotSwitchesZeroUacBetweenGears()
    {
        const string exe = @"C:\Program Files\FlowGate\flowgated.exe";
        const string userSid = "S-1-5-21-100-200-300-1001";
        var rpc = new DualGearFakeRpcClient { Reachable = false };
        var proxyStore = new InMemoryProxyStore();
        var launcher = new FakeLocalDaemonLauncher
        {
            OnStarted = () => rpc.Reachable = true,
            OnStopped = () => rpc.Reachable = false,
        };
        var svcBackend = new RecordingServiceBackend
        {
            QueryStatus = ServiceBackendStatus.NotInstalled,
            OnServiceStarted = () => rpc.Reachable = true,
        };
        var coord = new DaemonServiceCoordinator(
            svcBackend,
            resolveDaemonExecutablePath: () => exe,
            resolveCurrentUserSid: () => userSid,
            fileExists: p => p.EndsWith("wintun.dll", StringComparison.OrdinalIgnoreCase));
        var vm = new MainViewModel(rpc, coord, new SystemProxyManager(proxyStore), localDaemonLauncher: launcher);

        // 1. Start in Gear 1 (local_gateway, zero UAC) and enable system proxy.
        await vm.InitializeAsync();
        await vm.ToggleConnectionAsync(true);
        Assert.True(vm.IsSystemProxyEnabled);
        Assert.Equal("127.0.0.1:7890", proxyStore.Current.ProxyServer);
        Assert.Equal(0, svcBackend.ElevatedActionCount);

        // 2. First switch to Gear 2 (utun_tun): stops user-mode daemon, performs ONE-TIME UAC install/start,
        //    restores WinINet proxy, and sends switch_mode("utun_tun") over Named Pipe.
        var toTun = await vm.SwitchEngineModeAsync(FlowGateConstants.ModeUtunTun);
        Assert.True(toTun);
        Assert.Equal(1, rpc.ShutdownCalls);
        Assert.Equal(1, launcher.StopCalls);
        Assert.Equal(1, svcBackend.ElevatedActionCount);
        Assert.Equal(ElevatedServiceAction.InstallAndStart, svcBackend.LastAction);
        Assert.Equal(userSid, svcBackend.LastAllowedSid);
        Assert.True(vm.IsTunMode);
        Assert.False(vm.IsSystemProxyEnabled);
        Assert.Equal(0, proxyStore.Current.ProxyEnable);
        Assert.Contains("FlowGate", vm.ActiveModeDetailDisplay);

        // 3. Hot-switch Gear 2 -> Gear 1 while service is running: ZERO additional UAC!
        var toLocal = await vm.SwitchEngineModeAsync(FlowGateConstants.ModeLocalGateway);
        Assert.True(toLocal);
        Assert.Equal(1, svcBackend.ElevatedActionCount); // unchanged!
        Assert.False(vm.IsTunMode);
        Assert.True(vm.IsSystemProxyEnabled);
        Assert.Equal("127.0.0.1:7890", proxyStore.Current.ProxyServer);

        // 4. Hot-switch Gear 1 -> Gear 2 again while service is running: ZERO additional UAC!
        var backToTun = await vm.SwitchEngineModeAsync(FlowGateConstants.ModeUtunTun);
        Assert.True(backToTun);
        Assert.Equal(1, svcBackend.ElevatedActionCount); // still 1!
        Assert.True(vm.IsTunMode);
        Assert.False(vm.IsSystemProxyEnabled);
        Assert.Equal(
            new[] { FlowGateConstants.ModeUtunTun, FlowGateConstants.ModeLocalGateway, FlowGateConstants.ModeUtunTun },
            rpc.SwitchModeHistory);
    }

    [Fact]
    public async Task SwitchToTun_UserCancelsUac_SurfacesElevationDeniedWithoutCorruptingState()
    {
        const string exe = @"C:\Program Files\FlowGate\flowgated.exe";
        var rpc = new DualGearFakeRpcClient { Reachable = true };
        var svcBackend = new RecordingServiceBackend
        {
            QueryStatus = ServiceBackendStatus.NotInstalled,
            NextActionResult = new ElevatedActionResult(ElevatedActionOutcome.UserCancelledUac, "用户取消了管理员授权"),
        };
        var launcher = new FakeLocalDaemonLauncher();
        var coord = new DaemonServiceCoordinator(
            svcBackend,
            resolveDaemonExecutablePath: () => exe,
            resolveCurrentUserSid: () => "S-1-5-21-100-200-300-1001",
            fileExists: _ => true);
        var vm = new MainViewModel(rpc, coord, new SystemProxyManager(new InMemoryProxyStore()), localDaemonLauncher: launcher);

        await vm.RefreshFromDaemonAsync();
        var ok = await vm.SwitchEngineModeAsync(FlowGateConstants.ModeUtunTun);

        Assert.False(ok);
        Assert.Equal(DaemonServiceState.ElevationDenied, vm.ServiceSnapshot.State);
        Assert.True(vm.ShowServiceBanner);
        Assert.False(vm.IsTunMode);
        Assert.Empty(rpc.SwitchModeHistory);
    }

    [Fact]
    public async Task LauncherAndServiceBuilder_RejectQuotesNewlinesAndNulInPathsAndArgs()
    {
        const string validExe = @"C:\Program Files\FlowGate\flowgated.exe";
        const string validSid = "S-1-5-21-100-200-300-1001";
        var badValues = new[]
        {
            "C:\\Bad\"Path\\flowgated.exe",
            "value\" --inject",
            "line1\r\nline2",
            "has\0nul",
        };

        var launcher = new ProcessLocalDaemonLauncher();
        foreach (var bad in badValues)
        {
            Assert.Throws<ArgumentException>(() => ProcessLocalDaemonLauncher.BuildLocalGatewayArguments(pipePath: bad));
            Assert.Throws<ArgumentException>(() => ProcessLocalDaemonLauncher.BuildLocalGatewayArguments(configPath: bad));
            Assert.Throws<ArgumentException>(() => ProcessLocalDaemonLauncher.BuildLocalGatewayArgumentList(pipePath: bad));
            Assert.Throws<ArgumentException>(() => ProcessLocalDaemonLauncher.BuildLocalGatewayArgumentList(configPath: bad));
            await Assert.ThrowsAsync<ArgumentException>(() => launcher.StartLocalGatewayAsync(daemonExecutablePath: bad));
            await Assert.ThrowsAsync<ArgumentException>(() => launcher.StartLocalGatewayAsync(validExe, pipePath: bad));
            await Assert.ThrowsAsync<ArgumentException>(() => launcher.StartLocalGatewayAsync(validExe, configPath: bad));

            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildServiceBinPath(bad, validSid));
            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildServiceBinPath(validExe, validSid, configPath: bad));
            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildServiceBinPath(validExe, bad));
            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildInstallAndStartCmdArguments(bad, validExe, validSid));
            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildStageAndInstallCmdArguments("FlowGateDaemon", bad, @"C:\ProgramData\FlowGate\bin", validSid));
            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildStageAndInstallCmdArguments("FlowGateDaemon", validExe, bad, validSid));
            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildServiceControlArguments("start", bad));
            Assert.Throws<ArgumentException>(() => ServiceCommandBuilder.BuildServiceControlArguments("stop", bad));
        }
    }

    [Fact]
    public void BinaryLocator_ResolvesRootAndMsixBinLayout_AndStagesWindowsAppsForService()
    {
        const string msixRoot = @"C:\Program Files\WindowsApps\FlowGate.WindowsClient_0.3.0.0_x64__abc123";
        var msixDaemon = Path.Combine(msixRoot, "Bin", "flowgated.exe");
        var msixWintun = Path.Combine(msixRoot, "Bin", "wintun.dll");

        // 1. MSIX Bin\ layout resolved when root lacks flowgated.exe.
        var resolvedMsix = FlowGateBinaryLocator.ResolveDaemonExecutablePath(
            baseDirectory: msixRoot,
            fileExists: p => string.Equals(p, msixDaemon, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(msixDaemon, resolvedMsix);
        Assert.Equal(msixWintun, FlowGateBinaryLocator.ResolveWintunDllPath(resolvedMsix));
        Assert.True(FlowGateBinaryLocator.IsInsideWindowsApps(resolvedMsix));

        // 2. Root layout preferred when present.
        const string portableRoot = @"D:\Tools\FlowGate";
        var rootDaemon = Path.Combine(portableRoot, "flowgated.exe");
        var resolvedPortable = FlowGateBinaryLocator.ResolveDaemonExecutablePath(
            baseDirectory: portableRoot,
            fileExists: p => string.Equals(p, rootDaemon, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(rootDaemon, resolvedPortable);
        Assert.False(FlowGateBinaryLocator.IsInsideWindowsApps(resolvedPortable));

        // 3. Staged MSIX service install copies flowgated.exe & wintun.dll into %ProgramData%\FlowGate\bin.
        const string deployDir = @"C:\ProgramData\FlowGate\bin";
        var stagedCmd = ServiceCommandBuilder.BuildStageAndInstallCmdArguments(
            "FlowGateDaemon",
            msixDaemon,
            deployDir,
            "S-1-5-21-100-200-300-1001");
        Assert.Contains($"copy /Y \"{msixDaemon}\"", stagedCmd);
        Assert.Contains($"copy /Y \"{msixWintun}\"", stagedCmd);
        Assert.Contains(Path.Combine(deployDir, "flowgated.exe"), stagedCmd);
        Assert.Contains("-service -allowed-sid S-1-5-21-100-200-300-1001", stagedCmd);
        Assert.Contains("sc.exe start \"FlowGateDaemon\"", stagedCmd);
    }
}
