using System.Runtime.CompilerServices;
using FlowGate.Core.Formatting;
using FlowGate.Core.Models;
using FlowGate.Core.Rpc;
using FlowGate.Core.Services;
using FlowGate.Core.ViewModels;
using Xunit;

namespace FlowGate.Tests;

public sealed class MainViewModelTests
{
    private sealed class FakeRpcClient : IFlowGateRpcClient
    {
        public string PipePath { get; set; } = @"\\.\pipe\FlowGate-test";
        public StatusSnapshot Status { get; set; } = new()
        {
            Running = true,
            Mode = FlowGateConstants.ModeLocalGateway,
            ProfileName = "Default",
            GatewayAddr = "127.0.0.1:7890",
        };
        public FlowGateConfig Config { get; set; } = new();
        public List<DiagnosticReport> DiagnoseAllReports { get; set; } = [];
        public ExplainResult NextExplain { get; set; } = new()
        {
            FinalTarget = FlowGateConstants.TargetDirect,
            MatchedPolicyId = "win-app-wechat-exe",
            MatchedPolicyName = "WeChat.exe · 不走代理",
            UsedDefault = false,
        };
        public ImportSubscriptionRequest? LastImportRequest { get; private set; }
        public string? LastDefaultTarget { get; private set; }
        public PolicyConfig? LastUpsertedPolicy { get; private set; }
        public string? LastDeletedPolicyId { get; private set; }

        public Task<bool> IsReachableAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<StatusSnapshot> GetStatusAsync(CancellationToken ct = default) => Task.FromResult(Status);
        public Task<FlowGateConfig> GetConfigAsync(CancellationToken ct = default) => Task.FromResult(Config);
        public Task<StatusSnapshot> ReloadConfigAsync(FlowGateConfig config, CancellationToken ct = default)
        {
            Config = config;
            return Task.FromResult(Status);
        }
        public Task<StatusSnapshot> SwitchModeAsync(string mode, CancellationToken ct = default) => Task.FromResult(Status);
        public Task<StatusSnapshot> SetEnabledAsync(bool enabled, CancellationToken ct = default)
        {
            Status.Running = enabled;
            return Task.FromResult(Status);
        }
        public Task<StatusSnapshot> SetDefaultTargetAsync(string target, CancellationToken ct = default)
        {
            LastDefaultTarget = target;
            Config.DefaultTarget = target;
            return Task.FromResult(Status);
        }
        public Task<FlowGateConfig> UpsertPolicyAsync(PolicyConfig policy, bool prepend = false, CancellationToken ct = default)
        {
            LastUpsertedPolicy = policy;
            Config.Policies.RemoveAll(p => p.Id == policy.Id);
            if (prepend) Config.Policies.Insert(0, policy);
            else Config.Policies.Add(policy);
            return Task.FromResult(Config);
        }
        public Task<FlowGateConfig> DeletePolicyAsync(string id, CancellationToken ct = default)
        {
            LastDeletedPolicyId = id;
            Config.Policies.RemoveAll(p => p.Id == id);
            return Task.FromResult(Config);
        }
        public Task<List<ConnectionSnapshot>> ListConnectionsAsync(bool includeClosed = true, CancellationToken ct = default) =>
            Task.FromResult(new List<ConnectionSnapshot>());
        public Task<bool> DisconnectConnectionAsync(string id, CancellationToken ct = default) => Task.FromResult(true);
        public Task<int> DisconnectAllAsync(CancellationToken ct = default) => Task.FromResult(0);
        public Task<ExplainResult> ExplainAsync(FlowMetadata flow, CancellationToken ct = default) => Task.FromResult(NextExplain);
        public Task<DiagnosticReport> DiagnoseTunnelAsync(string tunnelId, string probeTarget = "1.1.1.1:443", int timeoutMs = 8000, CancellationToken ct = default) =>
            Task.FromResult(new DiagnosticReport { TunnelId = tunnelId, Healthy = true, TotalLatencyMs = 68 });
        public Task<List<TemplateInfo>> ListTemplatesAsync(CancellationToken ct = default) =>
            Task.FromResult(new List<TemplateInfo>());
        public Task<FlowGateConfig> ApplyTemplateAsync(string templateId, TemplateOptions? options = null, CancellationToken ct = default) =>
            Task.FromResult(Config);

        public Task<SubscriptionImportResult> ImportSubscriptionAsync(ImportSubscriptionRequest request, CancellationToken ct = default)
        {
            LastImportRequest = request;
            var sub = new SubscriptionConfig
            {
                Id = "sub-1",
                Name = "极速云",
                Url = request.Url,
                GroupId = "grp-sub-1",
                UsedBytes = 66UL * 1024 * 1024 * 1024,
                TotalBytes = 300UL * 1024 * 1024 * 1024,
                ExpireUnix = new DateTimeOffset(2026, 12, 30, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds(),
                NodeCount = 3,
                SupportedCount = 2,
                UnsupportedCount = 1,
            };
            var t1 = new TunnelConfig { Id = "hk-01", Name = "香港-01", Type = "shadowsocks", SubscriptionId = "sub-1" };
            var t2 = new TunnelConfig { Id = "sg-02", Name = "新加坡-02", Type = "trojan", SubscriptionId = "sub-1" };
            Config.Subscriptions = [sub];
            Config.Tunnels = [t1, t2];
            Config.TunnelGroups = [new TunnelGroupConfig { Id = "grp-sub-1", Name = "自动选最快", Members = ["hk-01", "sg-02"] }];
            Config.DefaultTarget = "grp-sub-1";

            return Task.FromResult(new SubscriptionImportResult
            {
                Subscription = sub,
                ImportedTunnels = [t1, t2],
                Group = Config.TunnelGroups[0],
                Config = Config,
            });
        }

        public Task<SubscriptionImportResult> RefreshSubscriptionAsync(string id, CancellationToken ct = default) =>
            ImportSubscriptionAsync(new ImportSubscriptionRequest { Url = "https://example.com/sub" }, ct);

        public Task<FlowGateConfig> DeleteSubscriptionAsync(string id, CancellationToken ct = default) =>
            Task.FromResult(Config);

        public Task<List<LocalProxyCandidate>> ProbeLocalProxiesAsync(List<int>? ports = null, CancellationToken ct = default) =>
            Task.FromResult(new List<LocalProxyCandidate>());

        public Task<List<DiagnosticReport>> DiagnoseAllAsync(List<string>? tunnelIds = null, string probeTarget = "1.1.1.1:443", int timeoutMs = 6000, CancellationToken ct = default) =>
            Task.FromResult(DiagnoseAllReports);

        public Task ShutdownAsync(CancellationToken ct = default) => Task.CompletedTask;

        public async IAsyncEnumerable<TrafficStreamFrame> StreamTrafficAsync(
            int intervalMs = 1000,
            bool includeClosed = true,
            [EnumeratorCancellation] CancellationToken ct = default)
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    private sealed class StubServiceBackend : IServiceControlBackend
    {
        public Task<(ServiceBackendStatus Status, string? Detail)> QueryServiceAsync(string serviceName, CancellationToken ct = default) =>
            Task.FromResult((ServiceBackendStatus.Running, (string?)null));

        public Task<ElevatedActionResult> RunElevatedActionAsync(ElevatedServiceAction action, string serviceName, string? daemonExecutablePath, string? allowedUserSid, CancellationToken ct = default) =>
            Task.FromResult(new ElevatedActionResult(ElevatedActionOutcome.Succeeded));
    }

    private sealed class MemoryProxyStore : ISystemProxyStore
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
    public async Task ImportSubscription_AutoProbesAndSelectsFastestHealthyNode_AndFormatsStatusCard()
    {
        var fixedNow = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);
        var rpc = new FakeRpcClient
        {
            DiagnoseAllReports =
            [
                new DiagnosticReport { TunnelId = "hk-01", TunnelName = "香港-01", Healthy = true, TotalLatencyMs = 150 },
                new DiagnosticReport { TunnelId = "sg-02", TunnelName = "新加坡-02", Healthy = true, TotalLatencyMs = 68 },
            ]
        };
        var vm = new MainViewModel(
            rpc,
            new DaemonServiceCoordinator(new StubServiceBackend()),
            new SystemProxyManager(new MemoryProxyStore()),
            () => fixedNow);

        vm.SubscriptionInput = "https://sub.example.com/api/v1/client/subscribe?token=abc";
        var ok = await vm.ImportSubscriptionAsync();

        Assert.True(ok);
        Assert.Equal("https://sub.example.com/api/v1/client/subscribe?token=abc", rpc.LastImportRequest?.Url);
        Assert.Null(rpc.LastImportRequest?.RawText);
        Assert.Equal("sg-02", rpc.LastDefaultTarget);
        Assert.Equal("已连接", vm.ConnectionStatusTitle);
        Assert.Equal("新加坡-02", vm.CurrentNodeDisplay);
        Assert.Equal("很快 (68ms)", vm.LatencyDisplay);
        Assert.Contains("极速云", vm.QuotaAndExpireDisplay);
        Assert.Contains("剩余 78%", vm.QuotaAndExpireDisplay);
        Assert.Contains("12-30 到期", vm.QuotaAndExpireDisplay);
        Assert.False(vm.IsQuotaOrExpireWarning);
    }

    [Fact]
    public async Task SwitchToNextNode_CyclesToNextFastestNode()
    {
        var rpc = new FakeRpcClient
        {
            Config = new FlowGateConfig
            {
                DefaultTarget = "sg-02",
                Tunnels =
                [
                    new TunnelConfig { Id = "hk-01", Name = "香港-01", Type = "ss" },
                    new TunnelConfig { Id = "sg-02", Name = "新加坡-02", Type = "trojan" },
                    new TunnelConfig { Id = "jp-03", Name = "日本-03", Type = "vless" },
                ]
            },
            DiagnoseAllReports =
            [
                new DiagnosticReport { TunnelId = "sg-02", TunnelName = "新加坡-02", Healthy = true, TotalLatencyMs = 55 },
                new DiagnosticReport { TunnelId = "hk-01", TunnelName = "香港-01", Healthy = true, TotalLatencyMs = 88 },
                new DiagnosticReport { TunnelId = "jp-03", TunnelName = "日本-03", Healthy = false, TotalLatencyMs = 0 },
            ]
        };
        var vm = new MainViewModel(
            rpc,
            new DaemonServiceCoordinator(new StubServiceBackend()),
            new SystemProxyManager(new MemoryProxyStore()));

        await vm.RefreshFromDaemonAsync();
        await vm.SwitchToNextNodeAsync();

        Assert.Equal("hk-01", rpc.LastDefaultTarget);
        Assert.Equal("香港-01", vm.CurrentNodeDisplay);
    }

    [Fact]
    public async Task SimpleAppRule_NormalizesExeName_UpsertsPolicy_AndExplains()
    {
        var rpc = new FakeRpcClient();
        var vm = new MainViewModel(
            rpc,
            new DaemonServiceCoordinator(new StubServiceBackend()),
            new SystemProxyManager(new MemoryProxyStore()));

        await vm.RefreshFromDaemonAsync();
        vm.NewAppProcessName = @"C:\Program Files\Tencent\WeChat\WeChat";
        vm.NewAppAction = MainViewModel.ActionDirect;

        var added = await vm.AddOrUpdateAppRuleAsync();

        Assert.True(added);
        Assert.NotNull(rpc.LastUpsertedPolicy);
        Assert.Equal("DIRECT", rpc.LastUpsertedPolicy!.Target);
        Assert.Equal(["WeChat.exe"], rpc.LastUpsertedPolicy.Match.Processes);
        Assert.True(rpc.LastUpsertedPolicy.Match.IncludeDescendants);
        Assert.Single(vm.AppRules);
        Assert.Equal("WeChat.exe", vm.AppRules[0].ProcessName);

        vm.ExplainProcessName = "WeChat.exe";
        vm.ExplainDomain = "weixin.qq.com";
        await vm.RunExplainTestAsync();
        Assert.Contains("不走代理", vm.ExplainSummary);

        await vm.RemoveAppRuleAsync(vm.AppRules[0].PolicyId);
        Assert.Empty(vm.AppRules);
        Assert.Equal("win-app-wechat-exe", rpc.LastDeletedPolicyId);
    }

    [Fact]
    public async Task TroubleCheck_AutoSwitchesAwayFromDeadNode_AndToggleControlsSystemProxy()
    {
        var proxyStore = new MemoryProxyStore();
        var rpc = new FakeRpcClient
        {
            Config = new FlowGateConfig
            {
                DefaultTarget = "dead-1",
                Tunnels =
                [
                    new TunnelConfig { Id = "dead-1", Name = "香港-故障", Type = "ss" },
                    new TunnelConfig { Id = "good-2", Name = "日本-极速", Type = "trojan" },
                ]
            },
            DiagnoseAllReports =
            [
                new DiagnosticReport { TunnelId = "dead-1", TunnelName = "香港-故障", Healthy = false, TotalLatencyMs = 0 },
                new DiagnosticReport { TunnelId = "good-2", TunnelName = "日本-极速", Healthy = true, TotalLatencyMs = 72 },
            ]
        };
        var vm = new MainViewModel(
            rpc,
            new DaemonServiceCoordinator(new StubServiceBackend()),
            new SystemProxyManager(proxyStore));

        await vm.InitializeAsync();
        await vm.ToggleConnectionAsync(true);
        Assert.True(vm.IsSystemProxyEnabled);
        Assert.Equal("127.0.0.1:7890", proxyStore.Current.ProxyServer);

        await vm.RunTroubleCheckAsync();
        Assert.Equal("good-2", rpc.LastDefaultTarget);
        Assert.Contains("日本-极速", vm.DiagnosticSummary);
        Assert.Contains("FlowGate Windows 诊断报告", vm.BuildDiagnosticReportText());

        await vm.ToggleConnectionAsync(false);
        Assert.False(vm.IsSystemProxyEnabled);
        Assert.Equal(0, proxyStore.Current.ProxyEnable);
    }

    [Fact]
    public void FormattingHelpers_HandleThresholdsAndProcessNames()
    {
        var (warnText, isWarn) = FlowGateFormat.FormatQuota(850, 1000);
        Assert.True(isWarn);
        Assert.Contains("剩余 15%", warnText);

        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var (urgentText, isUrgent) = FlowGateFormat.FormatExpire(now.AddDays(3).ToUnixTimeSeconds(), now);
        Assert.True(isUrgent);
        Assert.Contains("剩 3 天", urgentText);

        Assert.Equal("chrome.exe", FlowGateFormat.NormalizeProcessExeName("chrome"));
        Assert.Equal("msedge.exe", FlowGateFormat.NormalizeProcessExeName("\"C:\\Program Files\\Edge\\msedge.exe\""));
        Assert.True(FlowGateFormat.IsLikelyImportableSubscription("https://example.com/sub"));
        Assert.True(FlowGateFormat.IsLikelyImportableSubscription("ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388"));
        Assert.False(FlowGateFormat.IsLikelyImportableSubscription("hello world"));
    }
}
