using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text;
using FlowGate.Core.Formatting;
using FlowGate.Core.Models;
using FlowGate.Core.Rpc;
using FlowGate.Core.Services;

namespace FlowGate.Core.ViewModels;

public sealed class SimpleAppRuleItem
{
    public string PolicyId { get; init; } = string.Empty;
    public string ProcessName { get; init; } = string.Empty;
    public string Target { get; init; } = FlowGateConstants.TargetDirect;
    public string ActionLabel { get; init; } = "不走代理";
}

/// <summary>
/// Minimalist main ViewModel for the Windows WinUI 3 client, driving the 5 core
/// single-window vertical blocks (Service UAC banner, Status card + switch node,
/// Paste-to-import subscription box, Simple App routing + Explain, and
/// "出问题了？" diagnostics &amp; recovery).
/// </summary>
public sealed class MainViewModel : INotifyPropertyChanged
{
    public const string ActionUseProxy = "proxy";
    public const string ActionDirect = "direct";
    public const string ActionReject = "reject";

    private readonly IFlowGateRpcClient _rpcClient;
    private readonly DaemonServiceCoordinator _serviceCoordinator;
    private readonly SystemProxyManager _proxyManager;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Dictionary<string, DiagnosticReport> _reportsByTunnel = new(StringComparer.Ordinal);

    private StatusSnapshot _status = StatusSnapshot.Offline();
    private FlowGateConfig _config = new();
    private DaemonServiceSnapshot _serviceSnapshot;
    private bool _isDaemonConnected;
    private bool _isBusy;
    private bool _isImportingSubscription;
    private bool _isDiagnosing;
    private bool _isSystemProxyEnabled;
    private string _subscriptionInput = string.Empty;
    private string _subscriptionHint = "粘贴机场发你的链接，自动拉取并选最快线路。";
    private string _bannerMessage = string.Empty;
    private bool _bannerIsError;
    private string _newAppProcessName = string.Empty;
    private string _newAppAction = ActionUseProxy;
    private string _explainProcessName = "msedge.exe";
    private string _explainDomain = "api.openai.com";
    private string _explainSummary = "输入进程名或域名，点「测一下」查看会走哪条线。";
    private string _diagnosticSummary = "遇到打不开网页或卡顿？点「开始检查」一键排查并自动恢复。";
    private string _diagnosticDetails = string.Empty;

    public event PropertyChangedEventHandler? PropertyChanged;

    public ObservableCollection<SimpleAppRuleItem> AppRules { get; } = [];

    public MainViewModel(
        IFlowGateRpcClient? rpcClient = null,
        DaemonServiceCoordinator? serviceCoordinator = null,
        SystemProxyManager? proxyManager = null,
        Func<DateTimeOffset>? clock = null)
    {
        _rpcClient = rpcClient ?? new NamedPipeRpcClient();
        _serviceCoordinator = serviceCoordinator ?? new DaemonServiceCoordinator();
        _proxyManager = proxyManager ?? new SystemProxyManager();
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _serviceSnapshot = _serviceCoordinator.Current;
        _isSystemProxyEnabled = _proxyManager.IsSystemProxyManaged;
        _serviceCoordinator.StateChanged += (_, snap) =>
        {
            ServiceSnapshot = snap;
        };
    }

    // MARK: - Service & UAC Banner Properties

    public DaemonServiceSnapshot ServiceSnapshot
    {
        get => _serviceSnapshot;
        private set
        {
            _serviceSnapshot = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(ShowServiceBanner));
            OnPropertyChanged(nameof(ServiceHeadline));
            OnPropertyChanged(nameof(ServiceDetail));
            OnPropertyChanged(nameof(ServiceActionLabel));
            OnPropertyChanged(nameof(CanInstallOrStartService));
        }
    }

    public bool ShowServiceBanner => _serviceSnapshot.RequiresBanner || !_isDaemonConnected;
    public string ServiceHeadline => _serviceSnapshot.RequiresBanner
        ? _serviceSnapshot.Headline
        : "尚未连接到后台引擎";
    public string ServiceDetail => _serviceSnapshot.RequiresBanner
        ? _serviceSnapshot.DetailMessage
        : $"正在等待通过命名管道 {_rpcClient.PipePath} 连接到 flowgated。";
    public string ServiceActionLabel => _serviceSnapshot.RequiresBanner
        ? _serviceSnapshot.PrimaryActionLabel
        : "重新连接引擎";
    public bool CanInstallOrStartService => _serviceSnapshot.CanInstallOrStart || !_isDaemonConnected;

    // MARK: - Core Status Card Properties

    public bool IsDaemonConnected
    {
        get => _isDaemonConnected;
        private set
        {
            if (SetField(ref _isDaemonConnected, value))
            {
                OnStatusPresentationChanged();
                OnPropertyChanged(nameof(ShowServiceBanner));
                OnPropertyChanged(nameof(ServiceHeadline));
                OnPropertyChanged(nameof(ServiceDetail));
                OnPropertyChanged(nameof(ServiceActionLabel));
                OnPropertyChanged(nameof(CanInstallOrStartService));
            }
        }
    }

    public bool IsConnected => _isDaemonConnected && _status.Running;

    public bool IsSystemProxyEnabled
    {
        get => _isSystemProxyEnabled;
        private set => SetField(ref _isSystemProxyEnabled, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set => SetField(ref _isBusy, value);
    }

    public string ConnectionStatusTitle =>
        !_isDaemonConnected
            ? "未连接引擎"
            : (_status.Running ? "已连接" : "已暂停");

    public string CurrentNodeDisplay
    {
        get
        {
            if (!_isDaemonConnected)
            {
                return "请先启动后台服务";
            }
            var target = _config.DefaultTarget;
            if (string.IsNullOrWhiteSpace(target) ||
                string.Equals(target, FlowGateConstants.TargetDirect, StringComparison.OrdinalIgnoreCase))
            {
                return _config.Tunnels.Count == 0
                    ? "尚未导入线路（当前直连）"
                    : "当前未选代理线路（直连）";
            }
            return _config.ResolveTargetDisplayName(target);
        }
    }

    public string LatencyDisplay
    {
        get
        {
            var report = GetCurrentDiagnosticReport();
            return report is null
                ? FlowGateFormat.FormatLatency(null, null)
                : FlowGateFormat.FormatLatency(report.TotalLatencyMs, report.Healthy);
        }
    }

    public string QuotaAndExpireDisplay
    {
        get
        {
            var sub = GetActiveSubscription();
            if (sub is null)
            {
                return "导入订阅链接后，这里会显示剩余流量和到期时间";
            }
            var (quotaText, _) = FlowGateFormat.FormatQuota(sub.UsedBytes, sub.TotalBytes);
            var (expireText, _) = FlowGateFormat.FormatExpire(sub.ExpireUnix, _clock());
            return $"{sub.Name} · {quotaText} · {expireText}";
        }
    }

    public bool IsQuotaOrExpireWarning
    {
        get
        {
            var sub = GetActiveSubscription();
            if (sub is null)
            {
                return false;
            }
            var (_, quotaWarn) = FlowGateFormat.FormatQuota(sub.UsedBytes, sub.TotalBytes);
            var (_, expireWarn) = FlowGateFormat.FormatExpire(sub.ExpireUnix, _clock());
            return quotaWarn || expireWarn;
        }
    }

    public bool HasSwitchableNodes => _config.Tunnels.Count > 1 || (_config.Tunnels.Count == 1 && !string.Equals(_config.DefaultTarget, _config.Tunnels[0].Id, StringComparison.Ordinal));
    public bool HasActiveSubscription => GetActiveSubscription() is not null;

    // MARK: - Subscription Paste Box Properties

    public string SubscriptionInput
    {
        get => _subscriptionInput;
        set => SetField(ref _subscriptionInput, value);
    }

    public bool IsImportingSubscription
    {
        get => _isImportingSubscription;
        private set => SetField(ref _isImportingSubscription, value);
    }

    public string SubscriptionHint
    {
        get => _subscriptionHint;
        private set => SetField(ref _subscriptionHint, value);
    }

    // MARK: - App Routing & Explain Properties

    public string NewAppProcessName
    {
        get => _newAppProcessName;
        set => SetField(ref _newAppProcessName, value);
    }

    public string NewAppAction
    {
        get => _newAppAction;
        set => SetField(ref _newAppAction, value);
    }

    public string ExplainProcessName
    {
        get => _explainProcessName;
        set => SetField(ref _explainProcessName, value);
    }

    public string ExplainDomain
    {
        get => _explainDomain;
        set => SetField(ref _explainDomain, value);
    }

    public string ExplainSummary
    {
        get => _explainSummary;
        private set => SetField(ref _explainSummary, value);
    }

    // MARK: - Diagnostics & Banner Properties

    public bool IsDiagnosing
    {
        get => _isDiagnosing;
        private set => SetField(ref _isDiagnosing, value);
    }

    public string DiagnosticSummary
    {
        get => _diagnosticSummary;
        private set => SetField(ref _diagnosticSummary, value);
    }

    public string DiagnosticDetails
    {
        get => _diagnosticDetails;
        private set => SetField(ref _diagnosticDetails, value);
    }

    public string BannerMessage
    {
        get => _bannerMessage;
        private set
        {
            if (SetField(ref _bannerMessage, value))
            {
                OnPropertyChanged(nameof(HasBannerMessage));
            }
        }
    }

    public bool BannerIsError
    {
        get => _bannerIsError;
        private set => SetField(ref _bannerIsError, value);
    }

    public bool HasBannerMessage => !string.IsNullOrWhiteSpace(_bannerMessage);

    public StatusSnapshot Status => _status;
    public FlowGateConfig Config => _config;

    // MARK: - Lifecycle & Refresh

    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        // Recover any leftover WinINet proxy backup from an abnormal previous exit.
        if (_proxyManager.HasPendingCrashRecoveryBackup)
        {
            try
            {
                _proxyManager.RestoreOriginalProxies();
                IsSystemProxyEnabled = false;
            }
            catch (Exception ex)
            {
                SetBanner($"启动恢复原有系统代理失败：{ex.Message}", isError: true);
            }
        }

        await _serviceCoordinator.RefreshStateAsync(cancellationToken).ConfigureAwait(false);
        await RefreshFromDaemonAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task RefreshFromDaemonAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var status = await _rpcClient.GetStatusAsync(cancellationToken).ConfigureAwait(false);
            var cfg = await _rpcClient.GetConfigAsync(cancellationToken).ConfigureAwait(false);
            ApplyDaemonState(status, cfg);
        }
        catch (Exception ex)
        {
            _status = StatusSnapshot.Offline();
            IsDaemonConnected = false;
            SetBanner($"尚未连上后台引擎：{ex.Message}", isError: false);
        }
    }

    public void ApplyTrafficFrame(TrafficStreamFrame frame)
    {
        _status = frame.Status;
        IsDaemonConnected = true;
        OnStatusPresentationChanged();
    }

    // MARK: - Service Elevation Actions

    public async Task HandleServicePrimaryActionAsync(CancellationToken cancellationToken = default)
    {
        IsBusy = true;
        try
        {
            var state = _serviceSnapshot.State;
            if (state == DaemonServiceState.NotInstalled || state == DaemonServiceState.Failed)
            {
                await _serviceCoordinator.InstallAndStartAsync(cancellationToken).ConfigureAwait(false);
            }
            else if (state is DaemonServiceState.Stopped or DaemonServiceState.ElevationRequired or DaemonServiceState.ElevationDenied)
            {
                await _serviceCoordinator.StartServiceAsync(cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await _serviceCoordinator.RefreshStateAsync(cancellationToken).ConfigureAwait(false);
            }

            if (_serviceSnapshot.State == DaemonServiceState.Running)
            {
                await RefreshFromDaemonAsync(cancellationToken).ConfigureAwait(false);
                if (IsDaemonConnected)
                {
                    SetBanner("后台服务已就绪并连接成功。", isError: false);
                }
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    // MARK: - Connection Master Toggle & System Proxy

    public async Task ToggleConnectionAsync(bool enable, CancellationToken cancellationToken = default)
    {
        IsBusy = true;
        try
        {
            var nextStatus = await _rpcClient.SetEnabledAsync(enable, cancellationToken).ConfigureAwait(false);
            _status = nextStatus;
            IsDaemonConnected = true;

            if (enable)
            {
                var addr = !string.IsNullOrWhiteSpace(nextStatus.GatewayAddr)
                    ? nextStatus.GatewayAddr
                    : _config.Engine.LocalGateway.ListenAddr;
                var parsed = SystemProxyManager.ParseHostPort(addr);
                if (parsed is not null)
                {
                    _proxyManager.EnableLocalGatewayProxy(parsed.Value.Host, parsed.Value.Port);
                    IsSystemProxyEnabled = true;
                }
                SetBanner("已连接并接管系统代理。", isError: false);
            }
            else
            {
                _proxyManager.RestoreOriginalProxies();
                IsSystemProxyEnabled = false;
                SetBanner("已暂停连接并恢复系统原有代理设置。", isError: false);
            }

            OnStatusPresentationChanged();
        }
        catch (Exception ex)
        {
            SetBanner($"切换连接状态失败：{ex.Message}", isError: true);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public void ShutdownForApplicationExit()
    {
        if (_proxyManager.IsSystemProxyManaged)
        {
            try
            {
                _proxyManager.RestoreOriginalProxies();
                IsSystemProxyEnabled = false;
            }
            catch
            {
                // Backup remains on disk for next launch recovery.
            }
        }
    }

    // MARK: - 「换一个」Switch Node

    public async Task SwitchToNextNodeAsync(CancellationToken cancellationToken = default)
    {
        if (_config.Tunnels.Count == 0)
        {
            SetBanner("还没有可用线路，请先粘贴订阅链接导入。", isError: false);
            return;
        }

        IsBusy = true;
        try
        {
            if (_reportsByTunnel.Count == 0)
            {
                var reports = await _rpcClient.DiagnoseAllAsync(
                    _config.Tunnels.Select(t => t.Id).ToList(),
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                StoreDiagnosticReports(reports);
            }

            var ordered = _config.Tunnels
                .OrderByDescending(t => _reportsByTunnel.TryGetValue(t.Id, out var r) && r.Healthy)
                .ThenBy(t => _reportsByTunnel.TryGetValue(t.Id, out var r) && r.TotalLatencyMs > 0 ? r.TotalLatencyMs : long.MaxValue)
                .ToList();

            var currentIdx = ordered.FindIndex(t => string.Equals(t.Id, _config.DefaultTarget, StringComparison.Ordinal));
            var nextTunnel = currentIdx >= 0
                ? ordered[(currentIdx + 1) % ordered.Count]
                : ordered[0];

            var st = await _rpcClient.SetDefaultTargetAsync(nextTunnel.Id, cancellationToken).ConfigureAwait(false);
            _status = st;
            _config.DefaultTarget = nextTunnel.Id;
            OnStatusPresentationChanged();

            var latencyLabel = _reportsByTunnel.TryGetValue(nextTunnel.Id, out var rep)
                ? FlowGateFormat.FormatLatency(rep.TotalLatencyMs, rep.Healthy)
                : "待测速";
            SetBanner($"已切换到线路「{nextTunnel.Name}」· {latencyLabel}", isError: false);
        }
        catch (Exception ex)
        {
            SetBanner($"切换线路失败：{ex.Message}", isError: true);
        }
        finally
        {
            IsBusy = false;
        }
    }

    // MARK: - Subscription Import & Refresh

    public async Task<bool> ImportSubscriptionAsync(string? rawInput = null, CancellationToken cancellationToken = default)
    {
        var input = (rawInput ?? SubscriptionInput).Trim();
        if (string.IsNullOrWhiteSpace(input))
        {
            SubscriptionHint = "请先粘贴机场订阅链接或节点分享文本。";
            return false;
        }

        IsImportingSubscription = true;
        SubscriptionHint = "正在拉取并解析线路...";
        try
        {
            var isUrl = input.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                        input.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            var req = new ImportSubscriptionRequest
            {
                Url = isUrl ? input : null,
                RawText = isUrl ? null : input,
                Strategy = FlowGateConstants.StrategyLowestRtt,
                SetAsDefault = true,
            };

            var res = await _rpcClient.ImportSubscriptionAsync(req, cancellationToken).ConfigureAwait(false);
            _config = res.Config;
            IsDaemonConnected = true;
            SubscriptionInput = string.Empty;

            // Auto-probe imported nodes and pick the fastest healthy one.
            var tunnelIds = res.ImportedTunnels.Select(t => t.Id).ToList();
            if (tunnelIds.Count > 0)
            {
                var reports = await _rpcClient.DiagnoseAllAsync(tunnelIds, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                StoreDiagnosticReports(reports);
                var fastest = reports
                    .Where(r => r.Healthy)
                    .OrderBy(r => r.TotalLatencyMs)
                    .FirstOrDefault();
                if (fastest is not null)
                {
                    _status = await _rpcClient.SetDefaultTargetAsync(fastest.TunnelId, cancellationToken)
                        .ConfigureAwait(false);
                    _config.DefaultTarget = fastest.TunnelId;
                }
            }

            RebuildAppRules();
            OnStatusPresentationChanged();

            var extra = res.Subscription.UnsupportedCount > 0
                ? $"（另有 {res.Subscription.UnsupportedCount} 条暂不支持的协议已跳过）"
                : string.Empty;
            SubscriptionHint = $"导入成功：「{res.Subscription.Name}」共 {res.Subscription.SupportedCount} 条可用线路{extra}。";
            SetBanner(SubscriptionHint, isError: false);
            return true;
        }
        catch (Exception ex)
        {
            SubscriptionHint = $"导入失败：{ex.Message}";
            SetBanner(SubscriptionHint, isError: true);
            return false;
        }
        finally
        {
            IsImportingSubscription = false;
        }
    }

    public async Task RefreshActiveSubscriptionAsync(CancellationToken cancellationToken = default)
    {
        var active = GetActiveSubscription();
        if (active is null)
        {
            SetBanner("当前没有可刷新的订阅。", isError: false);
            return;
        }

        IsImportingSubscription = true;
        try
        {
            var res = await _rpcClient.RefreshSubscriptionAsync(active.Id, cancellationToken).ConfigureAwait(false);
            _config = res.Config;
            RebuildAppRules();
            OnStatusPresentationChanged();
            SubscriptionHint = $"已刷新「{res.Subscription.Name}」，当前可用 {res.Subscription.SupportedCount} 条线路。";
            SetBanner(SubscriptionHint, isError: false);
        }
        catch (Exception ex)
        {
            SetBanner($"刷新订阅失败：{ex.Message}", isError: true);
        }
        finally
        {
            IsImportingSubscription = false;
        }
    }

    // MARK: - 「什么 App 走哪条线」Simple App Rules & Explain

    public async Task<bool> AddOrUpdateAppRuleAsync(
        string? processInput = null,
        string? action = null,
        CancellationToken cancellationToken = default)
    {
        var exeName = FlowGateFormat.NormalizeProcessExeName(processInput ?? NewAppProcessName);
        if (string.IsNullOrEmpty(exeName))
        {
            SetBanner("请输入 Windows 应用进程名，例如 chrome.exe 或 WeChat.exe。", isError: true);
            return false;
        }

        var chosenAction = action ?? NewAppAction;
        var target = ResolveRuleTarget(chosenAction);
        if (target is null)
        {
            SetBanner("当前还没有可用代理线路，请先导入订阅链接，或改选「不走代理」。", isError: true);
            return false;
        }

        var slug = BuildAppRulePolicyId(exeName);
        var actionText = DescribeRuleAction(target);
        var policy = new PolicyConfig
        {
            Id = slug,
            Name = $"{exeName} · {actionText}",
            Enabled = true,
            Description = "由 Windows 极简分流区创建",
            Match = new PolicyMatchConfig
            {
                Processes = [exeName],
                IncludeDescendants = true,
            },
            Target = target,
        };

        IsBusy = true;
        try
        {
            _config = await _rpcClient.UpsertPolicyAsync(policy, prepend: true, cancellationToken).ConfigureAwait(false);
            NewAppProcessName = string.Empty;
            RebuildAppRules();
            OnStatusPresentationChanged();
            SetBanner($"已设置 {exeName}：{actionText}", isError: false);
            return true;
        }
        catch (Exception ex)
        {
            SetBanner($"保存应用分流规则失败：{ex.Message}", isError: true);
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RemoveAppRuleAsync(string policyId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(policyId))
        {
            return;
        }

        IsBusy = true;
        try
        {
            _config = await _rpcClient.DeletePolicyAsync(policyId, cancellationToken).ConfigureAwait(false);
            RebuildAppRules();
            OnStatusPresentationChanged();
            SetBanner("已移除该应用分流规则。", isError: false);
        }
        catch (Exception ex)
        {
            SetBanner($"删除应用分流规则失败：{ex.Message}", isError: true);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RunExplainTestAsync(CancellationToken cancellationToken = default)
    {
        var procName = FlowGateFormat.NormalizeProcessExeName(ExplainProcessName);
        var domain = ExplainDomain.Trim();
        var flow = new FlowMetadata
        {
            Protocol = "tcp",
            Domain = string.IsNullOrEmpty(domain) ? null : domain,
            DestPort = 443,
            Process = string.IsNullOrEmpty(procName)
                ? null
                : new ProcessInfoSnapshot { Pid = 1000, Name = procName },
        };

        try
        {
            var res = await _rpcClient.ExplainAsync(flow, cancellationToken).ConfigureAwait(false);
            var targetLabel = _config.ResolveTargetDisplayName(res.FinalTarget);
            ExplainSummary = res.UsedDefault
                ? $"结果：走默认线路 → {targetLabel}"
                : $"结果：命中「{res.MatchedPolicyName ?? res.MatchedPolicyId}」→ {targetLabel}";
        }
        catch (Exception ex)
        {
            ExplainSummary = $"测试失败：{ex.Message}";
        }
    }

    // MARK: - 「出问题了？」Diagnostics & Recovery

    public async Task RunTroubleCheckAsync(CancellationToken cancellationToken = default)
    {
        IsDiagnosing = true;
        var sb = new StringBuilder();
        try
        {
            var svc = await _serviceCoordinator.RefreshStateAsync(cancellationToken).ConfigureAwait(false);
            sb.AppendLine($"1. 后台服务 ({DaemonServiceCoordinator.DefaultServiceName})：{svc.Headline}");

            if (!await _rpcClient.IsReachableAsync(cancellationToken).ConfigureAwait(false))
            {
                IsDaemonConnected = false;
                sb.AppendLine($"2. 控制通道 ({_rpcClient.PipePath})：未连接");
                DiagnosticSummary = "后台服务还没跑起来，请先点上方按钮安装或启动服务。";
                DiagnosticDetails = sb.ToString().TrimEnd();
                return;
            }

            await RefreshFromDaemonAsync(cancellationToken).ConfigureAwait(false);
            sb.AppendLine($"2. 控制通道：已连接（网关 {_status.GatewayAddr ?? "未监听"}）");
            sb.AppendLine($"3. 系统代理：{(IsSystemProxyEnabled ? "已接管" : "未接管")}");

            if (_config.Tunnels.Count == 0)
            {
                DiagnosticSummary = "服务正常，但还没有导入任何线路。把订阅链接贴进来即可上网。";
                DiagnosticDetails = sb.ToString().TrimEnd();
                return;
            }

            var reports = await _rpcClient.DiagnoseAllAsync(
                _config.Tunnels.Select(t => t.Id).ToList(),
                cancellationToken: cancellationToken).ConfigureAwait(false);
            StoreDiagnosticReports(reports);

            var healthy = reports.Where(r => r.Healthy).OrderBy(r => r.TotalLatencyMs).ToList();
            sb.AppendLine($"4. 线路体检：{healthy.Count} / {reports.Count} 条线路正常");
            foreach (var r in reports.Take(8))
            {
                var label = FlowGateFormat.FormatLatency(r.TotalLatencyMs, r.Healthy);
                sb.AppendLine($"   - {r.TunnelName ?? r.TunnelId}: {label}");
            }

            var currentReport = GetCurrentDiagnosticReport();
            if (currentReport is not null && !currentReport.Healthy && healthy.Count > 0)
            {
                var best = healthy[0];
                _status = await _rpcClient.SetDefaultTargetAsync(best.TunnelId, cancellationToken).ConfigureAwait(false);
                _config.DefaultTarget = best.TunnelId;
                OnStatusPresentationChanged();
                DiagnosticSummary = $"当前线路断了，已自动帮你切换到「{best.TunnelName ?? best.TunnelId}」（{best.TotalLatencyMs}ms）。";
            }
            else if (healthy.Count == 0)
            {
                DiagnosticSummary = "所有线路暂时都连不上，请检查本机网络或点「刷新订阅」更新节点。";
            }
            else
            {
                var best = healthy[0];
                DiagnosticSummary = $"一切正常！当前可用 {healthy.Count} 条线路，最快为「{best.TunnelName ?? best.TunnelId}」（{best.TotalLatencyMs}ms）。";
            }

            DiagnosticDetails = sb.ToString().TrimEnd();
        }
        catch (Exception ex)
        {
            DiagnosticSummary = $"自检过程中出错：{ex.Message}";
            sb.AppendLine($"异常详情：{ex.Message}");
            DiagnosticDetails = sb.ToString().TrimEnd();
        }
        finally
        {
            IsDiagnosing = false;
        }
    }

    public async Task RepairAndRestoreProxyAsync(CancellationToken cancellationToken = default)
    {
        IsBusy = true;
        try
        {
            var restored = _proxyManager.RestoreOriginalProxies();
            IsSystemProxyEnabled = false;
            await _serviceCoordinator.RefreshStateAsync(cancellationToken).ConfigureAwait(false);
            await RefreshFromDaemonAsync(cancellationToken).ConfigureAwait(false);
            DiagnosticSummary = restored
                ? "已把 Windows 系统代理恢复为接管前的原样，网络访问已复位。"
                : "当前没有需要恢复的系统代理接管记录，已重新检查后台状态。";
            SetBanner(DiagnosticSummary, isError: false);
        }
        catch (Exception ex)
        {
            SetBanner($"恢复系统代理失败：{ex.Message}", isError: true);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public string BuildDiagnosticReportText()
    {
        var sb = new StringBuilder();
        sb.AppendLine("FlowGate Windows 诊断报告");
        sb.AppendLine($"生成时间：{_clock():yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine($"命名管道：{_rpcClient.PipePath}");
        sb.AppendLine($"服务状态：{_serviceSnapshot.State} ({_serviceSnapshot.Headline})");
        sb.AppendLine($"引擎连接：{(IsDaemonConnected ? "已连接" : "未连接")} / 运行中：{_status.Running}");
        sb.AppendLine($"当前线路：{CurrentNodeDisplay} ({LatencyDisplay})");
        sb.AppendLine($"系统代理接管：{(IsSystemProxyEnabled ? "是" : "否")}");
        sb.AppendLine($"规则数量：{_config.Policies.Count} / 线路数量：{_config.Tunnels.Count}");
        if (!string.IsNullOrWhiteSpace(DiagnosticDetails))
        {
            sb.AppendLine();
            sb.AppendLine("最近一次自检明细：");
            sb.AppendLine(DiagnosticDetails);
        }
        return sb.ToString();
    }

    // MARK: - Internal Helpers

    private void ApplyDaemonState(StatusSnapshot status, FlowGateConfig config)
    {
        _status = status;
        _config = config;
        IsDaemonConnected = true;
        RebuildAppRules();
        OnStatusPresentationChanged();
    }

    private void RebuildAppRules()
    {
        AppRules.Clear();
        foreach (var pol in _config.Policies)
        {
            var procs = pol.Match.Processes;
            if (procs is null || procs.Count == 0)
            {
                continue;
            }
            AppRules.Add(new SimpleAppRuleItem
            {
                PolicyId = pol.Id,
                ProcessName = string.Join(", ", procs),
                Target = pol.Target,
                ActionLabel = DescribeRuleAction(pol.Target),
            });
        }
    }

    private string? ResolveRuleTarget(string action)
    {
        if (string.Equals(action, ActionDirect, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(action, FlowGateConstants.TargetDirect, StringComparison.OrdinalIgnoreCase))
        {
            return FlowGateConstants.TargetDirect;
        }
        if (string.Equals(action, ActionReject, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(action, FlowGateConstants.TargetReject, StringComparison.OrdinalIgnoreCase))
        {
            return FlowGateConstants.TargetReject;
        }

        // "proxy" -> prefer current non-direct default target, else active subscription group, else first tunnel.
        if (!string.IsNullOrWhiteSpace(_config.DefaultTarget) &&
            !string.Equals(_config.DefaultTarget, FlowGateConstants.TargetDirect, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(_config.DefaultTarget, FlowGateConstants.TargetReject, StringComparison.OrdinalIgnoreCase))
        {
            return _config.DefaultTarget;
        }

        var subGroup = GetActiveSubscription()?.GroupId;
        if (!string.IsNullOrWhiteSpace(subGroup))
        {
            return subGroup;
        }
        return _config.Tunnels.FirstOrDefault()?.Id;
    }

    private string DescribeRuleAction(string target)
    {
        if (string.Equals(target, FlowGateConstants.TargetDirect, StringComparison.OrdinalIgnoreCase))
        {
            return "不走代理";
        }
        if (string.Equals(target, FlowGateConstants.TargetReject, StringComparison.OrdinalIgnoreCase))
        {
            return "拦截联网";
        }
        return $"走代理 ({_config.ResolveTargetDisplayName(target)})";
    }

    private static string BuildAppRulePolicyId(string exeName)
    {
        var sb = new StringBuilder("win-app-");
        foreach (var ch in exeName.ToLowerInvariant())
        {
            sb.Append(char.IsLetterOrDigit(ch) ? ch : '-');
        }
        return sb.ToString();
    }

    private SubscriptionConfig? GetActiveSubscription()
    {
        var subs = _config.Subscriptions;
        if (subs is null || subs.Count == 0)
        {
            return null;
        }
        var target = _config.DefaultTarget;
        var matched = subs.FirstOrDefault(s =>
            string.Equals(s.GroupId, target, StringComparison.Ordinal) ||
            _config.Tunnels.Any(t => string.Equals(t.Id, target, StringComparison.Ordinal) &&
                                     string.Equals(t.SubscriptionId, s.Id, StringComparison.Ordinal)));
        return matched ?? subs[0];
    }

    private DiagnosticReport? GetCurrentDiagnosticReport()
    {
        var target = _config.DefaultTarget;
        if (!string.IsNullOrWhiteSpace(target) && _reportsByTunnel.TryGetValue(target, out var directReport))
        {
            return directReport;
        }
        var group = _config.TunnelGroups?.FirstOrDefault(g => string.Equals(g.Id, target, StringComparison.Ordinal));
        if (group is not null)
        {
            return group.Members
                .Select(m => _reportsByTunnel.TryGetValue(m, out var r) ? r : null)
                .Where(r => r is not null)
                .OrderByDescending(r => r!.Healthy)
                .ThenBy(r => r!.TotalLatencyMs)
                .FirstOrDefault();
        }
        return null;
    }

    private void StoreDiagnosticReports(IEnumerable<DiagnosticReport> reports)
    {
        foreach (var report in reports)
        {
            if (!string.IsNullOrWhiteSpace(report.TunnelId))
            {
                _reportsByTunnel[report.TunnelId] = report;
            }
        }
    }

    private void SetBanner(string message, bool isError)
    {
        BannerMessage = message;
        BannerIsError = isError;
    }

    private void OnStatusPresentationChanged()
    {
        OnPropertyChanged(nameof(IsConnected));
        OnPropertyChanged(nameof(ConnectionStatusTitle));
        OnPropertyChanged(nameof(CurrentNodeDisplay));
        OnPropertyChanged(nameof(LatencyDisplay));
        OnPropertyChanged(nameof(QuotaAndExpireDisplay));
        OnPropertyChanged(nameof(IsQuotaOrExpireWarning));
        OnPropertyChanged(nameof(HasSwitchableNodes));
        OnPropertyChanged(nameof(HasActiveSubscription));
    }

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
