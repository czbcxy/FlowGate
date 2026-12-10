using FlowGate.Core.Formatting;
using FlowGate.Core.Rpc;
using FlowGate.Core.Services;
using FlowGate.Core.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;

namespace FlowGate.App;

public sealed partial class MainWindow : Window
{
    private readonly NamedPipeRpcClient _rpcClient;
    private readonly MainViewModel _viewModel;
    private readonly CancellationTokenSource _lifecycleCts = new();
    private CancellationTokenSource? _autoImportDebounceCts;
    private string _lastAutoImportedInput = string.Empty;
    private bool _suppressToggleEvent;
    private bool _suppressModeEvent;

    public MainWindow()
    {
        InitializeComponent();

        _rpcClient = new NamedPipeRpcClient();
        _viewModel = new MainViewModel(
            _rpcClient,
            new DaemonServiceCoordinator(),
            new SystemProxyManager());

        _viewModel.PropertyChanged += (_, _) => QueueUiRefresh();
        _viewModel.AppRules.CollectionChanged += (_, _) => QueueUiRefresh();
        Closed += MainWindow_Closed;

        RefreshUi();
        _ = BootstrapAsync();
    }

    private async Task BootstrapAsync()
    {
        await _viewModel.InitializeAsync(_lifecycleCts.Token);
        QueueUiRefresh();

        _ = Task.Run(async () =>
        {
            await _rpcClient.StreamTrafficWithReconnectAsync(
                onFrame: frame =>
                {
                    DispatcherQueue.TryEnqueue(() =>
                    {
                        _viewModel.ApplyTrafficFrame(frame);
                        RefreshUi();
                    });
                    return Task.CompletedTask;
                },
                onConnectionStateChanged: (_, _) => QueueUiRefresh(),
                intervalMs: 1000,
                includeClosed: false,
                cancellationToken: _lifecycleCts.Token);
        }, _lifecycleCts.Token);
    }

    private void MainWindow_Closed(object sender, WindowEventArgs args)
    {
        _autoImportDebounceCts?.Cancel();
        _lifecycleCts.Cancel();
        _viewModel.ShutdownForApplicationExit();
    }

    private void QueueUiRefresh()
    {
        if (DispatcherQueue is null)
        {
            return;
        }
        DispatcherQueue.TryEnqueue(RefreshUi);
    }

    private void RefreshUi()
    {
        BusyRing.IsActive = _viewModel.IsBusy || _viewModel.IsImportingSubscription || _viewModel.IsDiagnosing;
        BusyRing.Visibility = BusyRing.IsActive ? Visibility.Visible : Visibility.Collapsed;

        FeedbackInfoBar.IsOpen = _viewModel.HasBannerMessage;
        FeedbackInfoBar.Message = _viewModel.BannerMessage;
        FeedbackInfoBar.Severity = _viewModel.BannerIsError ? InfoBarSeverity.Error : InfoBarSeverity.Informational;

        // 1. Service & UAC Banner
        ServiceBannerCard.Visibility = _viewModel.ShowServiceBanner ? Visibility.Visible : Visibility.Collapsed;
        ServiceInfoBar.Title = _viewModel.ServiceHeadline;
        ServiceInfoBar.Message = _viewModel.ServiceDetail;
        ServiceInfoBar.Severity = _viewModel.ServiceSnapshot.State is DaemonServiceState.Failed or DaemonServiceState.ElevationDenied
            ? InfoBarSeverity.Error
            : InfoBarSeverity.Warning;
        ServicePrimaryActionButton.Content = _viewModel.ServiceActionLabel;
        ServicePrimaryActionButton.IsEnabled = _viewModel.CanInstallOrStartService && !_viewModel.IsBusy;
        ServiceRefreshButton.IsEnabled = !_viewModel.IsBusy;

        // 2. Status Card
        ConnectionStatusText.Text = _viewModel.ConnectionStatusTitle;
        CurrentNodeText.Text = _viewModel.CurrentNodeDisplay;
        LatencyText.Text = _viewModel.LatencyDisplay;
        SystemProxyText.Text = _viewModel.ActiveModeDetailDisplay;
        QuotaAndExpireText.Text = _viewModel.QuotaAndExpireDisplay;

        _suppressToggleEvent = true;
        MasterConnectionToggle.IsOn = _viewModel.IsConnected;
        MasterConnectionToggle.IsEnabled = _viewModel.IsDaemonConnected && !_viewModel.IsBusy;
        _suppressToggleEvent = false;

        _suppressModeEvent = true;
        EngineModeComboBox.SelectedIndex = _viewModel.IsTunMode ? 1 : 0;
        EngineModeComboBox.IsEnabled = !_viewModel.IsBusy;
        _suppressModeEvent = false;

        SwitchNodeButton.IsEnabled = _viewModel.IsDaemonConnected && _viewModel.HasSwitchableNodes && !_viewModel.IsBusy;
        RefreshSubscriptionButton.IsEnabled = _viewModel.IsDaemonConnected && _viewModel.HasActiveSubscription && !_viewModel.IsImportingSubscription;

        // 3. Subscription Box
        ImportSubscriptionButton.IsEnabled = _viewModel.IsDaemonConnected && !_viewModel.IsImportingSubscription;
        SubscriptionHintText.Text = _viewModel.SubscriptionHint;

        // 4. App Rules & Explain
        AddAppRuleButton.IsEnabled = _viewModel.IsDaemonConnected && !_viewModel.IsBusy;
        RunExplainButton.IsEnabled = _viewModel.IsDaemonConnected;
        ExplainSummaryText.Text = _viewModel.ExplainSummary;
        RebuildAppRulesUi();

        // 5. Diagnostics
        DiagnosticSummaryText.Text = _viewModel.DiagnosticSummary;
        RunDiagnosticsButton.IsEnabled = !_viewModel.IsDiagnosing;
        RepairProxyButton.IsEnabled = !_viewModel.IsBusy;
        var hasDetails = !string.IsNullOrWhiteSpace(_viewModel.DiagnosticDetails);
        DiagnosticDetailsBox.Visibility = hasDetails ? Visibility.Visible : Visibility.Collapsed;
        DiagnosticDetailsBox.Text = _viewModel.DiagnosticDetails;
    }

    private void RebuildAppRulesUi()
    {
        AppRulesHost.Children.Clear();
        if (_viewModel.AppRules.Count == 0)
        {
            AppRulesHost.Children.Add(new TextBlock
            {
                Text = "还没有单独设置应用规则，当前全部应用跟随上方主开关。",
                FontSize = 12,
                Opacity = 0.7,
            });
            return;
        }

        foreach (var item in _viewModel.AppRules)
        {
            var row = new Grid
            {
                ColumnSpacing = 8,
            };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var nameBlock = new TextBlock
            {
                Text = item.ProcessName,
                VerticalAlignment = VerticalAlignment.Center,
            };
            Grid.SetColumn(nameBlock, 0);

            var actionBlock = new TextBlock
            {
                Text = item.ActionLabel,
                VerticalAlignment = VerticalAlignment.Center,
                Opacity = 0.8,
            };
            Grid.SetColumn(actionBlock, 1);

            var removeBtn = new Button
            {
                Content = "移除",
                Tag = item.PolicyId,
            };
            removeBtn.Click += RemoveAppRuleButton_Click;
            Grid.SetColumn(removeBtn, 2);

            row.Children.Add(nameBlock);
            row.Children.Add(actionBlock);
            row.Children.Add(removeBtn);
            AppRulesHost.Children.Add(row);
        }
    }

    private async void ServicePrimaryActionButton_Click(object sender, RoutedEventArgs e)
    {
        await _viewModel.HandleServicePrimaryActionAsync(_lifecycleCts.Token);
        RefreshUi();
    }

    private async void ServiceRefreshButton_Click(object sender, RoutedEventArgs e)
    {
        await _viewModel.InitializeAsync(_lifecycleCts.Token);
        RefreshUi();
    }

    private async void MasterConnectionToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggleEvent)
        {
            return;
        }
        await _viewModel.ToggleConnectionAsync(MasterConnectionToggle.IsOn, _lifecycleCts.Token);
        RefreshUi();
    }

    private async void EngineModeComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressModeEvent)
        {
            return;
        }
        var targetMode = (EngineModeComboBox.SelectedItem as ComboBoxItem)?.Tag as string;
        if (string.IsNullOrWhiteSpace(targetMode))
        {
            return;
        }
        await _viewModel.SwitchEngineModeAsync(targetMode, _lifecycleCts.Token);
        RefreshUi();
    }

    private async void SwitchNodeButton_Click(object sender, RoutedEventArgs e)
    {
        await _viewModel.SwitchToNextNodeAsync(_lifecycleCts.Token);
        RefreshUi();
    }

    private async void RefreshSubscriptionButton_Click(object sender, RoutedEventArgs e)
    {
        await _viewModel.RefreshActiveSubscriptionAsync(_lifecycleCts.Token);
        RefreshUi();
    }

    private async void SubscriptionInputBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        var candidate = SubscriptionInputBox.Text.Trim();
        _viewModel.SubscriptionInput = candidate;

        _autoImportDebounceCts?.Cancel();
        if (!FlowGateFormat.IsLikelyImportableSubscription(candidate) ||
            string.Equals(candidate, _lastAutoImportedInput, StringComparison.Ordinal) ||
            !_viewModel.IsDaemonConnected ||
            _viewModel.IsImportingSubscription)
        {
            return;
        }

        var debounceCts = new CancellationTokenSource();
        _autoImportDebounceCts = debounceCts;
        try
        {
            await Task.Delay(450, debounceCts.Token);
            if (!string.Equals(SubscriptionInputBox.Text.Trim(), candidate, StringComparison.Ordinal))
            {
                return;
            }
            _lastAutoImportedInput = candidate;
            var ok = await _viewModel.ImportSubscriptionAsync(candidate, _lifecycleCts.Token);
            if (ok)
            {
                SubscriptionInputBox.Text = string.Empty;
            }
            RefreshUi();
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async void ImportSubscriptionButton_Click(object sender, RoutedEventArgs e)
    {
        var ok = await _viewModel.ImportSubscriptionAsync(SubscriptionInputBox.Text, _lifecycleCts.Token);
        if (ok)
        {
            SubscriptionInputBox.Text = string.Empty;
        }
        RefreshUi();
    }

    private async void AddAppRuleButton_Click(object sender, RoutedEventArgs e)
    {
        var selectedTag = (AppActionComboBox.SelectedItem as ComboBoxItem)?.Tag as string ?? MainViewModel.ActionUseProxy;
        var ok = await _viewModel.AddOrUpdateAppRuleAsync(AppProcessInputBox.Text, selectedTag, _lifecycleCts.Token);
        if (ok)
        {
            AppProcessInputBox.Text = string.Empty;
        }
        RefreshUi();
    }

    private async void RemoveAppRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string policyId)
        {
            await _viewModel.RemoveAppRuleAsync(policyId, _lifecycleCts.Token);
            RefreshUi();
        }
    }

    private async void RunExplainButton_Click(object sender, RoutedEventArgs e)
    {
        _viewModel.ExplainProcessName = ExplainProcessBox.Text;
        _viewModel.ExplainDomain = ExplainDomainBox.Text;
        await _viewModel.RunExplainTestAsync(_lifecycleCts.Token);
        RefreshUi();
    }

    private async void RunDiagnosticsButton_Click(object sender, RoutedEventArgs e)
    {
        await _viewModel.RunTroubleCheckAsync(_lifecycleCts.Token);
        RefreshUi();
    }

    private async void RepairProxyButton_Click(object sender, RoutedEventArgs e)
    {
        await _viewModel.RepairAndRestoreProxyAsync(_lifecycleCts.Token);
        RefreshUi();
    }

    private void CopyDiagnosticsButton_Click(object sender, RoutedEventArgs e)
    {
        var report = _viewModel.BuildDiagnosticReportText();
        var dataPackage = new DataPackage();
        dataPackage.SetText(report);
        Clipboard.SetContent(dataPackage);
        FeedbackInfoBar.Severity = InfoBarSeverity.Success;
        FeedbackInfoBar.Message = "已将诊断报告复制到剪贴板。";
        FeedbackInfoBar.IsOpen = true;
    }
}
