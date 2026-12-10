using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using FlowGate.Core.Models;
using Microsoft.Win32;

namespace FlowGate.Core.Services;

/// <summary>
/// Captures the per-user WinINet system proxy values under
/// HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings.
/// </summary>
public sealed record SystemProxySnapshot(
    [property: JsonPropertyName("proxy_enable")] int ProxyEnable,
    [property: JsonPropertyName("proxy_server")] string? ProxyServer,
    [property: JsonPropertyName("proxy_override")] string? ProxyOverride,
    [property: JsonPropertyName("auto_config_url")] string? AutoConfigUrl);

public sealed record SystemProxyBackup(
    [property: JsonPropertyName("created_at_utc")] DateTimeOffset CreatedAtUtc,
    [property: JsonPropertyName("gateway_host")] string GatewayHost,
    [property: JsonPropertyName("gateway_port")] int GatewayPort,
    [property: JsonPropertyName("original")] SystemProxySnapshot Original);

/// <summary>
/// Injectable storage &amp; notification abstraction for WinINet registry proxy settings,
/// keeping unit tests completely offline and safe on CI runners.
/// </summary>
public interface ISystemProxyStore
{
    SystemProxySnapshot ReadCurrent();
    void WriteSettings(SystemProxySnapshot snapshot);
    void NotifySystemProxyChanged();
    SystemProxyBackup? LoadBackup();
    void SaveBackup(SystemProxyBackup backup);
    void DeleteBackup();
}

/// <summary>
/// Manages Windows per-user WinINet system proxy settings with snapshot backup,
/// rollback-on-failure, and crash recovery semantics matching macOS SystemProxyManager.
/// </summary>
public sealed class SystemProxyManager
{
    public const string DefaultProxyOverride =
        "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

    private readonly ISystemProxyStore _store;
    private readonly object _lock = new();
    private SystemProxyBackup? _activeBackup;

    public SystemProxyManager(ISystemProxyStore? store = null)
    {
        _store = store ?? new WindowsSystemProxyStore();
        _activeBackup = _store.LoadBackup();
    }

    public bool IsSystemProxyManaged
    {
        get
        {
            lock (_lock)
            {
                return _activeBackup is not null;
            }
        }
    }

    public bool HasPendingCrashRecoveryBackup => _store.LoadBackup() is not null;

    /// <summary>
    /// Captures the pre-FlowGate WinINet settings, persists the backup snapshot,
    /// points Windows system proxy at host:port, and broadcasts WinINet refresh.
    /// Rolls back atomically if writing or notification fails.
    /// </summary>
    public void EnableLocalGatewayProxy(string host, int port, string? proxyOverride = null)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new ArgumentException("Gateway host must not be empty.", nameof(host));
        }
        if (port is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(port), "Gateway port must be between 1 and 65535.");
        }

        lock (_lock)
        {
            var createdNewBackup = false;
            var current = _store.ReadCurrent();
            if (_activeBackup is null)
            {
                var backup = new SystemProxyBackup(
                    CreatedAtUtc: DateTimeOffset.UtcNow,
                    GatewayHost: host,
                    GatewayPort: port,
                    Original: current);
                _store.SaveBackup(backup);
                _activeBackup = backup;
                createdNewBackup = true;
            }

            var target = new SystemProxySnapshot(
                ProxyEnable: 1,
                ProxyServer: $"{host}:{port}",
                ProxyOverride: string.IsNullOrWhiteSpace(proxyOverride) ? DefaultProxyOverride : proxyOverride,
                AutoConfigUrl: _activeBackup.Original.AutoConfigUrl);

            try
            {
                _store.WriteSettings(target);
                _store.NotifySystemProxyChanged();
            }
            catch
            {
                if (createdNewBackup && _activeBackup is not null)
                {
                    try
                    {
                        _store.WriteSettings(_activeBackup.Original);
                        _store.NotifySystemProxyChanged();
                        _store.DeleteBackup();
                        _activeBackup = null;
                    }
                    catch
                    {
                        // Keep persisted backup on disk so startup recovery can retry restoration.
                    }
                }
                throw;
            }
        }
    }

    /// <summary>
    /// Restores the exact pre-FlowGate WinINet snapshot and deletes the backup only
    /// after restoration succeeds.
    /// </summary>
    public bool RestoreOriginalProxies()
    {
        lock (_lock)
        {
            var backup = _activeBackup ?? _store.LoadBackup();
            if (backup is null)
            {
                return false;
            }

            _store.WriteSettings(backup.Original);
            _store.NotifySystemProxyChanged();
            _store.DeleteBackup();
            _activeBackup = null;
            return true;
        }
    }

    /// <summary>
    /// Parses "host:port" (e.g. "127.0.0.1:7890", "0.0.0.0:7890", "[::1]:7890")
    /// into a WinINet-compatible loopback host and port.
    /// </summary>
    public static (string Host, int Port)? ParseHostPort(string? listenAddr)
    {
        if (string.IsNullOrWhiteSpace(listenAddr))
        {
            return null;
        }
        var trimmed = listenAddr.Trim();
        var lastColon = trimmed.LastIndexOf(':');
        if (lastColon < 0 || lastColon == trimmed.Length - 1)
        {
            return null;
        }
        var hostRaw = trimmed[..lastColon].Trim().Trim('[', ']');
        var portRaw = trimmed[(lastColon + 1)..].Trim();
        if (!int.TryParse(portRaw, out var port) || port is < 1 or > 65535)
        {
            return null;
        }
        var host = string.IsNullOrEmpty(hostRaw) || hostRaw == "0.0.0.0" || hostRaw == "::"
            ? "127.0.0.1"
            : hostRaw;
        return (host, port);
    }
}

/// <summary>
/// Production Windows store backed by HKCU\...\Internet Settings, wininet.dll
/// InternetSetOptionW refresh, and atomic JSON backup under %APPDATA%\FlowGate.
/// </summary>
public sealed class WindowsSystemProxyStore : ISystemProxyStore
{
    private const string InternetSettingsKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    private readonly string _backupFilePath;

    public WindowsSystemProxyStore(string? backupFilePath = null)
    {
        if (!string.IsNullOrWhiteSpace(backupFilePath))
        {
            _backupFilePath = backupFilePath;
        }
        else
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            _backupFilePath = Path.Combine(appData, "FlowGate", "system-proxy-backup.json");
        }
    }

    public SystemProxySnapshot ReadCurrent()
    {
        using var key = Registry.CurrentUser.OpenSubKey(InternetSettingsKeyPath, writable: false);
        if (key is null)
        {
            return new SystemProxySnapshot(0, null, null, null);
        }

        var enableObj = key.GetValue("ProxyEnable");
        var proxyEnable = enableObj switch
        {
            int i => i,
            uint u => (int)u,
            _ => 0,
        };
        var proxyServer = key.GetValue("ProxyServer") as string;
        var proxyOverride = key.GetValue("ProxyOverride") as string;
        var autoConfigUrl = key.GetValue("AutoConfigURL") as string;
        return new SystemProxySnapshot(proxyEnable, proxyServer, proxyOverride, autoConfigUrl);
    }

    public void WriteSettings(SystemProxySnapshot snapshot)
    {
        using var key = Registry.CurrentUser.CreateSubKey(InternetSettingsKeyPath, writable: true)
            ?? throw new InvalidOperationException($"无法打开注册表键 HKCU\\{InternetSettingsKeyPath}");

        key.SetValue("ProxyEnable", snapshot.ProxyEnable, RegistryValueKind.DWord);
        SetOrDeleteString(key, "ProxyServer", snapshot.ProxyServer);
        SetOrDeleteString(key, "ProxyOverride", snapshot.ProxyOverride);
        SetOrDeleteString(key, "AutoConfigURL", snapshot.AutoConfigUrl);
    }

    public void NotifySystemProxyChanged()
    {
        _ = InternetSetOptionW(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        _ = InternetSetOptionW(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
    }

    public SystemProxyBackup? LoadBackup()
    {
        try
        {
            if (!File.Exists(_backupFilePath))
            {
                return null;
            }
            var raw = File.ReadAllText(_backupFilePath);
            return JsonSerializer.Deserialize<SystemProxyBackup>(raw, FlowGateJson.PrettyOptions);
        }
        catch
        {
            return null;
        }
    }

    public void SaveBackup(SystemProxyBackup backup)
    {
        var dir = Path.GetDirectoryName(_backupFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }
        var tempPath = _backupFilePath + ".tmp";
        var json = JsonSerializer.Serialize(backup, FlowGateJson.PrettyOptions);
        File.WriteAllText(tempPath, json);
        File.Move(tempPath, _backupFilePath, overwrite: true);
    }

    public void DeleteBackup()
    {
        try
        {
            if (File.Exists(_backupFilePath))
            {
                File.Delete(_backupFilePath);
            }
        }
        catch
        {
            // Ignore cleanup failure after settings have already been restored.
        }
    }

    private static void SetOrDeleteString(RegistryKey key, string valueName, string? value)
    {
        if (value is null)
        {
            key.DeleteValue(valueName, throwOnMissingValue: false);
        }
        else
        {
            key.SetValue(valueName, value, RegistryValueKind.String);
        }
    }

    [DllImport("wininet.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOptionW(
        IntPtr hInternet,
        int dwOption,
        IntPtr lpBuffer,
        int dwBufferLength);
}
