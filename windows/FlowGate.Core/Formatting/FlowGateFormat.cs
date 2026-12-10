using System.Globalization;

namespace FlowGate.Core.Formatting;

/// <summary>
/// Human-friendly formatting helpers aligned with docs/app-simplification.md
/// and docs/subscription-simplification.md (plain language, zero jargon).
/// </summary>
public static class FlowGateFormat
{
    private static readonly string[] ByteUnits = ["B", "KB", "MB", "GB", "TB"];

    public static string FormatBytes(ulong count)
    {
        double value = count;
        var idx = 0;
        while (value >= 1024.0 && idx < ByteUnits.Length - 1)
        {
            value /= 1024.0;
            idx++;
        }

        if (idx == 0)
        {
            return $"{count} B";
        }

        return value >= 100.0
            ? string.Format(CultureInfo.InvariantCulture, "{0:0} {1}", value, ByteUnits[idx])
            : string.Format(CultureInfo.InvariantCulture, "{0:0.0} {1}", value, ByteUnits[idx]);
    }

    public static string FormatRate(ulong bytesPerSec) => $"{FormatBytes(bytesPerSec)}/s";

    /// <summary>
    /// Formats subscription remaining quota in plain language, e.g. "剩余 78% (已用 66.0 GB / 300 GB)".
    /// </summary>
    public static (string Text, bool IsWarning) FormatQuota(ulong usedBytes, ulong totalBytes)
    {
        if (totalBytes == 0)
        {
            return ("流量不限", false);
        }

        var usedFraction = Math.Clamp((double)usedBytes / totalBytes, 0.0, 1.0);
        var remainPct = (int)Math.Round((1.0 - usedFraction) * 100.0, MidpointRounding.AwayFromZero);
        var isWarning = usedFraction >= 0.80;
        var text = $"剩余 {remainPct}%（{FormatBytes(usedBytes)} / {FormatBytes(totalBytes)}）";
        return (text, isWarning);
    }

    /// <summary>
    /// Formats Unix timestamp expiration date, highlighting when &lt;= 7 days remain or expired.
    /// </summary>
    public static (string Text, bool IsUrgent) FormatExpire(long expireUnix, DateTimeOffset? now = null)
    {
        if (expireUnix <= 0)
        {
            return ("长期有效", false);
        }

        var current = now ?? DateTimeOffset.UtcNow;
        var expire = DateTimeOffset.FromUnixTimeSeconds(expireUnix).ToLocalTime();
        var deltaDays = (int)Math.Ceiling((expire - current).TotalDays);
        var datePart = expire.ToString("MM-dd", CultureInfo.InvariantCulture);

        if (deltaDays < 0)
        {
            return ($"{datePart} 已过期", true);
        }
        if (deltaDays <= 7)
        {
            return ($"{datePart} 到期（剩 {deltaDays} 天）", true);
        }
        return ($"{datePart} 到期", false);
    }

    /// <summary>
    /// Translates raw latency milliseconds into human-readable speed labels.
    /// </summary>
    public static string FormatLatency(long? latencyMs, bool? healthy)
    {
        if (healthy == false)
        {
            return "线路不可达";
        }
        if (latencyMs is null || latencyMs <= 0)
        {
            return "待测速";
        }
        if (latencyMs < 120)
        {
            return $"很快 ({latencyMs}ms)";
        }
        if (latencyMs < 350)
        {
            return $"一般 ({latencyMs}ms)";
        }
        return $"较慢 ({latencyMs}ms)";
    }

    /// <summary>
    /// Detects whether pasted text looks like a subscription URL, proxy URI, or YAML config.
    /// </summary>
    public static bool IsLikelyImportableSubscription(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }
        var trimmed = input.Trim();
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host);
        }
        if (trimmed.Contains("ss://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("trojan://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("vless://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("vmess://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("proxies:", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        return false;
    }

    /// <summary>
    /// Normalizes a user-supplied Windows app/process input into a clean executable name
    /// (e.g. "C:\Program Files\...\msedge.exe" -> "msedge.exe", "chrome" -> "chrome.exe").
    /// </summary>
    public static string NormalizeProcessExeName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }
        var cleaned = raw.Trim().Trim('"', '\'');
        var lastSlash = Math.Max(cleaned.LastIndexOf('\\'), cleaned.LastIndexOf('/'));
        if (lastSlash >= 0 && lastSlash < cleaned.Length - 1)
        {
            cleaned = cleaned[(lastSlash + 1)..];
        }
        cleaned = cleaned.Trim();
        if (string.IsNullOrEmpty(cleaned))
        {
            return string.Empty;
        }
        if (!cleaned.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            cleaned += ".exe";
        }
        return cleaned;
    }
}
