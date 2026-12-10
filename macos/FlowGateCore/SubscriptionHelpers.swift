import Foundation

/// Detects whether pasted text is very likely an importable subscription or
/// node-share payload. Used by the simplified subscription page so that
/// pasting a link starts the import automatically without a button press.
public enum SubscriptionLinkDetector {
    /// URI schemes the Go core subscription/node parser understands
    /// (mirrors core/internal/subscription/parser.go).
    public static let knownSchemes: [String] = [
        "ss://", "ssr://", "trojan://", "vless://", "vmess://",
        "socks://", "socks5://", "hysteria2://", "hy2://",
        "tuic://", "wireguard://", "http://", "https://",
    ]

    /// Minimum plausible payload length so that merely typing "ss://" does not
    /// trigger an import — pasted links arrive whole and are always longer.
    private static let minimumLinkLength = 12

    /// True when the text looks like a complete, paste-able payload:
    /// a fetchable http(s) URL, one or more node share links, or a YAML
    /// config containing a `proxies:` section.
    public static func isLikelyImportable(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count >= minimumLinkLength else { return false }

        // YAML config text pasted in one shot contains a proxies: section.
        if trimmed.lowercased().contains("proxies:") { return true }

        let lines = trimmed
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard !lines.isEmpty else { return false }

        if lines.count == 1 {
            return isSingleLineLink(lines[0])
        }
        // Multi-line payloads are node lists: at least one fully-formed node
        // link makes the whole paste worth importing.
        return lines.contains { isNodeShareLink($0) }
    }

    private static func isSingleLineLink(_ line: String) -> Bool {
        let lower = line.lowercased()
        if isNodeShareLink(lower) { return true }
        if lower.hasPrefix("http://") || lower.hasPrefix("https://") {
            // A bare http(s) URL may be a fetchable subscription URL (or an
            // http-proxy node link with credentials) — require a real host.
            guard let comps = URLComponents(string: line),
                  let host = comps.host, !host.isEmpty else { return false }
            return line.count >= minimumLinkLength
        }
        return false
    }

    private static func isNodeShareLink(_ lowercasedLine: String) -> Bool {
        for scheme in knownSchemes where lowercasedLine.hasPrefix(scheme) {
            if lowercasedLine.count >= scheme.count + 4 { return true }
        }
        return false
    }
}

public extension SubscriptionConfig {
    /// Remaining traffic as a 0-100 percentage, nil when the provider did not
    /// report a quota. Used by the simplified status card ("剩余 78%").
    var remainingTrafficPercent: Int? {
        guard totalBytes > 0 else { return nil }
        let remaining = 1.0 - usageFraction
        return max(0, min(100, Int((remaining * 100).rounded())))
    }

    /// Whole days until expiry relative to `now`; nil when no expiry was
    /// reported (expire_unix == 0 means "长期有效"). Negative when expired.
    func daysUntilExpiry(now: Date = Date()) -> Int? {
        guard expireUnix > 0 else { return nil }
        let expiry = Date(timeIntervalSince1970: TimeInterval(expireUnix))
        return Int(ceil(expiry.timeIntervalSince(now) / 86400.0))
    }

    /// Whether a background refresh is due. A provider-supplied
    /// `updateIntervalHrs` (Profile-Update-Interval) wins; otherwise the
    /// user's `fallbackIntervalHours` applies. Never-refreshed subscriptions
    /// are always due.
    func isRefreshDue(now: Date = Date(), fallbackIntervalHours: Int) -> Bool {
        let interval = updateIntervalHrs > 0 ? updateIntervalHrs : max(1, fallbackIntervalHours)
        guard let raw = updatedAt,
              let updated = FlowGateJSON.parseRFC3339Date(raw) else {
            return true
        }
        return now.timeIntervalSince(updated) >= TimeInterval(interval) * 3600
    }
}
