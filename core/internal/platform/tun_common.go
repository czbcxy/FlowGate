package platform

import (
	"net/netip"
	"strings"
)

// DefaultTunBypassCIDRs returns the complete RFC 1918, CGNAT (RFC 6598), link-local,
// ULA, and IPv4/IPv6 multicast ranges that must bypass the virtual TUN device
// over the physical uplink interface.
func DefaultTunBypassCIDRs() []string {
	return []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"100.64.0.0/10",
		"224.0.0.0/4",
		"fe80::/10",
		"fc00::/7",
		"ff00::/8",
	}
}

// BuildBypassPrefixes constructs the deduplicated, masked list of bypass prefixes for cfg.
func BuildBypassPrefixes(cfg TunConfig) []netip.Prefix {
	var raw []string
	if cfg.BypassRFC1918 {
		raw = append(raw, DefaultTunBypassCIDRs()...)
	}
	raw = append(raw, cfg.BypassCIDRs...)

	seen := make(map[string]bool, len(raw))
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			continue
		}
		masked := pfx.Masked()
		key := masked.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, masked)
	}
	return out
}
