package subscription

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"flowgate.local/core/internal/platform"
)

const (
	maxSubscriptionBodyBytes   = 10 * 1024 * 1024 // 10 MiB safety cap
	maxSubscriptionHeaderBytes = 256 * 1024       // 256 KiB response header cap
	maxSubscriptionRedirects   = 5
	defaultSubscriptionUA      = "FlowGate/0.2.0"
)

// ipAddrResolver abstracts DNS host resolution for SSRF-guarded dialing and unit tests.
type ipAddrResolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// fetchOptions allows package-internal tests to inject a stub DNS resolver,
// raw TCP dialer, or test TLS config without weakening default SSRF guards.
type fetchOptions struct {
	resolver  ipAddrResolver
	dialRaw   func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig *tls.Config
	// allowPrivate relaxes every SSRF private/loopback guard below. Reachable
	// only through the FLOWGATE_SUBSCRIPTION_ALLOW_PRIVATE env opt-in in Fetch —
	// never set it on production paths.
	allowPrivate bool
}

// allowPrivateTargetsEnv is the explicit test/CI-only escape hatch for SSRF
// guarding: when set to "1" or "true", Fetch skips private/loopback rejections
// so end-to-end tests can serve subscriptions from 127.0.0.1/::1. It is opt-in
// per daemon process (set it on the flowgated test spawn only) and must never
// be enabled in production builds or real deployments.
const allowPrivateTargetsEnv = "FLOWGATE_SUBSCRIPTION_ALLOW_PRIVATE"

func privateTargetsAllowedByEnv() bool {
	v := strings.TrimSpace(os.Getenv(allowPrivateTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// blockedIPPrefixes covers non-public, CGNAT, benchmarking/Fake-IP, NAT64, and
// deprecated special-use ranges not caught by netip.Addr's standard predicates.
var blockedIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT / Shared Address Space
	netip.MustParsePrefix("192.0.0.0/24"),   // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // RFC 2544 Benchmarking & FlowGate Fake-IP range
	netip.MustParsePrefix("240.0.0.0/4"),    // RFC 1112 Reserved / Class E
	netip.MustParsePrefix("::/96"),          // Deprecated IPv4-compatible IPv6 (e.g. ::127.0.0.1)
	netip.MustParsePrefix("100::/64"),       // RFC 6666 Discard-Only
	netip.MustParsePrefix("64:ff9b::/96"),   // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("fec0::/10"),      // Deprecated IPv6 site-local
}

func parseHostIP(host string) (netip.Addr, error) {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	return netip.ParseAddr(trimmed)
}

func ipIsPrivateOrLocal(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() ||
		!ip.IsGlobalUnicast() {
		return true
	}
	for _, pfx := range blockedIPPrefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

// isBlockedHostname matches well-known local/loopback/link-local/cloud-metadata
// hostnames that must be rejected pre-flight before any DNS lookup or socket dial.
func isBlockedHostname(hostname string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if h == "" {
		return true
	}
	switch h {
	case "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "metadata", "metadata.google.internal":
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

// isPrivateHostLiteralOrLocalName performs a synchronous non-DNS check for
// private/reserved IP literals and special local hostnames. Domain names are
// resolved and validated once inside safeDialContext to prevent DNS rebinding TOCTOU.
func isPrivateHostLiteralOrLocalName(hostname string) bool {
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return true
	}
	if ip, err := parseHostIP(hostname); err == nil {
		return ipIsPrivateOrLocal(ip)
	}
	return isBlockedHostname(hostname)
}

func validateInitialSubscriptionURL(rawURL string, allowPrivate bool) (*url.URL, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("无效的订阅链接 %q（需以 http:// 或 https:// 开头）", rawURL)
	}
	if !allowPrivate && isPrivateHostLiteralOrLocalName(u.Hostname()) {
		return nil, fmt.Errorf("订阅请求被拒绝：目标 %q 指向内网或本机地址", u.Host)
	}
	return u, nil
}

func effectiveURLPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectiveURLPort(a) == effectiveURLPort(b)
}

// safeDialContext enforces SSRF protection at the TCP dial boundary:
//   - IP literals are checked directly against ipIsPrivateOrLocal before dialing.
//   - Domain names are resolved ONCE via resolver.LookupIPAddr; ALL returned IPs
//     must be public/routable (any private/reserved record rejects the entire dial).
//   - rawDial is invoked exclusively with already-verified IP literals so no
//     secondary DNS lookup can occur (eliminating DNS rebinding TOCTOU).
//
// Because this hooks http.Transport.DialContext (not DialTLSContext), net/http
// still sets TLS ServerName (SNI and certificate verification) from the original
// URL host.
func safeDialContext(
	resolver ipAddrResolver,
	rawDial func(ctx context.Context, network, addr string) (net.Conn, error),
	allowPrivate bool,
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("订阅连接目标无效 %q：%w", addr, err)
		}
		host = strings.TrimSpace(host)
		if host == "" {
			return nil, fmt.Errorf("订阅请求被拒绝：目标 %q 指向内网或本机地址", addr)
		}

		if ip, err := parseHostIP(host); err == nil {
			if !allowPrivate && ipIsPrivateOrLocal(ip) {
				return nil, fmt.Errorf("订阅请求被拒绝：目标 %q 指向内网或本机地址", addr)
			}
			return rawDial(ctx, network, net.JoinHostPort(ip.Unmap().WithZone("").String(), port))
		}

		if !allowPrivate && isBlockedHostname(host) {
			return nil, fmt.Errorf("订阅请求被拒绝：目标 %q 指向内网或本机地址", addr)
		}

		ipAddrs, err := resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("解析订阅域名 %q 失败：%w", host, err)
		}
		if len(ipAddrs) == 0 {
			return nil, fmt.Errorf("解析订阅域名 %q 未返回有效地址", host)
		}

		verified := make([]netip.Addr, 0, len(ipAddrs))
		for _, ia := range ipAddrs {
			nip, ok := netip.AddrFromSlice(ia.IP)
			if !ok {
				return nil, fmt.Errorf("解析订阅域名 %q 返回无效 IP 地址", host)
			}
			nip = nip.Unmap().WithZone("")
			if !allowPrivate && ipIsPrivateOrLocal(nip) {
				return nil, fmt.Errorf("订阅请求被拒绝：目标 %q 解析到内网或本机地址 %s", host, nip.String())
			}
			verified = append(verified, nip)
		}

		var lastErr error
		for _, ip := range verified {
			conn, derr := rawDial(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
			if ctx.Err() != nil {
				break
			}
		}
		return nil, lastErr
	}
}

// subscriptionRedirectCheck limits redirect depth, blocks https->http downgrade,
// rejects non-HTTP(S) schemes and private/local host targets, and strips
// sensitive headers (Authorization, Proxy-Authorization, Cookie) on cross-origin
// redirects. Domain DNS resolution is deferred to safeDialContext so each hop
// performs at most one DNS lookup.
func subscriptionRedirectCheck(req *http.Request, via []*http.Request, allowPrivate bool) error {
	if len(via) >= maxSubscriptionRedirects {
		return fmt.Errorf("订阅重定向次数超过上限（%d 次）", maxSubscriptionRedirects)
	}
	prev := via[len(via)-1].URL
	if prev.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("订阅重定向被拒绝：不允许 https 降级为 %s", req.URL.Scheme)
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return fmt.Errorf("订阅重定向到不支持的协议 %q", req.URL.Scheme)
	}
	if !allowPrivate && isPrivateHostLiteralOrLocalName(req.URL.Hostname()) {
		return fmt.Errorf("订阅重定向被拒绝：目标 %q 指向内网或本机地址", req.URL.Host)
	}
	if !sameOrigin(prev, req.URL) {
		req.Header.Del("Authorization")
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Cookie")
	}
	return nil
}

// FetchResult bundles HTTP response metadata and parsed nodes for a remote subscription URL.
type FetchResult struct {
	URL               string
	SuggestedName     string
	UserInfo          UserInfo
	UpdateIntervalHrs int
	Parsed            *ParseResult
}

// Fetch downloads a remote HTTP/HTTPS subscription directly over the physical uplink
// (enforced via SocketBinder so TUN mode never loops), enforces SSRF guards on the
// initial URL, redirects, and resolved IPs, extracts quota headers, and parses nodes.
func Fetch(ctx context.Context, rawURL string, binder platform.SocketBinder, userAgent string) (*FetchResult, error) {
	return fetchWithOptions(ctx, rawURL, binder, userAgent, fetchOptions{
		allowPrivate: privateTargetsAllowedByEnv(),
	})
}

func fetchWithOptions(ctx context.Context, rawURL string, binder platform.SocketBinder, userAgent string, opts fetchOptions) (*FetchResult, error) {
	rawURL = strings.TrimSpace(rawURL)
	u, err := validateInitialSubscriptionURL(rawURL, opts.allowPrivate)
	if err != nil {
		return nil, err
	}

	resolver := opts.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	rawDial := opts.dialRaw
	if rawDial == nil {
		nd := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		if binder != nil {
			nd.Control = binder.BindControl
		}
		rawDial = nd.DialContext
	}

	transport := &http.Transport{
		Proxy:                  nil, // Always direct via physical uplink to prevent local gateway loops
		DialContext:            safeDialContext(resolver, rawDial, opts.allowPrivate),
		TLSClientConfig:        opts.tlsConfig,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: maxSubscriptionHeaderBytes,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   25 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return subscriptionRedirectCheck(req, via, opts.allowPrivate)
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("构造订阅请求失败：%w", err)
	}
	ua := strings.TrimSpace(userAgent)
	if ua == "" {
		ua = defaultSubscriptionUA
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取订阅链接失败：%w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("订阅服务器返回异常状态码 HTTP %d (%s)", resp.StatusCode, resp.Status)
	}

	limited := io.LimitReader(resp.Body, maxSubscriptionBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("读取订阅响应体失败：%w", err)
	}
	if len(body) > maxSubscriptionBodyBytes {
		return nil, fmt.Errorf("订阅内容超过 10MB 安全限制")
	}

	parsed, err := ParseContent(body)
	if err != nil {
		return nil, fmt.Errorf("解析订阅内容失败：%w", err)
	}

	userInfo := ParseUserInfoHeader(resp.Header.Get("Subscription-Userinfo"))
	intervalHrs := ParseUpdateIntervalHeader(resp.Header.Get("Profile-Update-Interval"))
	suggestedName := ParseContentDispositionName(resp.Header.Get("Content-Disposition"))
	if suggestedName == "" {
		suggestedName = u.Hostname()
	}

	return &FetchResult{
		URL:               rawURL,
		SuggestedName:     suggestedName,
		UserInfo:          userInfo,
		UpdateIntervalHrs: intervalHrs,
		Parsed:            parsed,
	}, nil
}
