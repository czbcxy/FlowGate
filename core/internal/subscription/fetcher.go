package subscription

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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

// redirectTargetIsPrivate reports whether the redirect target host is a
// private/loopback/link-local/unspecified address (SSRF guard). Hostnames are
// resolved first; any resolved private IP rejects the redirect.
func redirectTargetIsPrivate(ctx context.Context, hostname string) (bool, error) {
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		return true, nil
	}
	if ip, err := netip.ParseAddr(strings.Trim(hostname, "[]")); err == nil {
		return ipIsPrivateOrLocal(ip.Unmap()), nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", hostname)
	if err != nil {
		// DNS failure: let the actual request surface its own error.
		return false, nil
	}
	for _, ip := range ips {
		if nip, ok := netip.AddrFromSlice(ip); ok && ipIsPrivateOrLocal(nip.Unmap()) {
			return true, nil
		}
	}
	return false, nil
}

func ipIsPrivateOrLocal(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() ||
		!ip.IsGlobalUnicast()
}

// subscriptionRedirectCheck limits redirect depth, blocks https->http downgrade
// and rejects redirects to private/loopback/link-local targets (SSRF guard).
func subscriptionRedirectCheck(req *http.Request, via []*http.Request) error {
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
	blocked, err := redirectTargetIsPrivate(req.Context(), req.URL.Hostname())
	if err != nil {
		return fmt.Errorf("解析订阅重定向目标失败：%w", err)
	}
	if blocked {
		return fmt.Errorf("订阅重定向被拒绝：目标 %q 指向内网或本机地址", req.URL.Host)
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
// (enforced via SocketBinder so TUN mode never loops), extracts quota headers, and parses nodes.
func Fetch(ctx context.Context, rawURL string, binder platform.SocketBinder, userAgent string) (*FetchResult, error) {
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("无效的订阅链接 %q（需以 http:// 或 https:// 开头）", rawURL)
	}

	nd := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if binder != nil {
		nd.Control = binder.BindControl
	}

	transport := &http.Transport{
		Proxy:                  nil, // Always direct via physical uplink to prevent local gateway loops
		DialContext:            nd.DialContext,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  15 * time.Second,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: maxSubscriptionHeaderBytes,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport:     transport,
		Timeout:       25 * time.Second,
		CheckRedirect: subscriptionRedirectCheck,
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
