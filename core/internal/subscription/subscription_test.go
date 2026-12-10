package subscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"flowgate.local/core/internal/config"
)

func TestParseBase64URIListAndUnsupportedProtocols(t *testing.T) {
	vmessJSON, _ := json.Marshal(map[string]any{
		"v":    "2",
		"ps":   "Tokyo VMess WS",
		"add":  "jp.example.com",
		"port": 443,
		"id":   "a1b2c3d4-e5f6-4789-abcd-ef0123456789",
		"aid":  0,
		"scy":  "auto",
		"net":  "ws",
		"host": "cdn.example.com",
		"path": "/vmess",
		"tls":  "tls",
		"sni":  "cdn.example.com",
	})
	ssUser := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:my-ss-pass"))
	uris := []string{
		"ss://" + ssUser + "@hk.example.com:8388#HK%20SS%2001",
		"trojan://tr-pass@sg.example.com:443?sni=sg.example.com&type=ws&path=/tr&host=sg.cdn.example.com#SG%20Trojan",
		"vless://12345678-9abc-def0-1234-56789abcdef0@us.example.com:443?security=tls&sni=us.example.com&type=tcp#US%20VLESS",
		"vmess://" + base64.StdEncoding.EncodeToString(vmessJSON),
		"socks5://user:pass@127.0.0.1:1080#Local%20SOCKS5",
		"http://127.0.0.1:8080#Local%20HTTP",
		"hysteria2://secret@hy2.example.com:443?sni=hy2.example.com#HK%20Hysteria2",
		"tuic://12345678-9abc-def0-1234-56789abcdef0:pass@tuic.example.com:443#JP%20TUIC",
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(strings.Join(uris, "\n")))

	res, err := ParseContent([]byte(b64))
	if err != nil {
		t.Fatalf("ParseContent: %v", err)
	}
	if res.Format != FormatBase64URI {
		t.Fatalf("format = %q, want %q", res.Format, FormatBase64URI)
	}
	if len(res.Tunnels) != 6 {
		t.Fatalf("expected 6 supported tunnels, got %d: %+v", len(res.Tunnels), res.Tunnels)
	}
	if len(res.UnsupportedNodes) != 2 {
		t.Fatalf("expected 2 unsupported nodes (hysteria2/tuic), got %d: %+v", len(res.UnsupportedNodes), res.UnsupportedNodes)
	}

	// Verify specific parsed fields.
	ss := res.Tunnels[0]
	if ss.Type != config.TunnelTypeShadowsocks || ss.Cipher != "aes-256-gcm" || ss.Password != "my-ss-pass" || ss.Name != "HK SS 01" {
		t.Fatalf("unexpected SS tunnel: %+v", ss)
	}
	tr := res.Tunnels[1]
	if tr.Type != config.TunnelTypeTrojan || !tr.TLS.Enabled || tr.Transport == nil || tr.Transport.Type != config.TransportWS || tr.Transport.Path != "/tr" {
		t.Fatalf("unexpected Trojan tunnel: %+v", tr)
	}
	vl := res.Tunnels[2]
	if vl.Type != config.TunnelTypeVLESS || !vl.TLS.Enabled || vl.TLS.ServerName != "us.example.com" {
		t.Fatalf("unexpected VLESS tunnel: %+v", vl)
	}
	vm := res.Tunnels[3]
	if vm.Type != config.TunnelTypeVMess || vm.Cipher != "aes-128-gcm" || vm.Transport == nil || vm.Transport.Path != "/vmess" {
		t.Fatalf("unexpected VMess tunnel: %+v", vm)
	}

	// Ensure unsupported nodes retain clear protocol and unsupportedReason.
	for _, u := range res.UnsupportedNodes {
		if u.UnsupportedReason == "" {
			t.Fatalf("expected non-empty unsupported_reason for %+v", u)
		}
	}
}

func TestParseYAMLProxiesAndFetchHeaders(t *testing.T) {
	yamlBody := `
port: 7890
proxies:
  - name: "🇭🇰 香港 01"
    type: ss
    server: hk1.provider.example
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: "pass-hk-01"
    udp: true
  - name: "🇸🇬 新加坡 Trojan"
    type: trojan
    server: sg1.provider.example
    port: 443
    password: "pass-sg-01"
    sni: sg1.provider.example
    skip-cert-verify: false
    udp: true
  - name: "🇯🇵 东京 VLESS WS"
    type: vless
    server: jp1.provider.example
    port: 443
    uuid: 12345678-9abc-def0-1234-56789abcdef0
    tls: true
    servername: jp1.provider.example
    network: ws
    ws-opts:
      path: /vless-ws
      headers:
        Host: jp1.provider.example
  - name: "🇺🇸 美国 VMess"
    type: vmess
    server: us1.provider.example
    port: 443
    uuid: a1b2c3d4-e5f6-4789-abcd-ef0123456789
    alterId: 0
    cipher: chacha20-poly1305
    tls: true
  - name: "⚡ 极速 Hysteria2"
    type: hysteria2
    server: hy.provider.example
    port: 443
    password: "hy-secret"
  - name: "🛡️ 极速 TUIC"
    type: tuic
    server: tuic.provider.example
    port: 443
    uuid: a1b2c3d4-e5f6-4789-abcd-ef0123456789
`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Subscription-Userinfo", "upload=6549825126; download=42949672960; total=322122547200; expire=1798761600")
		w.Header().Set("Profile-Update-Interval", "12")
		w.Header().Set("Content-Disposition", `attachment; filename="CloudRoute_Pro.yaml"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(yamlBody))
	}))
	defer srv.Close()

	fetched, err := Fetch(context.Background(), srv.URL, nil, "")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if fetched.SuggestedName != "CloudRoute_Pro" {
		t.Fatalf("SuggestedName = %q, want CloudRoute_Pro", fetched.SuggestedName)
	}
	if fetched.UpdateIntervalHrs != 12 {
		t.Fatalf("UpdateIntervalHrs = %d, want 12", fetched.UpdateIntervalHrs)
	}
	if !fetched.UserInfo.HasInfo || fetched.UserInfo.UsedBytes != 6549825126+42949672960 || fetched.UserInfo.TotalBytes != 322122547200 || fetched.UserInfo.ExpireUnix != 1798761600 {
		t.Fatalf("unexpected UserInfo: %+v", fetched.UserInfo)
	}
	if fetched.Parsed.Format != FormatYAML {
		t.Fatalf("Format = %q, want %q", fetched.Parsed.Format, FormatYAML)
	}
	if len(fetched.Parsed.Tunnels) != 4 {
		t.Fatalf("expected 4 supported tunnels, got %d", len(fetched.Parsed.Tunnels))
	}
	if len(fetched.Parsed.UnsupportedNodes) != 2 {
		t.Fatalf("expected 2 unsupported nodes, got %d", len(fetched.Parsed.UnsupportedNodes))
	}
	if fetched.Parsed.Tunnels[0].Cipher != "chacha20-poly1305" {
		t.Fatalf("expected normalized cipher chacha20-poly1305, got %q", fetched.Parsed.Tunnels[0].Cipher)
	}
}

func TestProbeLocalProxiesDetectsSOCKS5AndHTTPAndExcludesSelf(t *testing.T) {
	// Mock SOCKS5 listener
	socksLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks: %v", err)
	}
	defer socksLn.Close()
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 16)
				n, err := conn.Read(buf)
				if err == nil && n >= 2 && buf[0] == 0x05 {
					_, _ = conn.Write([]byte{0x05, 0x00})
				}
			}(c)
		}
	}()

	// Mock HTTP proxy listener
	httpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http: %v", err)
	}
	defer httpLn.Close()
	go func() {
		for {
			c, err := httpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 256)
				n, err := conn.Read(buf)
				if err == nil && n > 0 && strings.HasPrefix(string(buf[:n]), "OPTIONS ") {
					_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
				}
			}(c)
		}
	}()

	socksPort := socksLn.Addr().(*net.TCPAddr).Port
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	cands := ProbeLocalProxies(context.Background(), []int{socksPort, httpPort}, httpPort)
	if len(cands) != 1 {
		t.Fatalf("expected 1 candidate (httpPort excluded), got %+v", cands)
	}
	if cands[0].Port != socksPort || cands[0].Protocol != "socks5" {
		t.Fatalf("unexpected candidate: %+v", cands[0])
	}

	candsBoth := ProbeLocalProxies(context.Background(), []int{socksPort, httpPort}, 0)
	if len(candsBoth) != 2 {
		t.Fatalf("expected 2 candidates, got %+v", candsBoth)
	}
}

func TestIPIsPrivateOrLocal(t *testing.T) {
	cases := []struct {
		ip      string
		private bool
	}{
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"127.0.0.1", true},
		{"169.254.169.254", true}, // cloud metadata endpoint
		{"0.0.0.0", true},
		{"224.0.0.1", true},
		{"255.255.255.255", true},
		{"::1", true},
		{"fd00::1", true},
		{"fe80::1", true},
		{"::ffff:192.168.1.1", true}, // IPv4-mapped private
		{"::ffff:8.8.8.8", false},
		{"2606:4700:4700::1111", false},
	}
	for _, c := range cases {
		blocked, err := redirectTargetIsPrivate(context.Background(), c.ip)
		if err != nil {
			t.Fatalf("redirectTargetIsPrivate(%q): %v", c.ip, err)
		}
		if blocked != c.private {
			t.Fatalf("redirectTargetIsPrivate(%q) = %v, want %v", c.ip, blocked, c.private)
		}
	}
}

func TestRedirectTargetIsPrivateLocalhost(t *testing.T) {
	blocked, err := redirectTargetIsPrivate(context.Background(), "localhost")
	if err != nil {
		t.Fatalf("redirectTargetIsPrivate(localhost): %v", err)
	}
	if !blocked {
		t.Fatal("localhost should resolve to loopback and be blocked")
	}
}

func newRedirectVia(n int, prevURL string) []*http.Request {
	via := make([]*http.Request, 0, n)
	for i := 0; i < n; i++ {
		u := "https://sub.example.com/sub"
		if i == n-1 {
			u = prevURL
		}
		r, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			panic(err)
		}
		via = append(via, r)
	}
	return via
}

func TestSubscriptionRedirectCheck(t *testing.T) {
	mustReq := func(rawURL string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("new request %q: %v", rawURL, err)
		}
		return r
	}

	// Redirect depth limit.
	err := subscriptionRedirectCheck(mustReq("https://sub.example.com/next"), newRedirectVia(maxSubscriptionRedirects, "https://sub.example.com/sub"))
	if err == nil || !strings.Contains(err.Error(), "超过上限") {
		t.Fatalf("redirect depth limit: err=%v", err)
	}

	// https -> http downgrade.
	err = subscriptionRedirectCheck(mustReq("http://sub.example.com/x"), newRedirectVia(1, "https://sub.example.com/sub"))
	if err == nil || !strings.Contains(err.Error(), "降级") {
		t.Fatalf("https->http downgrade: err=%v", err)
	}

	// Unsupported scheme.
	err = subscriptionRedirectCheck(mustReq("ftp://sub.example.com/x"), newRedirectVia(1, "http://sub.example.com/sub"))
	if err == nil || !strings.Contains(err.Error(), "不支持的协议") {
		t.Fatalf("unsupported scheme: err=%v", err)
	}

	// Private / loopback / link-local redirect targets.
	for _, target := range []string{
		"http://127.0.0.1:8388/sub",
		"http://10.0.0.5/secret",
		"http://192.168.0.1/admin",
		"http://169.254.169.254/latest/meta-data",
		"http://[::1]/sub",
	} {
		err := subscriptionRedirectCheck(mustReq(target), newRedirectVia(1, "http://sub.example.com/sub"))
		if err == nil || !strings.Contains(err.Error(), "内网或本机") {
			t.Fatalf("private target %q: err=%v", target, err)
		}
	}
}

func TestFetchRejectsRedirectToLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:9/internal", http.StatusFound)
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), srv.URL, nil, "")
	if err == nil || !strings.Contains(err.Error(), "内网或本机") {
		t.Fatalf("Fetch should reject redirect to loopback, err=%v", err)
	}
}

func TestParseSSUserinfoKeepsPlusInPassword(t *testing.T) {
	// SIP002 plain userinfo: '+' must stay literal (PathUnescape, not QueryUnescape).
	res, err := ParseContent([]byte("ss://aes-256-gcm:p%2Bq+r@example.com:8388#plus-node"))
	if err != nil {
		t.Fatalf("ParseContent: %v", err)
	}
	if len(res.Tunnels) != 1 {
		t.Fatalf("tunnels=%d", len(res.Tunnels))
	}
	if res.Tunnels[0].Password != "p+q+r" {
		t.Fatalf("password=%q, want p+q+r", res.Tunnels[0].Password)
	}
}

func TestParseTrojanVLESSDefaultPort443(t *testing.T) {
	for _, uri := range []string{
		"trojan://pw@example.com#tj",
		"vless://a1b2c3d4-e5f6-4789-abcd-ef0123456789@example.com?security=tls#vl",
	} {
		res, err := ParseContent([]byte(uri))
		if err != nil {
			t.Fatalf("ParseContent(%q): %v", uri, err)
		}
		if len(res.Tunnels) != 1 {
			t.Fatalf("ParseContent(%q): tunnels=%d", uri, len(res.Tunnels))
		}
		if res.Tunnels[0].Address != "example.com:443" {
			t.Fatalf("ParseContent(%q): address=%q, want example.com:443", uri, res.Tunnels[0].Address)
		}
	}
}

func TestParseVMessBase64WithFragment(t *testing.T) {
	vmessJSON, _ := json.Marshal(map[string]any{
		"v":    "2",
		"ps":   "",
		"add":  "vm.example.com",
		"port": "443",
		"id":   "a1b2c3d4-e5f6-4789-abcd-ef0123456789",
		"aid":  "0",
		"scy":  "auto",
		"net":  "tcp",
		"type": "none",
	})
	uri := "vmess://" + base64.StdEncoding.EncodeToString(vmessJSON) + "#frag-node"
	res, err := ParseContent([]byte(uri))
	if err != nil {
		t.Fatalf("ParseContent: %v", err)
	}
	if len(res.Tunnels) != 1 {
		t.Fatalf("tunnels=%d", len(res.Tunnels))
	}
	if res.Tunnels[0].Name != "frag-node" {
		t.Fatalf("name=%q, want frag-node", res.Tunnels[0].Name)
	}
}

func TestParseUserInfoHeaderOverflow(t *testing.T) {
	info := ParseUserInfoHeader("upload=18446744073709551615; download=5; total=1")
	if info.UsedBytes != math.MaxUint64 {
		t.Fatalf("UsedBytes=%d, want saturation at MaxUint64", info.UsedBytes)
	}
	info = ParseUserInfoHeader("upload=100; download=200; total=1")
	if info.UsedBytes != 300 {
		t.Fatalf("UsedBytes=%d, want 300", info.UsedBytes)
	}
}

func TestParseHTTPProxyNodeLinkWithUserinfo(t *testing.T) {
	// Single-line http(s)://user:pass@host:port is a proxy node, not a
	// subscription URL — the Swift client routes it to the raw-text parser.
	res, err := ParseContent([]byte("http://alice:s3cret+pw@proxy.corp.com:3128"))
	if err != nil {
		t.Fatalf("ParseContent: %v", err)
	}
	if len(res.Tunnels) != 1 {
		t.Fatalf("tunnels=%d", len(res.Tunnels))
	}
	tn := res.Tunnels[0]
	if tn.Type != config.TunnelTypeHTTP || tn.Address != "proxy.corp.com:3128" {
		t.Fatalf("unexpected tunnel: %+v", tn)
	}
	if tn.Username != "alice" || tn.Password != "s3cret+pw" {
		t.Fatalf("credentials=%q/%q, want alice/s3cret+pw", tn.Username, tn.Password)
	}
}
