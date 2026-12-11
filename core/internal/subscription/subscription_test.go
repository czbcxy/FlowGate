package subscription

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"flowgate.local/core/internal/config"
)

type stubIPResolver struct {
	mu       sync.Mutex
	calls    map[string]int
	lookupFn func(ctx context.Context, host string, callNum int) ([]net.IPAddr, error)
}

func newStubIPResolver(fn func(ctx context.Context, host string, callNum int) ([]net.IPAddr, error)) *stubIPResolver {
	return &stubIPResolver{
		calls:    make(map[string]int),
		lookupFn: fn,
	}
}

func (r *stubIPResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	r.calls[host]++
	n := r.calls[host]
	r.mu.Unlock()
	return r.lookupFn(ctx, host, n)
}

func (r *stubIPResolver) CallCount(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

func (r *stubIPResolver) TotalCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, c := range r.calls {
		total += c
	}
	return total
}

func mustSelfSignedTLSServer(t *testing.T, dnsName string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	return srv, pool
}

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

	_, srvPort, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	resolver := newStubIPResolver(func(_ context.Context, host string, _ int) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	})
	var dialedTargets []string
	fetched, err := fetchWithOptions(context.Background(), "http://sub.provider.example:"+srvPort+"/sub.yaml", nil, "", fetchOptions{
		resolver: resolver,
		dialRaw: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedTargets = append(dialedTargets, addr)
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("fetchWithOptions: %v", err)
	}
	if len(dialedTargets) != 1 || dialedTargets[0] != "93.184.216.34:"+srvPort {
		t.Fatalf("dialedTargets = %v, want [93.184.216.34:%s]", dialedTargets, srvPort)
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
		{"93.184.216.34", false},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"127.0.0.1", true},
		{"169.254.169.254", true}, // cloud metadata endpoint
		{"100.64.0.1", true},      // RFC 6598 CGNAT
		{"100.127.255.254", true}, // RFC 6598 CGNAT upper bound
		{"198.18.0.1", true},      // RFC 2544 / FlowGate Fake-IP range
		{"0.0.0.0", true},
		{"0.0.0.1", true},
		{"224.0.0.1", true},
		{"240.0.0.1", true},
		{"255.255.255.255", true},
		{"::", true},
		{"::1", true},
		{"fc00::1", true},
		{"fd00::1", true},
		{"fe80::1", true},
		{"fe80::1%en0", true},
		{"::ffff:127.0.0.1", true},     // IPv4-mapped loopback
		{"::ffff:192.168.1.1", true},   // IPv4-mapped private
		{"::ffff:169.254.169.254", true}, // IPv4-mapped metadata
		{"::ffff:100.64.0.1", true},    // IPv4-mapped CGNAT
		{"::127.0.0.1", true},          // deprecated IPv4-compatible IPv6
		{"64:ff9b::127.0.0.1", true},   // NAT64 prefix
		{"::ffff:8.8.8.8", false},
		{"2606:4700:4700::1111", false},
	}
	for _, c := range cases {
		addr, err := netip.ParseAddr(c.ip)
		if err != nil {
			t.Fatalf("netip.ParseAddr(%q): %v", c.ip, err)
		}
		if got := ipIsPrivateOrLocal(addr); got != c.private {
			t.Fatalf("ipIsPrivateOrLocal(%q) = %v, want %v", c.ip, got, c.private)
		}
	}
}

func TestIsBlockedLocalHostnames(t *testing.T) {
	for _, host := range []string{
		"localhost",
		"LOCALHOST.",
		"sub.localhost",
		"mybox.local",
		"metadata.google.internal",
		"metadata",
		"router.home.arpa",
		"ip6-localhost",
		"ip6-loopback",
	} {
		if !isPrivateHostLiteralOrLocalName(host) {
			t.Fatalf("expected %q to be blocked as local/private hostname", host)
		}
	}
	for _, host := range []string{"sub.example.com", "cdn.provider.net"} {
		if isPrivateHostLiteralOrLocalName(host) {
			t.Fatalf("unexpectedly blocked public hostname %q", host)
		}
	}
}

func TestFetchBlocksInitialPrivateAndLocalURLsWithZeroOutboundDial(t *testing.T) {
	// Real loopback server that must never receive a connection.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default production Fetch must reject srv.URL (http://127.0.0.1:<port>) immediately.
	if _, err := Fetch(context.Background(), srv.URL, nil, ""); err == nil || !strings.Contains(err.Error(), "内网或本机") {
		t.Fatalf("Fetch(%q) should reject initial loopback URL, err=%v", srv.URL, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 hits on loopback server, got %d", hits.Load())
	}

	var dialCount atomic.Int32
	resolver := newStubIPResolver(func(_ context.Context, host string, _ int) ([]net.IPAddr, error) {
		t.Errorf("unexpected DNS lookup for pre-flight blocked host %q", host)
		return nil, nil
	})
	opts := fetchOptions{
		resolver: resolver,
		dialRaw: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCount.Add(1)
			t.Errorf("unexpected outbound dial to %q", addr)
			return nil, net.ErrClosed
		},
	}

	blockedURLs := []string{
		"http://127.0.0.1/sub",
		"http://127.0.0.1:8080/sub",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/sub",
		"http://172.16.0.1/sub",
		"http://192.168.1.1/sub",
		"http://100.64.0.1/sub",
		"http://0.0.0.0/sub",
		"http://[::1]/sub",
		"http://[::1]:8080/sub",
		"http://[::ffff:127.0.0.1]/sub",
		"http://[::ffff:169.254.169.254]/sub",
		"http://[fc00::1]/sub",
		"http://localhost/sub",
		"http://localhost:8080/sub",
		"http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd",
		"ftp://example.com/sub",
	}
	for _, rawURL := range blockedURLs {
		if _, err := fetchWithOptions(context.Background(), rawURL, nil, "", opts); err == nil {
			t.Fatalf("fetchWithOptions(%q) unexpectedly succeeded", rawURL)
		}
	}
	if dialCount.Load() != 0 {
		t.Fatalf("expected zero outbound dial attempts, got %d", dialCount.Load())
	}
	if resolver.TotalCalls() != 0 {
		t.Fatalf("expected zero DNS lookups for literal/local blocked URLs, got %d", resolver.TotalCalls())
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
	err := subscriptionRedirectCheck(mustReq("https://sub.example.com/next"), newRedirectVia(maxSubscriptionRedirects, "https://sub.example.com/sub"), false)
	if err == nil || !strings.Contains(err.Error(), "超过上限") {
		t.Fatalf("redirect depth limit: err=%v", err)
	}

	// https -> http downgrade.
	err = subscriptionRedirectCheck(mustReq("http://sub.example.com/x"), newRedirectVia(1, "https://sub.example.com/sub"), false)
	if err == nil || !strings.Contains(err.Error(), "降级") {
		t.Fatalf("https->http downgrade: err=%v", err)
	}

	// Unsupported scheme.
	err = subscriptionRedirectCheck(mustReq("ftp://sub.example.com/x"), newRedirectVia(1, "http://sub.example.com/sub"), false)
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
		err := subscriptionRedirectCheck(mustReq(target), newRedirectVia(1, "http://sub.example.com/sub"), false)
		if err == nil || !strings.Contains(err.Error(), "内网或本机") {
			t.Fatalf("private target %q: err=%v", target, err)
		}
	}
	// Cross-origin redirect must strip sensitive headers (Authorization, Proxy-Authorization, Cookie).
	crossReq := mustReq("https://cdn.other.example/sub")
	crossReq.Header.Set("Authorization", "Bearer top-secret")
	crossReq.Header.Set("Proxy-Authorization", "Basic secret")
	crossReq.Header.Set("Cookie", "sid=secret")
	crossReq.Header.Set("User-Agent", "FlowGate/0.2.0")
	if err := subscriptionRedirectCheck(crossReq, newRedirectVia(1, "https://sub.example.com/sub"), false); err != nil {
		t.Fatalf("cross-origin valid redirect failed: %v", err)
	}
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie"} {
		if got := crossReq.Header.Get(h); got != "" {
			t.Fatalf("cross-origin redirect kept sensitive header %s=%q", h, got)
		}
	}
	if crossReq.Header.Get("User-Agent") != "FlowGate/0.2.0" {
		t.Fatalf("cross-origin redirect unexpectedly stripped User-Agent")
	}
}

func TestFetchRejectsRedirectToPrivateLiteralAndPrivateDomain(t *testing.T) {
	t.Run("redirect to private IP literal", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:9/internal", http.StatusFound)
		}))
		defer srv.Close()

		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		resolver := newStubIPResolver(func(_ context.Context, host string, _ int) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		})
		var dialed []string
		_, err := fetchWithOptions(context.Background(), "http://edge.example.com:"+port+"/start", nil, "", fetchOptions{
			resolver: resolver,
			dialRaw: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			},
		})
		if err == nil || !strings.Contains(err.Error(), "内网或本机") {
			t.Fatalf("Fetch should reject redirect to loopback, err=%v", err)
		}
		if len(dialed) != 1 || dialed[0] != "93.184.216.34:"+port {
			t.Fatalf("unexpected dial list: %v (private redirect must not be dialed)", dialed)
		}
	})

	t.Run("redirect to domain resolving to private IP", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://internal-hop.example.com/secret", http.StatusFound)
		}))
		defer srv.Close()

		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		resolver := newStubIPResolver(func(_ context.Context, host string, _ int) ([]net.IPAddr, error) {
			switch host {
			case "edge.example.com":
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			case "internal-hop.example.com":
				return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
			default:
				return nil, fmt.Errorf("unexpected host %q", host)
			}
		})
		var dialed []string
		_, err := fetchWithOptions(context.Background(), "http://edge.example.com:"+port+"/start", nil, "", fetchOptions{
			resolver: resolver,
			dialRaw: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			},
		})
		if err == nil || !strings.Contains(err.Error(), "内网或本机") {
			t.Fatalf("expected SSRF rejection on private redirect domain, err=%v", err)
		}
		if len(dialed) != 1 || dialed[0] != "93.184.216.34:"+port {
			t.Fatalf("private redirect target must never be dialed; dialed=%v", dialed)
		}
		if resolver.CallCount("edge.example.com") != 1 || resolver.CallCount("internal-hop.example.com") != 1 {
			t.Fatalf("expected exactly 1 DNS lookup per hop, got edge=%d hop=%d",
				resolver.CallCount("edge.example.com"), resolver.CallCount("internal-hop.example.com"))
		}
	})
}

func TestFetchDNSRebindingTOCTOUAndMixedRecordRejection(t *testing.T) {
	ssLine := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@node.example.com:8388#Node1"

	t.Run("single DNS resolution per hop prevents rebinding TOCTOU", func(t *testing.T) {
		var port string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hop1" {
				http.Redirect(w, r, "http://rebind-hop2.example.com:"+port+"/final", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(ssLine))
		}))
		defer srv.Close()

		_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())
		// First call for each host returns a verified public IP; any second call
		// simulates a DNS rebinding attack returning 127.0.0.1.
		resolver := newStubIPResolver(func(_ context.Context, host string, callNum int) ([]net.IPAddr, error) {
			if callNum > 1 {
				return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
			}
			switch host {
			case "rebind-hop1.example.com":
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			case "rebind-hop2.example.com":
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.35")}}, nil
			default:
				return nil, fmt.Errorf("unexpected host %q", host)
			}
		})

		var dialed []string
		res, err := fetchWithOptions(context.Background(), "http://rebind-hop1.example.com:"+port+"/hop1", nil, "", fetchOptions{
			resolver: resolver,
			dialRaw: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			},
		})
		if err != nil {
			t.Fatalf("fetchWithOptions failed: %v", err)
		}
		if len(res.Parsed.Tunnels) != 1 {
			t.Fatalf("expected 1 tunnel, got %d", len(res.Parsed.Tunnels))
		}
		if resolver.CallCount("rebind-hop1.example.com") != 1 {
			t.Fatalf("hop1 DNS lookup count = %d, want 1", resolver.CallCount("rebind-hop1.example.com"))
		}
		if resolver.CallCount("rebind-hop2.example.com") != 1 {
			t.Fatalf("hop2 DNS lookup count = %d, want 1", resolver.CallCount("rebind-hop2.example.com"))
		}
		wantDialed := []string{"93.184.216.34:" + port, "93.184.216.35:" + port}
		if len(dialed) != len(wantDialed) || dialed[0] != wantDialed[0] || dialed[1] != wantDialed[1] {
			t.Fatalf("dialed = %v, want %v (must dial verified public IP literals directly)", dialed, wantDialed)
		}
	})

	t.Run("mixed public and private DNS records rejected completely", func(t *testing.T) {
		mixedSets := [][]net.IPAddr{
			{{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("127.0.0.1")}},
			{{IP: net.ParseIP("1.1.1.1")}, {IP: net.ParseIP("169.254.169.254")}},
			{{IP: net.ParseIP("8.8.8.8")}, {IP: net.ParseIP("100.64.0.1")}},
			{{IP: net.ParseIP("2606:4700:4700::1111")}, {IP: net.ParseIP("::ffff:127.0.0.1")}},
		}
		for _, addrs := range mixedSets {
			var dialCount atomic.Int32
			resolver := newStubIPResolver(func(_ context.Context, _ string, _ int) ([]net.IPAddr, error) {
				return addrs, nil
			})
			_, err := fetchWithOptions(context.Background(), "http://dual.example.com/sub", nil, "", fetchOptions{
				resolver: resolver,
				dialRaw: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dialCount.Add(1)
					return nil, net.ErrClosed
				},
			})
			if err == nil || !strings.Contains(err.Error(), "内网或本机") {
				t.Fatalf("mixed DNS %v should be rejected, err=%v", addrs, err)
			}
			if dialCount.Load() != 0 {
				t.Fatalf("mixed DNS %v must not attempt any outbound dial, got %d", addrs, dialCount.Load())
			}
			if resolver.CallCount("dual.example.com") != 1 {
				t.Fatalf("mixed DNS lookup count = %d, want 1", resolver.CallCount("dual.example.com"))
			}
		}
	})
}

func TestFetchPublicHTTPSPreservesTLSServerNameAndCertVerification(t *testing.T) {
	const wantHost = "sub.example.com"
	ssLine := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@hk.example.com:8388#HK-HTTPS"

	var observedSNI string
	srv, pool := mustSelfSignedTLSServer(t, wantHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			observedSNI = r.TLS.ServerName
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(ssLine))
	}))
	defer srv.Close()

	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	resolver := newStubIPResolver(func(_ context.Context, host string, _ int) ([]net.IPAddr, error) {
		if host != wantHost {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	})

	var dialedAddr string
	res, err := fetchWithOptions(context.Background(), "https://"+wantHost+":"+port+"/sub", nil, "", fetchOptions{
		resolver: resolver,
		tlsConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
		dialRaw: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedAddr = addr
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("HTTPS fetchWithOptions failed: %v", err)
	}
	if dialedAddr != "93.184.216.34:"+port {
		t.Fatalf("dialedAddr = %q, want %q", dialedAddr, "93.184.216.34:"+port)
	}
	if observedSNI != wantHost {
		t.Fatalf("TLS ServerName (SNI) = %q, want %q", observedSNI, wantHost)
	}
	if resolver.CallCount(wantHost) != 1 {
		t.Fatalf("DNS lookup count = %d, want 1", resolver.CallCount(wantHost))
	}
	if len(res.Parsed.Tunnels) != 1 || res.Parsed.Tunnels[0].Name != "HK-HTTPS" {
		t.Fatalf("unexpected parsed tunnels: %+v", res.Parsed.Tunnels)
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

// Regression: Fetch must keep rejecting loopback/private targets by default and
// only serve them under the explicit FLOWGATE_SUBSCRIPTION_ALLOW_PRIVATE opt-in
// (the Swift end-to-end suite spawns flowgated with it set for local fixtures).
func TestFetchPrivateTargetRequiresExplicitEnvOptIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="Loopback.yaml"`)
		_, _ = w.Write([]byte(`
proxies:
  - name: "loopback ss"
    type: ss
    server: 127.0.0.1
    port: 18388
    cipher: aes-256-gcm
    password: "secret"
`))
	}))
	defer srv.Close() // http://127.0.0.1:<port>

	if _, err := Fetch(context.Background(), srv.URL, nil, ""); err == nil ||
		!strings.Contains(err.Error(), "内网或本机") {
		t.Fatalf("expected SSRF rejection without opt-in, got %v", err)
	}

	t.Setenv(allowPrivateTargetsEnv, "1")
	res, err := Fetch(context.Background(), srv.URL, nil, "")
	if err != nil {
		t.Fatalf("Fetch with opt-in: %v", err)
	}
	if res.Parsed == nil || len(res.Parsed.Tunnels) != 1 || res.Parsed.Tunnels[0].Name != "loopback ss" {
		t.Fatalf("unexpected parse result: %+v", res.Parsed)
	}
}
