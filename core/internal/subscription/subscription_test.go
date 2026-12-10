package subscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
