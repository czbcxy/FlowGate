// Package subscription implements FlowGate's clean-room subscription fetcher,
// multi-format node parser (Base64 URI lists, plain URI lines, YAML proxies),
// subscription-userinfo header parser, and local proxy port prober.
package subscription

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"mime"
	"net"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"flowgate.local/core/internal/config"
)

const (
	FormatYAML      = "yaml"
	FormatBase64URI = "base64_uri"
	FormatURIList   = "uri_list"
)

// ParseResult contains all supported tunnels and explicitly labeled unsupported nodes
// discovered from a subscription payload.
type ParseResult struct {
	Format           string                   `json:"format"`
	Tunnels          []config.Tunnel          `json:"tunnels"`
	UnsupportedNodes []config.UnsupportedNode `json:"unsupported_nodes,omitempty"`
}

// UserInfo represents parsed quota and expiry metadata from the HTTP `subscription-userinfo` header.
type UserInfo struct {
	HasInfo       bool   `json:"has_info"`
	UploadBytes   uint64 `json:"upload_bytes"`
	DownloadBytes uint64 `json:"download_bytes"`
	UsedBytes     uint64 `json:"used_bytes"`
	TotalBytes    uint64 `json:"total_bytes"`
	ExpireUnix    int64  `json:"expire_unix"`
}

// ParseContent auto-detects and parses YAML (`proxies:`), plain URI lists, or Base64-encoded URI lists.
func ParseContent(raw []byte) (*ParseResult, error) {
	cleaned := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	text := strings.TrimSpace(string(cleaned))
	if text == "" {
		return nil, errors.New("订阅内容为空")
	}

	// 1. Detect YAML subscription document with `proxies:` section.
	if res, ok, err := tryParseYAML(cleaned); ok {
		return res, err
	}

	// 2. Detect plain URI lines vs Base64-encoded URI payload.
	format := FormatURIList
	uriText := text
	if !containsAnyURIScheme(text) {
		decoded, ok := decodeFlexibleBase64(text)
		if !ok {
			return nil, errors.New("无法识别订阅格式：既不是包含 proxies 字段的 YAML，也不是有效的 Base64/URI 节点列表")
		}
		uriText = strings.TrimSpace(string(decoded))
		// Some providers Base64-encode a YAML document; handle that seamlessly too.
		if res, ok, err := tryParseYAML(decoded); ok {
			return res, err
		}
		format = FormatBase64URI
	}

	res := &ParseResult{Format: format}
	lines := strings.Split(strings.ReplaceAll(uriText, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if !strings.Contains(line, "://") {
			continue
		}
		t, unsup, err := parseURI(line)
		if err != nil {
			// Record malformed known URI as unsupported rather than crashing the whole import.
			scheme := strings.ToLower(strings.SplitN(line, "://", 2)[0])
			res.UnsupportedNodes = append(res.UnsupportedNodes, config.UnsupportedNode{
				Name:              extractFragmentOrFallback(line, scheme),
				Protocol:          scheme,
				UnsupportedReason: fmt.Sprintf("节点解析失败：%v", err),
			})
			continue
		}
		if unsup != nil {
			res.UnsupportedNodes = append(res.UnsupportedNodes, *unsup)
			continue
		}
		if t != nil {
			res.Tunnels = append(res.Tunnels, *t)
		}
	}

	if len(res.Tunnels) == 0 && len(res.UnsupportedNodes) == 0 {
		return nil, errors.New("订阅内容中未找到任何可解析的代理节点")
	}
	return res, nil
}

// ParseUserInfoHeader parses `subscription-userinfo` headers of the form:
// `upload=1073741824; download=48425756262; total=322122547200; expire=1798761600`
func ParseUserInfoHeader(header string) UserInfo {
	var info UserInfo
	header = strings.TrimSpace(header)
	if header == "" {
		return info
	}
	parts := strings.Split(header, ";")
	for _, part := range parts {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		switch k {
		case "upload":
			if n, ok := parseUintFlexible(v); ok {
				info.UploadBytes = n
				info.HasInfo = true
			}
		case "download":
			if n, ok := parseUintFlexible(v); ok {
				info.DownloadBytes = n
				info.HasInfo = true
			}
		case "total":
			if n, ok := parseUintFlexible(v); ok {
				info.TotalBytes = n
				info.HasInfo = true
			}
		case "expire":
			if n, ok := parseIntFlexible(v); ok {
				info.ExpireUnix = n
				info.HasInfo = true
			}
		}
	}
	info.UsedBytes = info.UploadBytes + info.DownloadBytes
	if info.UsedBytes < info.UploadBytes { // uint64 overflow — saturate rather than wrap
		info.UsedBytes = math.MaxUint64
	}
	return info
}

// ParseUpdateIntervalHeader parses `profile-update-interval` (hours).
func ParseUpdateIntervalHeader(header string) int {
	n, err := strconv.Atoi(strings.TrimSpace(header))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// ParseContentDispositionName extracts a human-readable profile name from `content-disposition`.
func ParseContentDispositionName(header string) string {
	header = strings.TrimSpace(header)
	if header == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(header)
	if err == nil {
		if fn := strings.TrimSpace(params["filename"]); fn != "" {
			return cleanProfileFilename(fn)
		}
	}
	// Fallback manual extraction for non-standard `filename*=UTF-8''...` headers.
	lower := strings.ToLower(header)
	if idx := strings.Index(lower, "filename*="); idx >= 0 {
		val := strings.TrimSpace(header[idx+len("filename*="):])
		if semi := strings.Index(val, ";"); semi >= 0 {
			val = val[:semi]
		}
		val = strings.Trim(val, `"'`)
		if cut := strings.Index(val, "''"); cut >= 0 {
			val = val[cut+2:]
		}
		if decoded, err := url.QueryUnescape(val); err == nil && decoded != "" {
			return cleanProfileFilename(decoded)
		}
	}
	if idx := strings.Index(lower, "filename="); idx >= 0 {
		val := strings.TrimSpace(header[idx+len("filename="):])
		if semi := strings.Index(val, ";"); semi >= 0 {
			val = val[:semi]
		}
		val = strings.Trim(val, `"'`)
		if decoded, err := url.QueryUnescape(val); err == nil && decoded != "" {
			return cleanProfileFilename(decoded)
		}
	}
	return ""
}

func cleanProfileFilename(name string) string {
	name = strings.TrimSpace(name)
	for _, ext := range []string{".yaml", ".yml", ".txt", ".conf", ".json"} {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			name = name[:len(name)-len(ext)]
		}
	}
	return strings.TrimSpace(name)
}

func parseUintFlexible(s string) (uint64, bool) {
	if u, err := strconv.ParseUint(s, 10, 64); err == nil {
		return u, true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f >= 0 {
		return uint64(f), true
	}
	return 0, false
}

func parseIntFlexible(s string) (int64, bool) {
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, true
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int64(f), true
	}
	return 0, false
}

func containsAnyURIScheme(text string) bool {
	known := []string{
		"ss://", "trojan://", "vless://", "vmess://",
		"socks://", "socks5://", "http://", "https://",
		"hysteria2://", "hy2://", "tuic://", "ssr://", "wireguard://",
	}
	lower := strings.ToLower(text)
	for _, k := range known {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

func decodeFlexibleBase64(s string) ([]byte, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if compact == "" {
		return nil, false
	}
	encodings := []*base64.Encoding{
		base64.RawStdEncoding,
		base64.StdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	}
	for _, enc := range encodings {
		if out, err := enc.DecodeString(compact); err == nil && len(out) > 0 {
			return out, true
		}
	}
	return nil, false
}

// MARK: - YAML Parser

type yamlSubscriptionDoc struct {
	Proxies []map[string]any `yaml:"proxies"`
}

func tryParseYAML(raw []byte) (*ParseResult, bool, error) {
	if !bytes.Contains(raw, []byte("proxies:")) {
		return nil, false, nil
	}
	var doc yamlSubscriptionDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, false, nil
	}
	if len(doc.Proxies) == 0 {
		return nil, false, nil
	}

	res := &ParseResult{Format: FormatYAML}
	for idx, entry := range doc.Proxies {
		t, unsup := parseYAMLProxy(entry, idx+1)
		if unsup != nil {
			res.UnsupportedNodes = append(res.UnsupportedNodes, *unsup)
			continue
		}
		if t != nil {
			res.Tunnels = append(res.Tunnels, *t)
		}
	}
	return res, true, nil
}

func parseYAMLProxy(m map[string]any, index int) (*config.Tunnel, *config.UnsupportedNode) {
	pType := strings.ToLower(strings.TrimSpace(yamlStr(m, "type")))
	name := strings.TrimSpace(yamlStr(m, "name"))
	server := strings.TrimSpace(yamlStr(m, "server"))
	port := yamlInt(m, "port")
	if name == "" {
		if server != "" && port > 0 {
			name = fmt.Sprintf("%s-%s:%d", pType, server, port)
		} else {
			name = fmt.Sprintf("Node %d", index)
		}
	}
	if pType == "" {
		return nil, &config.UnsupportedNode{
			Name:              name,
			Protocol:          "unknown",
			UnsupportedReason: "缺少代理协议 type 字段",
		}
	}
	if server == "" || port <= 0 || port > 65535 {
		return nil, &config.UnsupportedNode{
			Name:              name,
			Protocol:          pType,
			UnsupportedReason: fmt.Sprintf("服务器地址或端口无效（server=%q, port=%d）", server, port),
		}
	}
	addr := net.JoinHostPort(server, strconv.Itoa(port))
	udpEnabled := yamlBool(m, "udp", false)

	switch pType {
	case "ss", "shadowsocks":
		rawCipher := yamlStr(m, "cipher")
		normCipher, ok := config.NormalizeShadowsocksCipher(rawCipher)
		if !ok {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "shadowsocks",
				UnsupportedReason: fmt.Sprintf("不支持的 Shadowsocks 加密方式 %q（支持 aes-128-gcm / aes-256-gcm / chacha20-poly1305）", rawCipher),
			}
		}
		password := yamlStr(m, "password")
		if password == "" {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "shadowsocks",
				UnsupportedReason: "Shadowsocks 节点缺少 password",
			}
		}
		if plugin := strings.TrimSpace(yamlStr(m, "plugin")); plugin != "" {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "shadowsocks",
				UnsupportedReason: fmt.Sprintf("Shadowsocks SIP003 插件 %q 暂未内置支持", plugin),
			}
		}
		return &config.Tunnel{
			Name:           name,
			Type:           config.TunnelTypeShadowsocks,
			Address:        addr,
			Password:       password,
			Cipher:         normCipher,
			UDPEnabled:     udpEnabled,
			QUICFastReject: !udpEnabled,
			DialTimeoutMS:  5000,
		}, nil

	case "trojan":
		password := yamlStr(m, "password")
		if password == "" {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "trojan",
				UnsupportedReason: "Trojan 节点缺少 password",
			}
		}
		tr, unsupReason := parseYAMLTransport(m)
		if unsupReason != "" {
			return nil, &config.UnsupportedNode{Name: name, Protocol: "trojan", UnsupportedReason: unsupReason}
		}
		sni := firstNonEmpty(yamlStr(m, "sni"), yamlStr(m, "servername"), server)
		return &config.Tunnel{
			Name:     name,
			Type:     config.TunnelTypeTrojan,
			Address:  addr,
			Password: password,
			TLS: config.TLSConfig{
				Enabled:            true,
				ServerName:         sni,
				InsecureSkipVerify: yamlBool(m, "skip-cert-verify", false),
				ALPN:               yamlStrSlice(m, "alpn"),
			},
			Transport:      tr,
			UDPEnabled:     udpEnabled,
			QUICFastReject: !udpEnabled,
			DialTimeoutMS:  5000,
		}, nil

	case "vless":
		uuid := strings.TrimSpace(yamlStr(m, "uuid"))
		if _, err := config.ParseUUID(uuid); err != nil {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "vless",
				UnsupportedReason: fmt.Sprintf("VLESS UUID 无效：%v", err),
			}
		}
		if _, hasReality := m["reality-opts"]; hasReality {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "vless",
				UnsupportedReason: "VLESS Reality 传输暂未内置直连支持（可使用本地代理端口桥接）",
			}
		}
		tr, unsupReason := parseYAMLTransport(m)
		if unsupReason != "" {
			return nil, &config.UnsupportedNode{Name: name, Protocol: "vless", UnsupportedReason: unsupReason}
		}
		tlsEnabled := yamlBool(m, "tls", false)
		sni := firstNonEmpty(yamlStr(m, "servername"), yamlStr(m, "sni"))
		if tlsEnabled && sni == "" {
			sni = server
		}
		return &config.Tunnel{
			Name:    name,
			Type:    config.TunnelTypeVLESS,
			Address: addr,
			UUID:    uuid,
			Flow:    yamlStr(m, "flow"),
			TLS: config.TLSConfig{
				Enabled:            tlsEnabled,
				ServerName:         sni,
				InsecureSkipVerify: yamlBool(m, "skip-cert-verify", false),
				ALPN:               yamlStrSlice(m, "alpn"),
			},
			Transport:      tr,
			UDPEnabled:     udpEnabled,
			QUICFastReject: !udpEnabled,
			DialTimeoutMS:  5000,
		}, nil

	case "vmess":
		uuid := strings.TrimSpace(yamlStr(m, "uuid"))
		if _, err := config.ParseUUID(uuid); err != nil {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "vmess",
				UnsupportedReason: fmt.Sprintf("VMess UUID 无效：%v", err),
			}
		}
		rawCipher := yamlStr(m, "cipher")
		normCipher, ok := config.NormalizeVMessCipher(rawCipher)
		if !ok {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "vmess",
				UnsupportedReason: fmt.Sprintf("不支持的 VMess 加密方式 %q", rawCipher),
			}
		}
		tr, unsupReason := parseYAMLTransport(m)
		if unsupReason != "" {
			return nil, &config.UnsupportedNode{Name: name, Protocol: "vmess", UnsupportedReason: unsupReason}
		}
		tlsEnabled := yamlBool(m, "tls", false)
		sni := firstNonEmpty(yamlStr(m, "servername"), yamlStr(m, "sni"))
		if tlsEnabled && sni == "" {
			sni = server
		}
		return &config.Tunnel{
			Name:    name,
			Type:    config.TunnelTypeVMess,
			Address: addr,
			UUID:    uuid,
			AlterID: yamlInt(m, "alterId"),
			Cipher:  normCipher,
			TLS: config.TLSConfig{
				Enabled:            tlsEnabled,
				ServerName:         sni,
				InsecureSkipVerify: yamlBool(m, "skip-cert-verify", false),
				ALPN:               yamlStrSlice(m, "alpn"),
			},
			Transport:      tr,
			UDPEnabled:     false,
			QUICFastReject: true,
			DialTimeoutMS:  5000,
		}, nil

	case "socks5":
		return &config.Tunnel{
			Name:           name,
			Type:           config.TunnelTypeSOCKS5,
			Address:        addr,
			Username:       yamlStr(m, "username"),
			Password:       yamlStr(m, "password"),
			UDPEnabled:     udpEnabled,
			QUICFastReject: !udpEnabled,
			DialTimeoutMS:  5000,
		}, nil

	case "http", "https":
		tlsEnabled := pType == "https" || yamlBool(m, "tls", false)
		tt := config.TunnelTypeHTTP
		if tlsEnabled {
			tt = config.TunnelTypeHTTPS
		}
		return &config.Tunnel{
			Name:     name,
			Type:     tt,
			Address:  addr,
			Username: yamlStr(m, "username"),
			Password: yamlStr(m, "password"),
			TLS: config.TLSConfig{
				Enabled:            tlsEnabled,
				ServerName:         firstNonEmpty(yamlStr(m, "sni"), yamlStr(m, "servername")),
				InsecureSkipVerify: yamlBool(m, "skip-cert-verify", false),
			},
			UDPEnabled:     false,
			QUICFastReject: true,
			DialTimeoutMS:  5000,
		}, nil

	default:
		return nil, &config.UnsupportedNode{
			Name:              name,
			Protocol:          pType,
			UnsupportedReason: fmt.Sprintf("协议 %s 暂未内置直连支持（可使用本地代理端口桥接）", pType),
		}
	}
}

func parseYAMLTransport(m map[string]any) (*config.TransportConfig, string) {
	network := strings.ToLower(strings.TrimSpace(yamlStr(m, "network")))
	if network == "" || network == "tcp" {
		return nil, ""
	}
	if network == "ws" {
		tr := &config.TransportConfig{Type: config.TransportWS, Path: "/"}
		if wsRaw, ok := m["ws-opts"]; ok {
			if wsMap, ok := wsRaw.(map[string]any); ok {
				if p := strings.TrimSpace(yamlStr(wsMap, "path")); p != "" {
					tr.Path = p
				}
				if hRaw, ok := wsMap["headers"]; ok {
					if hMap, ok := hRaw.(map[string]any); ok {
						tr.Headers = make(map[string]string, len(hMap))
						for k, v := range hMap {
							sv := fmt.Sprint(v)
							tr.Headers[k] = sv
							if strings.EqualFold(k, "Host") {
								tr.Host = sv
							}
						}
					}
				}
			}
		}
		return tr, ""
	}
	return nil, fmt.Sprintf("传输层 %q 暂未内置直连支持（当前支持 tcp / ws）", network)
}

func yamlStr(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case int, int64, uint64, float64, bool:
		return fmt.Sprint(x)
	default:
		return ""
	}
}

func yamlInt(m map[string]any, key string) int {
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case uint64:
		return int(x)
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func yamlBool(m map[string]any, key string, def bool) bool {
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(x))
		if err == nil {
			return b
		}
		return def
	case int:
		return x != 0
	default:
		return def
	}
}

func yamlStrSlice(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s := strings.TrimSpace(fmt.Sprint(item))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// MARK: - URI Parsers

func parseURI(raw string) (*config.Tunnel, *config.UnsupportedNode, error) {
	idx := strings.Index(raw, "://")
	if idx <= 0 {
		return nil, nil, errors.New("缺少协议头")
	}
	scheme := strings.ToLower(strings.TrimSpace(raw[:idx]))
	switch scheme {
	case "ss":
		return parseShadowsocksURI(raw)
	case "trojan":
		return parseTrojanURI(raw)
	case "vless":
		return parseVLESSURI(raw)
	case "vmess":
		return parseVMessURI(raw)
	case "socks", "socks5":
		return parseSOCKS5URI(raw)
	case "http", "https":
		return parseHTTPURI(raw, scheme == "https")
	default:
		return nil, &config.UnsupportedNode{
			Name:              extractFragmentOrFallback(raw, scheme),
			Protocol:          scheme,
			UnsupportedReason: fmt.Sprintf("协议 %s 暂未内置直连支持（可使用本地代理端口桥接）", scheme),
		}, nil
	}
}

func parseShadowsocksURI(raw string) (*config.Tunnel, *config.UnsupportedNode, error) {
	rest := strings.TrimPrefix(raw, "ss://")
	name := ""
	if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		frag := rest[hashIdx+1:]
		if dec, err := url.QueryUnescape(frag); err == nil {
			name = strings.TrimSpace(dec)
		} else {
			name = strings.TrimSpace(frag)
		}
		rest = rest[:hashIdx]
	}

	var plugin string
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		q, _ := url.ParseQuery(rest[qIdx+1:])
		plugin = strings.TrimSpace(q.Get("plugin"))
		rest = rest[:qIdx]
	}

	var userinfo, hostport string
	if atIdx := strings.LastIndexByte(rest, '@'); atIdx >= 0 {
		// SIP002: base64(method:password)@host:port or plain method:password@host:port
		rawUser := rest[:atIdx]
		hostport = rest[atIdx+1:]
		if strings.Contains(rawUser, ":") {
			// PathUnescape (not QueryUnescape): '+' must stay literal in passwords.
			if unesc, err := url.PathUnescape(rawUser); err == nil {
				userinfo = unesc
			} else {
				userinfo = rawUser
			}
		} else if dec, ok := decodeFlexibleBase64(rawUser); ok {
			userinfo = string(dec)
		} else {
			return nil, nil, errors.New("无法解码 Shadowsocks SIP002 凭据")
		}
	} else {
		// Legacy: base64(method:password@host:port)
		dec, ok := decodeFlexibleBase64(rest)
		if !ok {
			return nil, nil, errors.New("无法解码 Shadowsocks Base64 链接")
		}
		decStr := string(dec)
		atIdx := strings.LastIndexByte(decStr, '@')
		if atIdx < 0 {
			return nil, nil, errors.New("Shadowsocks 链接缺少 @host:port")
		}
		userinfo = decStr[:atIdx]
		hostport = decStr[atIdx+1:]
	}

	colonIdx := strings.IndexByte(userinfo, ':')
	if colonIdx <= 0 {
		return nil, nil, errors.New("Shadowsocks 凭据格式应为 method:password")
	}
	rawCipher := strings.TrimSpace(userinfo[:colonIdx])
	password := userinfo[colonIdx+1:]

	host, port, err := splitValidateHostPort(hostport)
	if err != nil {
		return nil, nil, err
	}
	addr := net.JoinHostPort(host, port)
	if name == "" {
		name = "SS " + addr
	}
	if plugin != "" {
		return nil, &config.UnsupportedNode{
			Name:              name,
			Protocol:          "shadowsocks",
			UnsupportedReason: fmt.Sprintf("Shadowsocks SIP003 插件 %q 暂未内置支持", plugin),
		}, nil
	}
	normCipher, ok := config.NormalizeShadowsocksCipher(rawCipher)
	if !ok {
		return nil, &config.UnsupportedNode{
			Name:              name,
			Protocol:          "shadowsocks",
			UnsupportedReason: fmt.Sprintf("不支持的 Shadowsocks 加密方式 %q（支持 aes-128-gcm / aes-256-gcm / chacha20-poly1305）", rawCipher),
		}, nil
	}

	return &config.Tunnel{
		Name:           name,
		Type:           config.TunnelTypeShadowsocks,
		Address:        addr,
		Password:       password,
		Cipher:         normCipher,
		UDPEnabled:     true,
		QUICFastReject: false,
		DialTimeoutMS:  5000,
	}, nil, nil
}

func parseTrojanURI(raw string) (*config.Tunnel, *config.UnsupportedNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	password := u.User.Username()
	if password == "" {
		return nil, nil, errors.New("Trojan 链接缺少密码")
	}
	host, port, err := splitHostPortOrDefault(u.Host, "443")
	if err != nil {
		return nil, nil, err
	}
	addr := net.JoinHostPort(host, port)
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = "Trojan " + addr
	}

	q := u.Query()
	tr, unsupReason := parseQueryTransport(q)
	if unsupReason != "" {
		return nil, &config.UnsupportedNode{Name: name, Protocol: "trojan", UnsupportedReason: unsupReason}, nil
	}
	sni := firstNonEmpty(q.Get("sni"), q.Get("peer"), host)
	skipVerify := parseBoolQuery(q, "allowInsecure", "skip-cert-verify", "insecure")
	var alpn []string
	if a := strings.TrimSpace(q.Get("alpn")); a != "" {
		for _, item := range strings.Split(a, ",") {
			if s := strings.TrimSpace(item); s != "" {
				alpn = append(alpn, s)
			}
		}
	}

	return &config.Tunnel{
		Name:     name,
		Type:     config.TunnelTypeTrojan,
		Address:  addr,
		Password: password,
		TLS: config.TLSConfig{
			Enabled:            true,
			ServerName:         sni,
			InsecureSkipVerify: skipVerify,
			ALPN:               alpn,
		},
		Transport:      tr,
		UDPEnabled:     true,
		QUICFastReject: false,
		DialTimeoutMS:  5000,
	}, nil, nil
}

func parseVLESSURI(raw string) (*config.Tunnel, *config.UnsupportedNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	uuid := strings.TrimSpace(u.User.Username())
	if _, err := config.ParseUUID(uuid); err != nil {
		return nil, nil, fmt.Errorf("VLESS UUID 无效：%w", err)
	}
	host, port, err := splitHostPortOrDefault(u.Host, "443")
	if err != nil {
		return nil, nil, err
	}
	addr := net.JoinHostPort(host, port)
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = "VLESS " + addr
	}

	q := u.Query()
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "reality" {
		return nil, &config.UnsupportedNode{
			Name:              name,
			Protocol:          "vless",
			UnsupportedReason: "VLESS Reality 传输暂未内置直连支持（可使用本地代理端口桥接）",
		}, nil
	}
	if sec != "" && sec != "none" && sec != "tls" {
		return nil, &config.UnsupportedNode{
			Name:              name,
			Protocol:          "vless",
			UnsupportedReason: fmt.Sprintf("不支持的 VLESS security=%q", sec),
		}, nil
	}

	tr, unsupReason := parseQueryTransport(q)
	if unsupReason != "" {
		return nil, &config.UnsupportedNode{Name: name, Protocol: "vless", UnsupportedReason: unsupReason}, nil
	}

	tlsEnabled := sec == "tls"
	sni := firstNonEmpty(q.Get("sni"), q.Get("peer"))
	if tlsEnabled && sni == "" {
		sni = host
	}
	skipVerify := parseBoolQuery(q, "allowInsecure", "skip-cert-verify", "insecure")

	return &config.Tunnel{
		Name:    name,
		Type:    config.TunnelTypeVLESS,
		Address: addr,
		UUID:    uuid,
		Flow:    strings.TrimSpace(q.Get("flow")),
		TLS: config.TLSConfig{
			Enabled:            tlsEnabled,
			ServerName:         sni,
			InsecureSkipVerify: skipVerify,
		},
		Transport:      tr,
		UDPEnabled:     true,
		QUICFastReject: false,
		DialTimeoutMS:  5000,
	}, nil, nil
}

type vmessJSONPayload struct {
	V    any    `json:"v"`
	PS   string `json:"ps"`
	Add  string `json:"add"`
	Port any    `json:"port"`
	ID   string `json:"id"`
	Aid  any    `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type"`
	Host string `json:"host"`
	Path string `json:"path"`
	TLS  string `json:"tls"`
	SNI  string `json:"sni"`
	Skip any    `json:"skip-cert-verify"`
}

func parseVMessURI(raw string) (*config.Tunnel, *config.UnsupportedNode, error) {
	body := strings.TrimSpace(strings.TrimPrefix(raw, "vmess://"))
	// vmess://<base64>#name: strip the fragment before base64-decoding.
	fragName := ""
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		if dec, err := url.QueryUnescape(body[idx+1:]); err == nil {
			fragName = strings.TrimSpace(dec)
		} else {
			fragName = strings.TrimSpace(body[idx+1:])
		}
		body = strings.TrimSpace(body[:idx])
	}
	if dec, ok := decodeFlexibleBase64(body); ok && bytes.HasPrefix(bytes.TrimSpace(dec), []byte("{")) {
		var vp vmessJSONPayload
		if err := json.Unmarshal(dec, &vp); err != nil {
			return nil, nil, fmt.Errorf("VMess JSON 解码失败：%w", err)
		}
		portNum := anyToInt(vp.Port)
		if strings.TrimSpace(vp.Add) == "" || portNum <= 0 || portNum > 65535 {
			return nil, nil, errors.New("VMess 节点缺少有效的服务器或端口")
		}
		addr := net.JoinHostPort(strings.TrimSpace(vp.Add), strconv.Itoa(portNum))
		name := strings.TrimSpace(vp.PS)
		if name == "" {
			name = fragName
		}
		if name == "" {
			name = "VMess " + addr
		}
		if _, err := config.ParseUUID(vp.ID); err != nil {
			return nil, nil, fmt.Errorf("VMess UUID 无效：%w", err)
		}
		normCipher, ok := config.NormalizeVMessCipher(vp.Scy)
		if !ok {
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "vmess",
				UnsupportedReason: fmt.Sprintf("不支持的 VMess 加密方式 %q", vp.Scy),
			}, nil
		}

		var tr *config.TransportConfig
		netType := strings.ToLower(strings.TrimSpace(vp.Net))
		switch netType {
		case "", "tcp":
		case "ws":
			p := strings.TrimSpace(vp.Path)
			if p == "" {
				p = "/"
			}
			tr = &config.TransportConfig{
				Type: config.TransportWS,
				Path: p,
				Host: strings.TrimSpace(vp.Host),
			}
		default:
			return nil, &config.UnsupportedNode{
				Name:              name,
				Protocol:          "vmess",
				UnsupportedReason: fmt.Sprintf("VMess 传输层 %q 暂未内置直连支持（当前支持 tcp / ws）", netType),
			}, nil
		}

		tlsEnabled := strings.EqualFold(strings.TrimSpace(vp.TLS), "tls")
		sni := firstNonEmpty(strings.TrimSpace(vp.SNI), strings.TrimSpace(vp.Host))
		if tlsEnabled && sni == "" {
			sni = strings.TrimSpace(vp.Add)
		}
		return &config.Tunnel{
			Name:    name,
			Type:    config.TunnelTypeVMess,
			Address: addr,
			UUID:    strings.TrimSpace(vp.ID),
			AlterID: anyToInt(vp.Aid),
			Cipher:  normCipher,
			TLS: config.TLSConfig{
				Enabled:            tlsEnabled,
				ServerName:         sni,
				InsecureSkipVerify: anyToBool(vp.Skip),
			},
			Transport:      tr,
			UDPEnabled:     false,
			QUICFastReject: true,
			DialTimeoutMS:  5000,
		}, nil, nil
	}

	// Fallback standard URI form: vmess://uuid@host:port?encryption=...&type=ws&security=tls#name
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	uuid := strings.TrimSpace(u.User.Username())
	if _, err := config.ParseUUID(uuid); err != nil {
		return nil, nil, fmt.Errorf("VMess UUID 无效：%w", err)
	}
	host, port, err := splitValidateHostPort(u.Host)
	if err != nil {
		return nil, nil, err
	}
	addr := net.JoinHostPort(host, port)
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = "VMess " + addr
	}
	q := u.Query()
	normCipher, ok := config.NormalizeVMessCipher(q.Get("encryption"))
	if !ok {
		return nil, &config.UnsupportedNode{
			Name:              name,
			Protocol:          "vmess",
			UnsupportedReason: fmt.Sprintf("不支持的 VMess 加密方式 %q", q.Get("encryption")),
		}, nil
	}
	tr, unsupReason := parseQueryTransport(q)
	if unsupReason != "" {
		return nil, &config.UnsupportedNode{Name: name, Protocol: "vmess", UnsupportedReason: unsupReason}, nil
	}
	tlsEnabled := strings.EqualFold(q.Get("security"), "tls") || parseBoolQuery(q, "tls")
	sni := firstNonEmpty(q.Get("sni"), q.Get("host"))
	if tlsEnabled && sni == "" {
		sni = host
	}
	return &config.Tunnel{
		Name:    name,
		Type:    config.TunnelTypeVMess,
		Address: addr,
		UUID:    uuid,
		Cipher:  normCipher,
		TLS: config.TLSConfig{
			Enabled:            tlsEnabled,
			ServerName:         sni,
			InsecureSkipVerify: parseBoolQuery(q, "allowInsecure", "skip-cert-verify"),
		},
		Transport:      tr,
		UDPEnabled:     false,
		QUICFastReject: true,
		DialTimeoutMS:  5000,
	}, nil, nil
}

func parseSOCKS5URI(raw string) (*config.Tunnel, *config.UnsupportedNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	host, port, err := splitValidateHostPort(u.Host)
	if err != nil {
		return nil, nil, err
	}
	addr := net.JoinHostPort(host, port)
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = "SOCKS5 " + addr
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
		// Some socks:// URIs Base64-encode "user:pass" as the username part.
		if pass == "" && user != "" && !strings.Contains(user, ":") {
			if dec, ok := decodeFlexibleBase64(user); ok && bytes.Contains(dec, []byte(":")) {
				parts := strings.SplitN(string(dec), ":", 2)
				user, pass = parts[0], parts[1]
			}
		}
	}
	return &config.Tunnel{
		Name:           name,
		Type:           config.TunnelTypeSOCKS5,
		Address:        addr,
		Username:       user,
		Password:       pass,
		UDPEnabled:     true,
		QUICFastReject: false,
		DialTimeoutMS:  5000,
	}, nil, nil
}

func parseHTTPURI(raw string, isHTTPS bool) (*config.Tunnel, *config.UnsupportedNode, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	host, port, err := splitValidateHostPort(u.Host)
	if err != nil {
		return nil, nil, err
	}
	addr := net.JoinHostPort(host, port)
	tt := config.TunnelTypeHTTP
	label := "HTTP"
	if isHTTPS {
		tt = config.TunnelTypeHTTPS
		label = "HTTPS"
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = label + " " + addr
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return &config.Tunnel{
		Name:     name,
		Type:     tt,
		Address:  addr,
		Username: user,
		Password: pass,
		TLS: config.TLSConfig{
			Enabled:    isHTTPS,
			ServerName: host,
		},
		UDPEnabled:     false,
		QUICFastReject: true,
		DialTimeoutMS:  5000,
	}, nil, nil
}

func parseQueryTransport(q url.Values) (*config.TransportConfig, string) {
	trType := strings.ToLower(strings.TrimSpace(firstNonEmpty(q.Get("type"), q.Get("net"))))
	if trType == "" || trType == "tcp" || trType == "raw" {
		return nil, ""
	}
	if trType == "ws" || trType == "websocket" {
		path := strings.TrimSpace(q.Get("path"))
		if path == "" {
			path = "/"
		}
		return &config.TransportConfig{
			Type: config.TransportWS,
			Path: path,
			Host: strings.TrimSpace(q.Get("host")),
		}, ""
	}
	return nil, fmt.Sprintf("传输层 %q 暂未内置直连支持（当前支持 tcp / ws）", trType)
}

// splitHostPortOrDefault validates host[:port] like splitValidateHostPort but
// supplies defaultPort when the port is missing (bare hostname, bracketed IPv6
// literal, or trailing colon).
func splitHostPortOrDefault(hostport, defaultPort string) (string, string, error) {
	hostport = strings.TrimSpace(hostport)
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]"))
		port = defaultPort
	}
	if port == "" {
		port = defaultPort
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("无效端口 %q", port)
	}
	if strings.TrimSpace(host) == "" {
		return "", "", errors.New("主机名为空")
	}
	return host, port, nil
}

func splitValidateHostPort(hostport string) (string, string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(hostport))
	if err != nil {
		return "", "", fmt.Errorf("无效的地址 %q：%w", hostport, err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("无效端口 %q", port)
	}
	if strings.TrimSpace(host) == "" {
		return "", "", errors.New("主机名为空")
	}
	return host, port, nil
}

func parseBoolQuery(q url.Values, keys ...string) bool {
	for _, k := range keys {
		v := strings.ToLower(strings.TrimSpace(q.Get(k)))
		if v == "1" || v == "true" || v == "yes" {
			return true
		}
	}
	return false
}

func extractFragmentOrFallback(raw, fallback string) string {
	if idx := strings.LastIndexByte(raw, '#'); idx >= 0 && idx+1 < len(raw) {
		if dec, err := url.QueryUnescape(raw[idx+1:]); err == nil && strings.TrimSpace(dec) != "" {
			return strings.TrimSpace(dec)
		}
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return fallback + " " + u.Host
	}
	return fallback
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func anyToInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func anyToBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, _ := strconv.ParseBool(strings.TrimSpace(x))
		return b
	case float64:
		return x != 0
	default:
		return false
	}
}
