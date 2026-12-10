package subscription

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultLocalProxyPorts enumerates common macOS local proxy ports probed by one-click discovery.
var DefaultLocalProxyPorts = []int{
	7890, 7897, 7891, 1080, 10808, 10809, 1087, 6152, 6153, 8889, 8080, 20170, 20171,
}

// LocalProxyCandidate describes an active local proxy listener detected on 127.0.0.1.
type LocalProxyCandidate struct {
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"` // "socks5" or "http"
	Mixed     bool   `json:"mixed,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Label     string `json:"label"`
}

// ProbeLocalProxies scans localhost ports concurrently (excluding FlowGate's own gateway port)
// and identifies active SOCKS5 / HTTP / mixed local proxy services ready for one-click import.
func ProbeLocalProxies(ctx context.Context, ports []int, excludePort int) []LocalProxyCandidate {
	if len(ports) == 0 {
		ports = DefaultLocalProxyPorts
	}
	seen := make(map[int]bool, len(ports))
	unique := make([]int, 0, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 || p == excludePort || seen[p] {
			continue
		}
		seen[p] = true
		unique = append(unique, p)
	}

	var (
		mu  sync.Mutex
		out = make([]LocalProxyCandidate, 0)
		wg  sync.WaitGroup
	)
	for _, port := range unique {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			if cand, ok := probeSingleLocalPort(ctx, p); ok {
				mu.Lock()
				out = append(out, cand)
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()

	sort.Slice(out, func(i, j int) bool {
		return out[i].Port < out[j].Port
	})
	return out
}

func probeSingleLocalPort(ctx context.Context, port int) (LocalProxyCandidate, bool) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	pctx, cancel := context.WithTimeout(ctx, 350*time.Millisecond)
	defer cancel()

	// Check SOCKS5 support first.
	start := time.Now()
	isSOCKS5, socksRTT := checkLocalSOCKS5(pctx, addr)
	isHTTP, httpRTT := checkLocalHTTPProxy(pctx, addr)

	if !isSOCKS5 && !isHTTP {
		return LocalProxyCandidate{}, false
	}

	cand := LocalProxyCandidate{
		Address: addr,
		Port:    port,
	}
	switch {
	case isSOCKS5 && isHTTP:
		cand.Protocol = "socks5"
		cand.Mixed = true
		cand.LatencyMS = socksRTT.Milliseconds()
		cand.Label = fmt.Sprintf("本地混合代理 (SOCKS5 + HTTP) · :%d", port)
	case isSOCKS5:
		cand.Protocol = "socks5"
		cand.LatencyMS = socksRTT.Milliseconds()
		cand.Label = fmt.Sprintf("本地 SOCKS5 代理 · :%d", port)
	default:
		cand.Protocol = "http"
		cand.LatencyMS = httpRTT.Milliseconds()
		cand.Label = fmt.Sprintf("本地 HTTP 代理 · :%d", port)
	}
	if cand.LatencyMS < 0 {
		cand.LatencyMS = time.Since(start).Milliseconds()
	}
	return cand, true
}

func checkLocalSOCKS5(ctx context.Context, addr string) (bool, time.Duration) {
	start := time.Now()
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return false, 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))

	// RFC 1928 greeting: VER=5, NMETHODS=2, METHODS=[NO_AUTH(0), USERPASS(2)]
	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		return false, 0
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return false, 0
	}
	if resp[0] == 0x05 && (resp[1] == 0x00 || resp[1] == 0x02) {
		return true, time.Since(start)
	}
	return false, 0
}

func checkLocalHTTPProxy(ctx context.Context, addr string) (bool, time.Duration) {
	start := time.Now()
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return false, 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))

	// Send an OPTIONS/HEAD HTTP proxy probe; any HTTP proxy replies with an HTTP/1.x status line.
	_, err = conn.Write([]byte("OPTIONS http://probe.invalid/ HTTP/1.1\r\nHost: probe.invalid\r\nConnection: close\r\n\r\n"))
	if err != nil {
		return false, 0
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return false, 0
	}
	if strings.HasPrefix(line, "HTTP/1.") || strings.HasPrefix(line, "HTTP/2") {
		return true, time.Since(start)
	}
	return false, 0
}
