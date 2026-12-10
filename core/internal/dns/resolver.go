// Clean-room DNS interceptor & splitter implementing:
//   - RFC 1035 Section 4.2.2 (TCP DNS 2-byte length-prefixed framing)
//   - RFC 8484 (DNS Queries over HTTPS / DoH, application/dns-message)
//   - RFC 2544 Fake-IP synthetic A record generation with local-domain bypass
package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/platform"
)

// TCPDialFunc dials a TCP address (either directly or through a FlowGate exit tunnel).
type TCPDialFunc func(ctx context.Context, addr string) (net.Conn, error)

// Router intercepts DNS queries, bypassing local/private domains over the physical
// uplink while serving external domains via Fake-IP or DNS-over-Proxy (TCP/DoH).
type Router struct {
	mu           sync.RWMutex
	cfg          config.DNSConfig
	pool         *FakeIPPool
	binder       platform.SocketBinder
	proxyDial    TCPDialFunc
	bypassExact  map[string]bool
	bypassSuffix []string
}

// NewRouter constructs a DNS Router from cfg.
func NewRouter(cfg config.DNSConfig, binder platform.SocketBinder, proxyDial TCPDialFunc) (*Router, error) {
	var pool *FakeIPPool
	if cfg.FakeIP.Enabled {
		var err error
		pool, err = NewFakeIPPool(cfg.FakeIP.CIDR, cfg.FakeIP.PoolSize)
		if err != nil {
			return nil, err
		}
	}
	r := &Router{
		cfg:       cfg,
		pool:      pool,
		binder:    binder,
		proxyDial: proxyDial,
	}
	r.compileBypass(cfg.FakeIP.BypassDomains)
	return r, nil
}

// Pool returns the underlying FakeIPPool (may be nil if Fake-IP is disabled).
func (r *Router) Pool() *FakeIPPool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.pool
}

// SetProxyDialer updates the dialer used for DNS-over-Proxy queries.
func (r *Router) SetProxyDialer(fn TCPDialFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.proxyDial = fn
}

func (r *Router) compileBypass(patterns []string) {
	exact := map[string]bool{"localhost": true}
	var suffix []string
	for _, raw := range patterns {
		p := normalizeDomain(raw)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix = append(suffix, strings.TrimPrefix(p, "*."))
		} else {
			exact[p] = true
		}
	}
	r.bypassExact = exact
	r.bypassSuffix = suffix
}

// IsLocalBypass reports whether domain should bypass Fake-IP and resolve directly.
func (r *Router) IsLocalBypass(domain string) bool {
	d := normalizeDomain(domain)
	if d == "" {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.bypassExact[d] {
		return true
	}
	for _, sfx := range r.bypassSuffix {
		if d == sfx || strings.HasSuffix(d, "."+sfx) {
			return true
		}
	}
	return false
}

// HandleQuery processes a raw DNS wire-format query and returns a wire-format response.
func (r *Router) HandleQuery(ctx context.Context, rawQuery []byte) ([]byte, error) {
	var req mdns.Msg
	if err := req.Unpack(rawQuery); err != nil {
		return nil, fmt.Errorf("dns: unpack query: %w", err)
	}
	resp, err := r.HandleMsg(ctx, &req)
	if err != nil {
		return nil, err
	}
	return resp.Pack()
}

// HandleMsg processes a parsed DNS message and returns the response message.
func (r *Router) HandleMsg(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	if len(req.Question) == 0 {
		resp := new(mdns.Msg)
		resp.SetRcode(req, mdns.RcodeFormatError)
		return resp, nil
	}

	q := req.Question[0]
	domain := normalizeDomain(q.Name)

	// 1. Local/internal domains always resolve directly over the physical interface.
	if r.IsLocalBypass(domain) {
		return r.exchangeDirect(ctx, req)
	}

	r.mu.RLock()
	fakeEnabled := r.cfg.FakeIP.Enabled && r.pool != nil
	ttl := uint32(r.cfg.FakeIP.TTLSeconds)
	if ttl == 0 {
		ttl = 60
	}
	pool := r.pool
	r.mu.RUnlock()

	// 2. External domains with Fake-IP enabled: return synthetic RFC 2544 A record.
	if fakeEnabled {
		switch q.Qtype {
		case mdns.TypeA:
			fakeIP := pool.Allocate(domain)
			resp := new(mdns.Msg)
			resp.SetReply(req)
			resp.RecursionAvailable = true
			a4 := fakeIP.As4()
			resp.Answer = []mdns.RR{
				&mdns.A{
					Hdr: mdns.RR_Header{
						Name:   q.Name,
						Rrtype: mdns.TypeA,
						Class:  mdns.ClassINET,
						Ttl:    ttl,
					},
					A: net.IPv4(a4[0], a4[1], a4[2], a4[3]),
				},
			}
			return resp, nil
		case mdns.TypeAAAA:
			// Return empty NOERROR (NODATA) so clients connect using the Fake-IPv4 mapping.
			resp := new(mdns.Msg)
			resp.SetReply(req)
			resp.RecursionAvailable = true
			return resp, nil
		}
	}

	// 3. Otherwise resolve via DNS-over-Proxy (RFC 1035 TCP DNS or RFC 8484 DoH).
	return r.ExchangeProxy(ctx, req)
}

func (r *Router) exchangeDirect(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	r.mu.RLock()
	upstreams := append([]string(nil), r.cfg.UpstreamDirect...)
	binder := r.binder
	r.mu.RUnlock()

	if len(upstreams) == 0 {
		upstreams = []string{"223.5.5.5:53"}
	}

	rawReq, err := req.Pack()
	if err != nil {
		return nil, err
	}

	var lastErr error
	for _, server := range upstreams {
		d := &net.Dialer{Timeout: 3 * time.Second}
		if binder != nil {
			d.Control = binder.BindControl
		}
		conn, err := d.DialContext(ctx, "udp", server)
		if err != nil {
			lastErr = err
			continue
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		} else {
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		}
		if _, err := conn.Write(rawReq); err != nil {
			_ = conn.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		resp := new(mdns.Msg)
		if err := resp.Unpack(buf[:n]); err != nil {
			lastErr = err
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("dns: no direct upstream available")
	}
	return nil, lastErr
}

// ExchangeProxy sends a DNS message through the configured proxy DNS upstream
// using either RFC 1035 TCP DNS or RFC 8484 DoH.
func (r *Router) ExchangeProxy(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	r.mu.RLock()
	proxyCfg := r.cfg.UpstreamProxy
	dialFn := r.proxyDial
	binder := r.binder
	r.mu.RUnlock()

	if dialFn == nil {
		dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 5 * time.Second}
			if binder != nil {
				d.Control = binder.BindControl
			}
			return d.DialContext(ctx, "tcp", addr)
		}
	}

	switch proxyCfg.Mode {
	case config.DNSModeDoH:
		return ExchangeDoH(ctx, proxyCfg.Server, req, dialFn)
	default:
		return ExchangeTCP(ctx, proxyCfg.Server, req, dialFn)
	}
}

// ExchangeTCP sends a DNS query over TCP with 2-byte big-endian length framing (RFC 1035 Section 4.2.2).
func ExchangeTCP(ctx context.Context, server string, req *mdns.Msg, dialFn TCPDialFunc) (*mdns.Msg, error) {
	rawReq, err := req.Pack()
	if err != nil {
		return nil, fmt.Errorf("dns tcp pack: %w", err)
	}
	conn, err := dialFn(ctx, server)
	if err != nil {
		return nil, fmt.Errorf("dns tcp dial %s: %w", server, err)
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	frame := make([]byte, 2+len(rawReq))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(rawReq)))
	copy(frame[2:], rawReq)
	if _, err := conn.Write(frame); err != nil {
		return nil, fmt.Errorf("dns tcp write: %w", err)
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("dns tcp read length: %w", err)
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 || respLen > 65535 {
		return nil, fmt.Errorf("dns tcp invalid response length %d", respLen)
	}
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return nil, fmt.Errorf("dns tcp read body: %w", err)
	}

	resp := new(mdns.Msg)
	if err := resp.Unpack(respBuf); err != nil {
		return nil, fmt.Errorf("dns tcp unpack: %w", err)
	}
	return resp, nil
}

// ExchangeDoH sends a DNS query using DNS-over-HTTPS POST (RFC 8484).
func ExchangeDoH(ctx context.Context, endpoint string, req *mdns.Msg, dialFn TCPDialFunc) (*mdns.Msg, error) {
	rawReq, err := req.Pack()
	if err != nil {
		return nil, fmt.Errorf("dns doh pack: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawReq))
	if err != nil {
		return nil, fmt.Errorf("dns doh request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialFn(ctx, addr)
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("dns doh post %s: %w", endpoint, err)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dns doh unexpected HTTP status %d", httpResp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 65536))
	if err != nil {
		return nil, fmt.Errorf("dns doh read body: %w", err)
	}
	resp := new(mdns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, fmt.Errorf("dns doh unpack: %w", err)
	}
	return resp, nil
}
