// Clean-room HTTP/HTTPS CONNECT proxy client implementing:
//   - RFC 9110 Section 9.3.6 (CONNECT method)
//   - RFC 7617 (Basic HTTP Authentication Scheme for Proxy-Authorization)
package dialer

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"flowgate.local/core/internal/config"
)

// HTTPConnectDialer implements RFC 9110 HTTP/HTTPS CONNECT tunneling.
type HTTPConnectDialer struct {
	id             string
	address        string
	username       string
	password       string
	tlsCfg         config.TLSConfig
	quicFastReject bool
	timeout        time.Duration
	base           *DirectDialer
}

// NewHTTPConnectDialer creates an HTTP or HTTPS CONNECT proxy dialer.
func NewHTTPConnectDialer(id, address, username, password string, tlsCfg config.TLSConfig, quicFastReject bool, timeout time.Duration, base *DirectDialer) *HTTPConnectDialer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &HTTPConnectDialer{
		id:             id,
		address:        address,
		username:       username,
		password:       password,
		tlsCfg:         tlsCfg,
		quicFastReject: quicFastReject,
		timeout:        timeout,
		base:           base,
	}
}

func (h *HTTPConnectDialer) ID() string             { return h.id }
func (h *HTTPConnectDialer) SupportsUDP() bool      { return false }
func (h *HTTPConnectDialer) QUICFastReject() bool   { return h.quicFastReject }
func (h *HTTPConnectDialer) ProxyAddr() (Addr, error) { return ParseAddr(h.address) }

func (h *HTTPConnectDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	proxyAddr, err := h.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := h.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("http-connect dial %s: %w", h.address, err)
	}
	out, err := h.HandshakeOver(ctx, conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// HandshakeOver optionally upgrades conn to TLS (for HTTPS proxies) and issues RFC 9110 CONNECT.
func (h *HTTPConnectDialer) HandshakeOver(ctx context.Context, conn net.Conn, target Addr) (net.Conn, error) {
	applyContextDeadline(ctx, conn, h.timeout)

	activeConn := conn
	if h.tlsCfg.Enabled {
		serverName := h.tlsCfg.ServerName
		if serverName == "" {
			if host, _, err := net.SplitHostPort(h.address); err == nil {
				serverName = host
			}
		}
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: h.tlsCfg.InsecureSkipVerify,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("https-proxy tls handshake: %w", err)
		}
		activeConn = tlsConn
	}

	dst := target.String()
	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(dst)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(dst)
	req.WriteString("\r\nProxy-Connection: Keep-Alive\r\n")
	if h.username != "" || h.password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(h.username + ":" + h.password))
		req.WriteString("Proxy-Authorization: Basic ")
		req.WriteString(cred)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")

	if _, err := activeConn.Write([]byte(req.String())); err != nil {
		return nil, fmt.Errorf("http-connect write request: %w", err)
	}

	br := bufio.NewReader(activeConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("http-connect read response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, fmt.Errorf("%w: HTTP 407 Proxy Authentication Required", ErrAuthFailed)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http-connect rejected with HTTP %s", resp.Status)
	}

	_ = activeConn.SetDeadline(time.Time{})

	// Preserve any trailing bytes already buffered by bufio.Reader.
	if br.Buffered() > 0 {
		rem, _ := br.Peek(br.Buffered())
		buf := append([]byte(nil), rem...)
		return &prefixedConn{Conn: activeConn, buf: buf}, nil
	}
	return activeConn, nil
}

func (h *HTTPConnectDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	return nil, checkQUICOrUDP(h, target)
}

type prefixedConn struct {
	net.Conn
	buf []byte
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
