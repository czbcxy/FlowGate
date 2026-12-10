// Clean-room TLS & RFC 6455 WebSocket stream transport helpers for outbound dialers.
// Upgrades an already-bound net.Conn (via DirectDialer / SocketBinder) so physical
// uplink pinning and TUN anti-loop guarantees are always preserved.
package dialer

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"flowgate.local/core/internal/config"
)

// wrapTransport layers optional TLS and optional WebSocket framing over an existing TCP conn.
func wrapTransport(
	ctx context.Context,
	conn net.Conn,
	serverAddr string,
	tlsCfg config.TLSConfig,
	forceTLS bool,
	transport *config.TransportConfig,
) (net.Conn, error) {
	active := conn

	useTLS := forceTLS || tlsCfg.Enabled
	defaultHost := serverAddr
	if h, _, err := net.SplitHostPort(serverAddr); err == nil && h != "" {
		defaultHost = h
	}

	if useTLS {
		serverName := strings.TrimSpace(tlsCfg.ServerName)
		if serverName == "" {
			serverName = defaultHost
		}
		cfg := &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: tlsCfg.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		}
		if len(tlsCfg.ALPN) > 0 {
			cfg.NextProtos = append([]string(nil), tlsCfg.ALPN...)
		}
		tlsConn := tls.Client(active, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("tls handshake (%s): %w", serverName, err)
		}
		active = tlsConn
	}

	if transport != nil && strings.EqualFold(strings.TrimSpace(transport.Type), config.TransportWS) {
		wsConn, err := upgradeWebSocket(ctx, active, serverAddr, useTLS, transport)
		if err != nil {
			return nil, err
		}
		active = wsConn
	}
	return active, nil
}

func upgradeWebSocket(
	ctx context.Context,
	conn net.Conn,
	serverAddr string,
	useTLS bool,
	tr *config.TransportConfig,
) (net.Conn, error) {
	scheme := "ws"
	if useTLS {
		scheme = "wss"
	}
	path := strings.TrimSpace(tr.Path)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	// Reject CR/LF in custom headers before they reach the HTTP upgrade request
	// (gorilla writes them verbatim into the handshake — an injection vector).
	for k, v := range tr.Headers {
		if strings.ContainsAny(k, "\r\n") {
			return nil, fmt.Errorf("WebSocket 自定义头部名 %q 含非法换行符", k)
		}
		if strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("WebSocket 自定义头部 %q 的值含非法换行符", k)
		}
	}

	hostHeader := strings.TrimSpace(tr.Host)
	if hostHeader == "" && tr.Headers != nil {
		for k, v := range tr.Headers {
			if strings.EqualFold(k, "Host") && strings.TrimSpace(v) != "" {
				hostHeader = strings.TrimSpace(v)
				break
			}
		}
	}
	if hostHeader == "" {
		if h, _, err := net.SplitHostPort(serverAddr); err == nil && h != "" {
			hostHeader = h
		} else {
			hostHeader = serverAddr
		}
	}

	rawURL := scheme + "://" + serverAddr + path
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("ws transport invalid url %q: %w", rawURL, err)
	}

	headers := http.Header{}
	headers.Set("Host", hostHeader)
	for k, v := range tr.Headers {
		if strings.EqualFold(k, "Host") {
			continue
		}
		headers.Set(k, v)
	}

	dialer := websocket.Dialer{
		NetDialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return conn, nil
		},
		NetDialTLSContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			// TLS has already been established by wrapTransport over conn.
			return conn, nil
		},
		ReadBufferSize:  8192,
		WriteBufferSize: 8192,
	}

	ws, resp, err := dialer.DialContext(ctx, u.String(), headers)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("ws handshake (%s): %w", u.String(), err)
	}
	ws.SetReadLimit(4 * 1024 * 1024) // 4 MiB max WS message; proxy chunks are ≤16 KiB
	return &wsNetConn{ws: ws}, nil
}

// wsNetConn adapts a *websocket.Conn binary message stream into a standard net.Conn.
type wsNetConn struct {
	ws      *websocket.Conn
	readMu  sync.Mutex
	reader  io.Reader
	writeMu sync.Mutex
}

func (c *wsNetConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if c.reader == nil {
			msgType, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if msgType != websocket.BinaryMessage && msgType != websocket.TextMessage {
				continue
			}
			c.reader = r
		}
		n, err := c.reader.Read(p)
		if err == io.EOF {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *wsNetConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsNetConn) Close() error                       { return c.ws.Close() }
func (c *wsNetConn) LocalAddr() net.Addr                { return c.ws.LocalAddr() }
func (c *wsNetConn) RemoteAddr() net.Addr               { return c.ws.RemoteAddr() }
func (c *wsNetConn) SetDeadline(t time.Time) error      { _ = c.ws.SetReadDeadline(t); return c.ws.SetWriteDeadline(t) }
func (c *wsNetConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *wsNetConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }
