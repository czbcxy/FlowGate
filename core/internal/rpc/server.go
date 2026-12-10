// Package rpc implements FlowGate's local Unix Domain Socket NDJSON control plane
// with 0660 socket permissions and macOS LOCAL_PEERCRED same-UID peer authentication.
package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/engine"
	"flowgate.local/core/internal/policy"
)

// Request is a single NDJSON RPC invocation sent by a local client (SwiftUI app or CLI).
type Request struct {
	ID     string          `json:"id,omitempty"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

// Response is a single NDJSON RPC reply returned by flowgated.
type Response struct {
	ID     string `json:"id,omitempty"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

const (
	defaultRPCWriteTimeout  = 5 * time.Second
	maxRPCProbePorts        = 256
	maxRPCDiagnoseTunnelIDs = 256
)

// maxUnixSocketPathLen is the usable AF_UNIX sun_path length in bytes (kernel
// capacity minus the NUL terminator: 103 on macOS, 107 on Linux), matching the
// Swift FlowGateRPCClient guard. Binding a longer path fails with EINVAL.
var maxUnixSocketPathLen = len(syscall.RawSockaddrUnix{}.Path) - 1

// Server serves NDJSON RPC commands over a Unix Domain Socket.
type Server struct {
	engine       *engine.Engine
	socketPath   string
	socketMode   os.FileMode
	onShutdown   func()
	writeTimeout time.Duration

	mu     sync.Mutex
	ln     net.Listener
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// NewServer prepares an RPC Server bound to socketPath with permissions modeStr (default "0660").
func NewServer(eng *engine.Engine, socketPath, modeStr string, onShutdown func()) (*Server, error) {
	if socketPath == "" {
		socketPath = config.DefaultUserSocketPath()
	}
	mode := os.FileMode(0660)
	if modeStr != "" {
		parsed, err := strconv.ParseUint(modeStr, 8, 32)
		if err != nil {
			return nil, fmt.Errorf("rpc: invalid socket mode %q: %w", modeStr, err)
		}
		mode = os.FileMode(parsed)
	}
	return &Server{
		engine:       eng,
		socketPath:   socketPath,
		socketMode:   mode,
		onShutdown:   onShutdown,
		writeTimeout: defaultRPCWriteTimeout,
		conns:        make(map[net.Conn]struct{}, 16),
	}, nil
}

// SetWriteTimeout overrides the per-write deadline used to reclaim stalled RPC clients.
func (s *Server) SetWriteTimeout(d time.Duration) {
	s.mu.Lock()
	if d > 0 {
		s.writeTimeout = d
	}
	s.mu.Unlock()
}

func (s *Server) getWriteTimeout() time.Duration {
	s.mu.Lock()
	d := s.writeTimeout
	s.mu.Unlock()
	if d <= 0 {
		return defaultRPCWriteTimeout
	}
	return d
}

// Start creates the Unix socket with 0660 permissions and begins accepting authenticated peers.
func (s *Server) Start() error {
	if len(s.socketPath) > maxUnixSocketPathLen {
		return fmt.Errorf("rpc: Unix Socket 路径过长（超过 %d 字节）：%s", maxUnixSocketPathLen, s.socketPath)
	}
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0750); err != nil {
		return fmt.Errorf("rpc: mkdir socket dir: %w", err)
	}
	_ = os.Remove(s.socketPath)

	ln, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("rpc: listen unix %s: %w", s.socketPath, err)
	}
	if err := os.Chmod(s.socketPath, s.socketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		return fmt.Errorf("rpc: chmod %s %o: %w", s.socketPath, s.socketMode, err)
	}
	if os.Geteuid() == 0 {
		if rawUID := os.Getenv("FLOWGATE_RPC_ALLOWED_UID"); rawUID != "" {
			if uid, err := strconv.Atoi(rawUID); err == nil && uid > 0 {
				_ = os.Chown(s.socketPath, uid, -1)
			}
		}
	}

	s.mu.Lock()
	s.ln = ln
	s.closed = false
	s.mu.Unlock()

	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

// SocketPath returns the active Unix domain socket path.
func (s *Server) SocketPath() string { return s.socketPath }

// Close shuts down the listener, closes active client sockets, waits for active RPC handlers, and removes the socket file.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	_ = os.Remove(s.socketPath)
	return err
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go func(c net.Conn) {
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				s.wg.Done()
			}()
			s.handleConn(c)
		}(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	if _, err := verifyPeerAuth(conn); err != nil {
		_ = writeNDJSONWithTimeout(conn, Response{OK: false, Error: err.Error()}, s.getWriteTimeout())
		return
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			if werr := writeNDJSONWithTimeout(conn, Response{OK: false, Error: fmt.Sprintf("invalid JSON request: %v", err)}, s.getWriteTimeout()); werr != nil {
				return
			}
			continue
		}

		if req.Method == "stream_traffic" {
			s.handleStreamTraffic(conn, req)
			return
		}

		resp := s.dispatch(req)
		if err := writeNDJSONWithTimeout(conn, resp, s.getWriteTimeout()); err != nil {
			return
		}
		if req.Method == "shutdown" && resp.OK {
			if s.onShutdown != nil {
				go s.onShutdown()
			}
			return
		}
	}
}

func (s *Server) handleStreamTraffic(conn net.Conn, req Request) {
	var params struct {
		IntervalMS    int  `json:"interval_ms"`
		IncludeClosed bool `json:"include_closed"`
	}
	_ = json.Unmarshal(req.Params, &params)
	interval := time.Duration(params.IntervalMS) * time.Millisecond
	if interval < 200*time.Millisecond {
		interval = time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	sendFrame := func() error {
		payload := map[string]any{
			"status":      s.engine.Status(),
			"connections": s.engine.Tracker().ListConnections(params.IncludeClosed),
		}
		return writeNDJSONWithTimeout(conn, Response{ID: req.ID, OK: true, Result: payload}, s.getWriteTimeout())
	}
	if err := sendFrame(); err != nil {
		return
	}
	for range ticker.C {
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		if closed {
			return
		}
		if err := sendFrame(); err != nil {
			return
		}
	}
}

func (s *Server) dispatch(req Request) Response {
	switch req.Method {
	case "status":
		return Response{ID: req.ID, OK: true, Result: s.engine.Status()}

	case "get_config":
		return Response{ID: req.ID, OK: true, Result: s.engine.Config()}

	case "reload_config":
		cfg, err := config.ParseJSON(req.Params)
		if err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		if err := s.engine.ReloadConfig(cfg); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: s.engine.Status()}

	case "switch_mode":
		var p struct {
			Mode string `json:"mode"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		if err := s.engine.SwitchMode(p.Mode); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: s.engine.Status()}

	case "set_enabled":
		var p struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		var err error
		if p.Enabled {
			err = s.engine.Start()
		} else {
			err = s.engine.Stop()
		}
		if err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: s.engine.Status()}

	case "set_default_target":
		var p struct {
			Target string `json:"target"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Target) == "" {
			return Response{ID: req.ID, OK: false, Error: "missing target"}
		}
		cfg := s.engine.Config()
		cfg.DefaultTarget = strings.TrimSpace(p.Target)
		if err := s.engine.ReloadConfig(cfg); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: s.engine.Status()}

	case "upsert_policy":
		var p struct {
			Policy  config.Policy `json:"policy"`
			Prepend bool          `json:"prepend,omitempty"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		if strings.TrimSpace(p.Policy.ID) == "" {
			return Response{ID: req.ID, OK: false, Error: "missing policy.id"}
		}
		cfg := s.engine.Config()
		replaced := false
		for i := range cfg.Policies {
			if cfg.Policies[i].ID == p.Policy.ID {
				cfg.Policies[i] = p.Policy
				replaced = true
				break
			}
		}
		if !replaced {
			if p.Prepend {
				cfg.Policies = append([]config.Policy{p.Policy}, cfg.Policies...)
			} else {
				cfg.Policies = append(cfg.Policies, p.Policy)
			}
		}
		if err := s.engine.ReloadConfig(cfg); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: cfg}

	case "delete_policy":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.ID) == "" {
			return Response{ID: req.ID, OK: false, Error: "missing policy id"}
		}
		cfg := s.engine.Config()
		next := make([]config.Policy, 0, len(cfg.Policies))
		found := false
		for _, pol := range cfg.Policies {
			if pol.ID == p.ID {
				found = true
				continue
			}
			next = append(next, pol)
		}
		if !found {
			return Response{ID: req.ID, OK: false, Error: fmt.Sprintf("未找到策略 %q", p.ID)}
		}
		cfg.Policies = next
		if err := s.engine.ReloadConfig(cfg); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: cfg}

	case "list_connections":
		var p struct {
			IncludeClosed bool `json:"include_closed"`
		}
		_ = json.Unmarshal(req.Params, &p)
		return Response{ID: req.ID, OK: true, Result: s.engine.Tracker().ListConnections(p.IncludeClosed)}

	case "disconnect_connection":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.ID == "" {
			return Response{ID: req.ID, OK: false, Error: "missing connection id"}
		}
		ok := s.engine.Tracker().Disconnect(p.ID)
		return Response{ID: req.ID, OK: true, Result: map[string]bool{"disconnected": ok}}

	case "disconnect_all":
		n := s.engine.Tracker().DisconnectAll()
		return Response{ID: req.ID, OK: true, Result: map[string]int{"disconnected_count": n}}

	case "explain":
		var flow policy.FlowMetadata
		if err := json.Unmarshal(req.Params, &flow); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: s.engine.Explain(flow)}

	case "diagnose_tunnel":
		var p struct {
			TunnelID    string `json:"tunnel_id"`
			ProbeTarget string `json:"probe_target"`
			TimeoutMS   int    `json:"timeout_ms"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.TunnelID == "" {
			return Response{ID: req.ID, OK: false, Error: "missing tunnel_id"}
		}
		to := time.Duration(p.TimeoutMS) * time.Millisecond
		if to <= 0 {
			to = 8 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), to)
		rep := s.engine.DiagnoseTunnel(ctx, p.TunnelID, p.ProbeTarget)
		cancel()
		return Response{ID: req.ID, OK: true, Result: rep}

	case "list_templates":
		return Response{ID: req.ID, OK: true, Result: config.ListTemplates()}

	case "apply_template":
		var p struct {
			TemplateID string                 `json:"template_id"`
			Options    config.TemplateOptions `json:"options"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.TemplateID == "" {
			return Response{ID: req.ID, OK: false, Error: "missing template_id"}
		}
		cfg, err := s.engine.ApplyTemplate(p.TemplateID, p.Options)
		if err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: cfg}

	case "import_subscription":
		var p engine.ImportSubscriptionRequest
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		res, err := s.engine.ImportSubscription(ctx, p)
		cancel()
		if err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: res}

	case "refresh_subscription":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.ID == "" {
			return Response{ID: req.ID, OK: false, Error: "missing subscription id"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		res, err := s.engine.RefreshSubscription(ctx, p.ID)
		cancel()
		if err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: res}

	case "delete_subscription":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.ID == "" {
			return Response{ID: req.ID, OK: false, Error: "missing subscription id"}
		}
		cfg, err := s.engine.DeleteSubscription(p.ID)
		if err != nil {
			return Response{ID: req.ID, OK: false, Error: err.Error()}
		}
		return Response{ID: req.ID, OK: true, Result: cfg}

	case "probe_local_proxies":
		var p struct {
			Ports []int `json:"ports"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if len(p.Ports) > maxRPCProbePorts {
			return Response{ID: req.ID, OK: false, Error: fmt.Sprintf("ports 列表过大（最多 %d 项）", maxRPCProbePorts)}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cands := s.engine.ProbeLocalProxies(ctx, p.Ports)
		cancel()
		return Response{ID: req.ID, OK: true, Result: cands}

	case "diagnose_all":
		var p struct {
			TunnelIDs   []string `json:"tunnel_ids"`
			ProbeTarget string   `json:"probe_target"`
			TimeoutMS   int      `json:"timeout_ms"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if len(p.TunnelIDs) > maxRPCDiagnoseTunnelIDs {
			return Response{ID: req.ID, OK: false, Error: fmt.Sprintf("tunnel_ids 列表过大（最多 %d 项）", maxRPCDiagnoseTunnelIDs)}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		reports := s.engine.DiagnoseAll(ctx, p.TunnelIDs, p.ProbeTarget, p.TimeoutMS)
		cancel()
		return Response{ID: req.ID, OK: true, Result: reports}

	case "shutdown":
		return Response{ID: req.ID, OK: true, Result: map[string]string{"status": "shutting_down"}}

	default:
		return Response{ID: req.ID, OK: false, Error: fmt.Sprintf("unknown RPC method %q", req.Method)}
	}
}

func writeNDJSON(conn net.Conn, v any) error {
	return writeNDJSONWithTimeout(conn, v, defaultRPCWriteTimeout)
}

func writeNDJSONWithTimeout(conn net.Conn, v any, timeout time.Duration) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}
	_, err = conn.Write(raw)
	return err
}

// Client is a lightweight NDJSON Unix Domain Socket client for flowgated RPC.
type Client struct {
	conn    net.Conn
	scanner *bufio.Scanner
	mu      sync.Mutex
	seq     int
}

// Dial connects to a running flowgated Unix Domain Socket.
func Dial(socketPath string) (*Client, error) {
	conn, err := net.DialTimeout("unix", socketPath, 3*time.Second)
	if err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	return &Client{conn: conn, scanner: sc}, nil
}

// Call invokes method with params and unmarshals the JSON result into out (if non-nil).
func (c *Client) Call(method string, params any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.seq++
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = b
	}
	req := Request{
		ID:     strconv.Itoa(c.seq),
		Method: method,
		Params: rawParams,
	}
	if err := writeNDJSON(c.conn, req); err != nil {
		return err
	}
	if !c.scanner.Scan() {
		if err := c.scanner.Err(); err != nil {
			return err
		}
		return errors.New("rpc: unexpected EOF from daemon")
	}

	var envelope struct {
		ID     string          `json:"id"`
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if err := json.Unmarshal(c.scanner.Bytes(), &envelope); err != nil {
		return err
	}
	if !envelope.OK {
		return errors.New(envelope.Error)
	}
	if out != nil && len(envelope.Result) > 0 {
		return json.Unmarshal(envelope.Result, out)
	}
	return nil
}

// SetDeadline sets the read and write deadline on the underlying socket connection,
// letting callers bound how long Call may wait for a daemon reply.
func (c *Client) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

// Close closes the underlying Unix socket connection.
func (c *Client) Close() error {
	return c.conn.Close()
}
