package mcp

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockDaemon is a test double for the flowgated NDJSON Unix-socket control
// plane: it records every request and replies through a programmable handler.
type mockDaemon struct {
	path string
	ln   net.Listener
	done chan struct{}

	mu      sync.Mutex
	calls   []mockCall
	handler func(method string, params json.RawMessage) (any, string)
}

type mockCall struct {
	Method string
	Params json.RawMessage
}

type rpcRequestLine struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type rpcResponseLine struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

func startMockDaemon(t *testing.T, handler func(method string, params json.RawMessage) (any, string)) *mockDaemon {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "fg-mcp-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	d := &mockDaemon{path: path, ln: ln, done: make(chan struct{}), handler: handler}
	go d.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		<-d.done
	})
	return d
}

func (d *mockDaemon) serve() {
	defer close(d.done)
	for {
		conn, err := d.ln.Accept()
		if err != nil {
			return
		}
		go d.handleConn(conn)
	}
}

func (d *mockDaemon) handleConn(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var req rpcRequestLine
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			continue
		}
		d.mu.Lock()
		d.calls = append(d.calls, mockCall{Method: req.Method, Params: req.Params})
		h := d.handler
		d.mu.Unlock()

		resp := rpcResponseLine{ID: req.ID}
		if h == nil {
			resp.OK = false
			resp.Error = "no handler"
		} else if result, errStr := h(req.Method, req.Params); errStr != "" {
			resp.Error = errStr
		} else {
			resp.OK = true
			resp.Result = result
		}
		raw, _ := json.Marshal(resp)
		_, _ = conn.Write(append(raw, '\n'))
	}
}

func (d *mockDaemon) callCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.calls)
}

func (d *mockDaemon) lastCall() mockCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls[len(d.calls)-1]
}

// runSession feeds lines (one JSON-RPC message per line) through the MCP loop
// bound to socketPath and returns the response lines decoded as raw JSON.
func runSession(t *testing.T, socketPath string, lines ...string) []json.RawMessage {
	t.Helper()
	srv := NewServer(Options{SocketPath: socketPath})
	in := strings.NewReader(strings.Join(lines, "\n") + "\n")
	var out strings.Builder
	if err := srv.Serve(in, &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	var resps []json.RawMessage
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(l) != "" {
			resps = append(resps, json.RawMessage(l))
		}
	}
	return resps
}

type parsedResponse struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func parseResp(t *testing.T, raw json.RawMessage) parsedResponse {
	t.Helper()
	var r parsedResponse
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("response is not valid JSON-RPC: %v (%s)", err, raw)
	}
	return r
}

func toolCallLine(id int, name string, args string) string {
	return `{"jsonrpc":"2.0","id":` + jsonNum(id) + `,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
}

func jsonNum(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

func toolText(t *testing.T, raw json.RawMessage) (text string, isError bool) {
	t.Helper()
	r := parseResp(t, raw)
	if r.Error != nil {
		t.Fatalf("expected tool result, got protocol error %d: %s", r.Error.Code, r.Error.Message)
	}
	var res struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(r.Result, &res); err != nil {
		t.Fatalf("bad tools/call result: %v (%s)", err, r.Result)
	}
	if len(res.Content) == 0 {
		t.Fatalf("empty tool content")
	}
	return res.Content[0].Text, res.IsError
}

func TestInitializePingAndToolsList(t *testing.T) {
	resps := runSession(t, "/tmp/fg-mcp-nonexistent-test.sock",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	)
	if len(resps) != 3 {
		t.Fatalf("expected 3 responses (notification must not answer), got %d", len(resps))
	}

	init := parseResp(t, resps[0])
	var initRes struct {
		ProtocolVersion string `json:"protocolVersion"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
		Capabilities map[string]any `json:"capabilities"`
	}
	if err := json.Unmarshal(init.Result, &initRes); err != nil {
		t.Fatalf("bad initialize result: %v", err)
	}
	if initRes.ProtocolVersion != "2025-03-26" {
		t.Fatalf("expected echoed protocolVersion, got %q", initRes.ProtocolVersion)
	}
	if initRes.ServerInfo.Name != "flowgate-mcp" || initRes.ServerInfo.Version == "" {
		t.Fatalf("bad serverInfo: %+v", initRes.ServerInfo)
	}
	if _, ok := initRes.Capabilities["tools"]; !ok {
		t.Fatalf("missing tools capability: %+v", initRes.Capabilities)
	}

	list := parseResp(t, resps[2])
	var listRes struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(list.Result, &listRes); err != nil {
		t.Fatalf("bad tools/list: %v", err)
	}
	want := tools()
	if len(listRes.Tools) != len(want) {
		t.Fatalf("tools/list returned %d tools, want %d", len(listRes.Tools), len(want))
	}
	for i, td := range listRes.Tools {
		if td.Name != want[i].Name || td.Description == "" || td.InputSchema["type"] != "object" {
			t.Fatalf("bad tool descriptor #%d: %+v", i, td)
		}
	}
}

func TestToolsCallStatusThroughBridge(t *testing.T) {
	d := startMockDaemon(t, func(method string, params json.RawMessage) (any, string) {
		if method != "status" {
			return nil, "unexpected method " + method
		}
		return map[string]any{
			"running":      true,
			"mode":         "local_gateway",
			"gateway_addr": "127.0.0.1:7890",
		}, ""
	})
	resps := runSession(t, d.path, toolCallLine(1, "flowgate_get_status", `{}`))
	if len(resps) != 1 {
		t.Fatalf("expected 1 response, got %d", len(resps))
	}
	text, isErr := toolText(t, resps[0])
	if isErr {
		t.Fatalf("status call failed: %s", text)
	}
	if !strings.Contains(text, `"running": true`) || !strings.Contains(text, "local_gateway") {
		t.Fatalf("unexpected status payload: %s", text)
	}
	if d.callCount() != 1 || d.lastCall().Method != "status" {
		t.Fatalf("expected exactly one status RPC, got %+v", d.calls)
	}
}

func TestSetEnabledParamMapping(t *testing.T) {
	var seenEnabled *bool
	d := startMockDaemon(t, func(method string, params json.RawMessage) (any, string) {
		if method != "set_enabled" {
			return nil, "unexpected method " + method
		}
		var p struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, "bad params"
		}
		seenEnabled = &p.Enabled
		return map[string]any{"running": p.Enabled}, ""
	})
	resps := runSession(t, d.path, toolCallLine(1, "flowgate_set_enabled", `{"enabled":false}`))
	text, isErr := toolText(t, resps[0])
	if isErr {
		t.Fatalf("set_enabled failed: %s", text)
	}
	if seenEnabled == nil || *seenEnabled {
		t.Fatalf("expected enabled=false forwarded to daemon, got %v", seenEnabled)
	}
	if !strings.Contains(text, `"running": false`) {
		t.Fatalf("unexpected result: %s", text)
	}
}

func TestToolArgumentValidationSkipsDaemon(t *testing.T) {
	d := startMockDaemon(t, func(method string, params json.RawMessage) (any, string) {
		return map[string]any{}, ""
	})
	lines := []string{
		toolCallLine(1, "flowgate_set_enabled", `{}`),                                    // missing enabled
		toolCallLine(2, "flowgate_switch_mode", `{"mode":"turbo"}`),                      // bad enum
		toolCallLine(3, "flowgate_diagnose", `{}`),                                       // missing tunnel_id
		toolCallLine(4, "flowgate_explain", `{"domain":"x.com","dest_port":443}`),        // ok? dest_port present -> should reach daemon
		toolCallLine(5, "flowgate_set_default_target", `{"target":"  "}`),                // blank target
		toolCallLine(6, "flowgate_import_subscription", `{}`),                            // neither url nor raw_text
		toolCallLine(7, "flowgate_upsert_policy", `{"policy":{"id":"p1"}}`),              // missing target
		toolCallLine(8, "flowgate_speedtest", `{"tunnel_ids":["a"],"timeout_ms":99999}`), // timeout over cap
	}
	resps := runSession(t, d.path, lines...)
	if len(resps) != len(lines) {
		t.Fatalf("expected %d responses, got %d", len(lines), len(resps))
	}
	for i, idx := range []int{0, 1, 2, 4, 5, 6, 7} {
		text, isErr := toolText(t, resps[idx])
		if !isErr {
			t.Fatalf("case line %d: expected isError result, got %s", i+1, text)
		}
	}
	// Line 4 is the only valid call and must have reached the daemon.
	if d.callCount() != 1 || d.lastCall().Method != "explain" {
		t.Fatalf("expected only the valid explain call to reach daemon, got %d calls", d.callCount())
	}
	text, isErr := toolText(t, resps[3])
	if isErr {
		t.Fatalf("valid explain call unexpectedly failed: %s", text)
	}
}

func TestDaemonDownProducesActionableChineseError(t *testing.T) {
	missing := filepath.Join(os.TempDir(), "fg-mcp-definitely-not-running.sock")
	_ = os.Remove(missing)
	resps := runSession(t, missing, toolCallLine(1, "flowgate_get_status", `{}`))
	text, isErr := toolText(t, resps[0])
	if !isErr {
		t.Fatalf("expected isError when daemon is down, got %s", text)
	}
	if !strings.Contains(text, "请先启动 FlowGate.app") {
		t.Fatalf("expected actionable Chinese hint mentioning FlowGate.app, got: %s", text)
	}
}

func TestDaemonRPCErrorPropagatesAsToolError(t *testing.T) {
	d := startMockDaemon(t, func(method string, params json.RawMessage) (any, string) {
		return nil, "未找到订阅 \"sub-x\""
	})
	resps := runSession(t, d.path, toolCallLine(1, "flowgate_refresh_subscription", `{"id":"sub-x"}`))
	text, isErr := toolText(t, resps[0])
	if !isErr || !strings.Contains(text, "未找到订阅") {
		t.Fatalf("expected daemon error propagated as isError, got isErr=%v text=%s", isErr, text)
	}
}

func TestListTunnelsRedactsCredentials(t *testing.T) {
	d := startMockDaemon(t, func(method string, params json.RawMessage) (any, string) {
		if method != "get_config" {
			return nil, "unexpected method " + method
		}
		return map[string]any{
			"tunnels": []map[string]any{
				{"id": "t1", "name": "node", "type": "trojan", "address": "h:443", "password": "super-secret", "uuid": "1234"},
			},
			"tunnel_groups": []map[string]any{},
		}, ""
	})
	resps := runSession(t, d.path, toolCallLine(1, "flowgate_list_tunnels", `{}`))
	text, isErr := toolText(t, resps[0])
	if isErr {
		t.Fatalf("list_tunnels failed: %s", text)
	}
	if strings.Contains(text, "super-secret") || strings.Contains(text, `"uuid": "1234"`) {
		t.Fatalf("credentials leaked to tool output: %s", text)
	}
	if !strings.Contains(text, `"password": "***"`) {
		t.Fatalf("expected masked password, got: %s", text)
	}
}

func TestUnknownToolMethodAndGarbageInput(t *testing.T) {
	resps := runSession(t, "/tmp/fg-mcp-nonexistent-test.sock",
		`this is not json`,
		`{"jsonrpc":"2.0","id":1,"method":"bogus/method"}`,
		toolCallLine(2, "flowgate_nope", `{}`),
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{}}`,
	)
	if len(resps) != 4 {
		t.Fatalf("expected 4 responses, got %d", len(resps))
	}
	r0 := parseResp(t, resps[0])
	if r0.Error == nil || r0.Error.Code != codeParseError {
		t.Fatalf("expected -32700 for garbage line, got %+v", r0)
	}
	r1 := parseResp(t, resps[1])
	if r1.Error == nil || r1.Error.Code != codeMethodNotFound {
		t.Fatalf("expected -32601 for bogus method, got %+v", r1)
	}
	r2 := parseResp(t, resps[2])
	if r2.Error == nil || r2.Error.Code != codeInvalidParams {
		t.Fatalf("expected -32602 for unknown tool, got %+v", r2)
	}
	r3 := parseResp(t, resps[3])
	if r3.Error == nil || r3.Error.Code != codeInvalidParams {
		t.Fatalf("expected -32602 for missing tool name, got %+v", r3)
	}
}

func TestStdinEOFExitsCleanly(t *testing.T) {
	srv := NewServer(Options{SocketPath: "/tmp/fg-mcp-nonexistent-test.sock"})
	done := make(chan error, 1)
	go func() {
		var out strings.Builder
		done <- srv.Serve(strings.NewReader(""), &out)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve on immediate EOF returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not exit on stdin EOF")
	}
}

func TestWriteToolsRedactCredentials(t *testing.T) {
	fullCfg := map[string]any{
		"tunnels": []map[string]any{
			{
				"id": "t1", "name": "node", "type": "trojan", "address": "h:443",
				"password": "super-secret", "uuid": "uuid-secret-1",
				"transport": map[string]any{"type": "ws", "headers": map[string]any{"Authorization": "Bearer ws-token"}},
			},
		},
		"subscriptions": []map[string]any{
			{"id": "s1", "name": "sub", "url": "https://user:pw@sub.example.com/api?token=abc123#frag", "node_count": 1},
		},
		"tunnel_groups": []map[string]any{},
	}
	importResult := map[string]any{
		"subscription": map[string]any{"id": "s1", "url": "https://sub.example.com/x?token=tok9", "node_count": 1},
		"imported_tunnels": []map[string]any{
			{"id": "t1", "type": "vmess", "address": "n:443", "uuid": "imported-uuid"},
		},
		"config": fullCfg,
	}
	d := startMockDaemon(t, func(method string, params json.RawMessage) (any, string) {
		switch method {
		case "upsert_policy", "delete_subscription":
			return fullCfg, ""
		case "import_subscription":
			return importResult, ""
		}
		return nil, "unexpected method " + method
	})
	resps := runSession(t, d.path,
		toolCallLine(1, "flowgate_upsert_policy", `{"policy":{"id":"p1","target":"DIRECT"}}`),
		toolCallLine(2, "flowgate_delete_subscription", `{"id":"s1"}`),
		toolCallLine(3, "flowgate_import_subscription", `{"url":"https://sub.example.com/x?token=tok9"}`),
	)
	secrets := []string{"super-secret", "uuid-secret-1", "Bearer ws-token", "imported-uuid", "token=abc123", "user:pw", "token=tok9"}
	for i, raw := range resps {
		text, isErr := toolText(t, raw)
		if isErr {
			t.Fatalf("tool call %d failed: %s", i+1, text)
		}
		for _, s := range secrets {
			if strings.Contains(text, s) {
				t.Fatalf("tool call %d leaked secret %q in response: %s", i+1, s, text)
			}
		}
		if !strings.Contains(text, `"password": "***"`) && !strings.Contains(text, `"uuid": "***"`) {
			t.Fatalf("tool call %d: expected masked credential markers, got: %s", i+1, text)
		}
	}
	// Header values and userinfo/query must be masked, host/path preserved.
	text, _ := toolText(t, resps[0])
	if !strings.Contains(text, `"Authorization": "***"`) {
		t.Fatalf("expected masked transport header, got: %s", text)
	}
	if !strings.Contains(text, "https://sub.example.com/api") {
		t.Fatalf("expected masked subscription URL, got: %s", text)
	}
}

func TestListSubscriptionsMasksURLSecrets(t *testing.T) {
	d := startMockDaemon(t, func(method string, params json.RawMessage) (any, string) {
		if method != "get_config" {
			return nil, "unexpected method " + method
		}
		return map[string]any{
			"subscriptions": []map[string]any{
				{"id": "s1", "name": "sub", "url": "https://u:p@sub.example.com/list?token=xyz#f", "node_count": 2},
			},
		}, ""
	})
	resps := runSession(t, d.path, toolCallLine(1, "flowgate_list_subscriptions", `{}`))
	text, isErr := toolText(t, resps[0])
	if isErr {
		t.Fatalf("list_subscriptions failed: %s", text)
	}
	if strings.Contains(text, "token=xyz") || strings.Contains(text, "u:p@") || strings.Contains(text, "#f") {
		t.Fatalf("subscription URL secrets leaked: %s", text)
	}
	if !strings.Contains(text, "https://sub.example.com/list") {
		t.Fatalf("expected masked URL preserving host/path, got: %s", text)
	}
}

func TestUnknownFieldsAndLengthCapsRejected(t *testing.T) {
	d := startMockDaemon(t, func(method string, params json.RawMessage) (any, string) {
		return map[string]any{}, ""
	})
	longName := strings.Repeat("x", maxToolLabelLen+1)
	longURL := "https://a.com/" + strings.Repeat("y", maxToolURLLen)
	resps := runSession(t, d.path,
		toolCallLine(1, "flowgate_set_enabled", `{"enabled":true,"bogus":1}`),
		toolCallLine(2, "flowgate_upsert_policy", `{"policy":{"id":"p1","target":"DIRECT","typo_field":1}}`),
		toolCallLine(3, "flowgate_upsert_policy", `{"policy":{"id":"p1","target":"DIRECT","name":"`+longName+`"}}`),
		toolCallLine(4, "flowgate_import_subscription", `{"url":"`+longURL+`"}`),
		toolCallLine(5, "flowgate_diagnose", `{"tunnel_id":"t1","extra":true}`),
	)
	if len(resps) != 5 {
		t.Fatalf("expected 5 responses, got %d", len(resps))
	}
	for i, raw := range resps {
		text, isErr := toolText(t, raw)
		if !isErr {
			t.Fatalf("case %d: expected isError, got %s", i+1, text)
		}
	}
	if d.callCount() != 0 {
		t.Fatalf("invalid args must not reach the daemon, got %d calls", d.callCount())
	}
}

func TestResourcesAndPromptsListReturnEmpty(t *testing.T) {
	resps := runSession(t, "/tmp/fg-mcp-nonexistent-test.sock",
		`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"prompts/list"}`,
	)
	if len(resps) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(resps))
	}
	for i, want := range []string{`"resources":[]`, `"prompts":[]`} {
		r := parseResp(t, resps[i])
		if r.Error != nil {
			t.Fatalf("case %d: expected empty list, got error %d: %s", i+1, r.Error.Code, r.Error.Message)
		}
		if !strings.Contains(string(r.Result), want) {
			t.Fatalf("case %d: expected %s in result, got %s", i+1, want, r.Result)
		}
	}
}
