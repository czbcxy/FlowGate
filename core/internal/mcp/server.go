// Package mcp implements FlowGate's Model Context Protocol server: a hand-rolled
// JSON-RPC 2.0 loop over newline-delimited stdio (the MCP stdio transport) that
// bridges AI clients to the flowgated Unix-socket NDJSON control plane.
//
// Stdout carries protocol frames only; diagnostics go to stderr. The server
// exits cleanly when stdin closes and answers malformed frames with standard
// JSON-RPC errors without ever crashing the session.
package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Version is reported in initialize's serverInfo and by `flowgate-mcp -version`.
const Version = "0.1.0"

// protocolVersion is the newest MCP revision this server was written against;
// initialize echoes the client's requested version when it provides one.
const protocolVersion = "2025-06-18"

const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

// Options configures a Server.
type Options struct {
	// SocketPath overrides the flowgated Unix socket path; empty uses the
	// per-user default (os.TempDir()/flowgate-<uid>.sock).
	SocketPath string
}

// Server is a stdio MCP endpoint bound to one daemon socket.
type Server struct {
	bridge *bridge
	tools  []*tool
}

// NewServer builds an MCP Server bridging to the daemon at opts.SocketPath.
func NewServer(opts Options) *Server {
	return &Server{
		bridge: newBridge(opts.SocketPath),
		tools:  tools(),
	}
}

// jsonRPCRequest is a single incoming JSON-RPC 2.0 message. ID is kept raw so
// string and numeric ids round-trip verbatim and notifications (no id) are
// detectable.
type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// jsonRPCResponse is a single outgoing JSON-RPC 2.0 message.
type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// callToolResult follows the MCP tools/call result shape: a list of content
// items plus an isError flag for tool-level (non-protocol) failures.
type callToolResult struct {
	Content []contentItem `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type contentItem struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Serve runs the read-dispatch-write loop until in reaches EOF or a write
// fails. Malformed lines get a -32700 reply; notifications get none.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	writer := bufio.NewWriter(out)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		resp := s.handleMessage(line)
		if resp == nil {
			continue
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			return fmt.Errorf("mcp: marshal response: %w", err)
		}
		if _, err := writer.Write(append(raw, '\n')); err != nil {
			return fmt.Errorf("mcp: write response: %w", err)
		}
		if err := writer.Flush(); err != nil {
			return fmt.Errorf("mcp: flush response: %w", err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("mcp: read stdin: %w", err)
	}
	return nil
}

// handleMessage dispatches one raw line; a nil return means "no response"
// (JSON-RPC notification).
func (s *Server) handleMessage(line []byte) *jsonRPCResponse {
	var req jsonRPCRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return errorResponse(nil, codeParseError, "JSON 解析失败："+err.Error())
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return errorResponse(req.ID, codeInvalidRequest, fmt.Sprintf("仅支持 JSON-RPC 2.0，收到 %q", req.JSONRPC))
	}
	// Notifications (no id, or explicit null) never produce responses.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		return nil
	}

	switch req.Method {
	case "initialize":
		return resultResponse(req.ID, s.initializeResult(req.Params))
	case "ping":
		return resultResponse(req.ID, struct{}{})
	case "tools/list":
		return resultResponse(req.ID, map[string]any{"tools": s.toolDescriptors()})
	case "tools/call":
		return s.handleToolsCall(req)
	case "resources/list":
		return resultResponse(req.ID, map[string]any{"resources": []any{}})
	case "prompts/list":
		return resultResponse(req.ID, map[string]any{"prompts": []any{}})
	default:
		return errorResponse(req.ID, codeMethodNotFound, fmt.Sprintf("不支持的方法 %q", req.Method))
	}
}

// initializeResult negotiates the protocol version and advertises the tool
// capability set.
func (s *Server) initializeResult(params json.RawMessage) map[string]any {
	version := protocolVersion
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(params, &p) == nil && p.ProtocolVersion != "" {
		version = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": "flowgate-mcp", "version": Version},
	}
}

// toolDescriptors returns the public tools/list payload.
func (s *Server) toolDescriptors() []*tool {
	return s.tools
}

// handleToolsCall validates the envelope then runs the tool; tool-level
// failures come back as isError results, unknown names as -32602.
func (s *Server) handleToolsCall(req jsonRPCRequest) *jsonRPCResponse {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errorResponse(req.ID, codeInvalidParams, "tools/call 参数解析失败："+err.Error())
	}
	if strings.TrimSpace(p.Name) == "" {
		return errorResponse(req.ID, codeInvalidParams, "tools/call 缺少工具名 name")
	}
	var target *tool
	for _, t := range s.tools {
		if t.Name == p.Name {
			target = t
			break
		}
	}
	if target == nil {
		return errorResponse(req.ID, codeInvalidParams, fmt.Sprintf("未知工具 %q，可先调用 tools/list 查看可用工具", p.Name))
	}

	result, err := target.invoke(s.bridge, p.Arguments)
	if err != nil {
		return resultResponse(req.ID, callToolResult{
			IsError: true,
			Content: []contentItem{{Type: "text", Text: err.Error()}},
		})
	}
	raw, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return resultResponse(req.ID, callToolResult{
			IsError: true,
			Content: []contentItem{{Type: "text", Text: "结果序列化失败：" + err.Error()}},
		})
	}
	return resultResponse(req.ID, callToolResult{
		Content: []contentItem{{Type: "text", Text: string(raw)}},
	})
}

func resultResponse(id json.RawMessage, result any) *jsonRPCResponse {
	return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func errorResponse(id json.RawMessage, code int, msg string) *jsonRPCResponse {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return &jsonRPCResponse{JSONRPC: "2.0", ID: id, Error: &rpcErr{Code: code, Message: msg}}
}
