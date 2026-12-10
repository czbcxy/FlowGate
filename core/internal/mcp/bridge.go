package mcp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/rpc"
)

// defaultRPCTimeout bounds a single control-plane call when a tool does not
// declare its own (long-running calls like subscription fetch or batch
// diagnostics declare wider budgets).
const defaultRPCTimeout = 10 * time.Second

// bridge is a thin per-call client for the flowgated Unix-socket NDJSON control
// plane. A fresh connection is dialed per tool invocation so a wedged client can
// never poison subsequent calls; socket-level getpeereid auth on the daemon side
// means no extra credential layer is needed here.
type bridge struct {
	socketPath string
}

func newBridge(socketPath string) *bridge {
	if socketPath == "" {
		socketPath = config.DefaultUserSocketPath()
	}
	return &bridge{socketPath: socketPath}
}

// call invokes method on the daemon, unmarshals the result into out (a
// json.RawMessage keeps results opaque for projection), and bounds the round
// trip with a hard socket deadline.
func (b *bridge) call(method string, params any, out any, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = defaultRPCTimeout
	}
	cl, err := rpc.Dial(b.socketPath)
	if err != nil {
		return daemonUnavailableError(b.socketPath, err)
	}
	defer cl.Close()
	_ = cl.SetDeadline(time.Now().Add(timeout))
	if err := cl.Call(method, params, out); err != nil {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Timeout() {
			return fmt.Errorf("FlowGate 引擎响应超时（%s，%s）：守护进程可能繁忙，请稍后重试", method, timeout)
		}
		return fmt.Errorf("FlowGate 引擎调用 %s 失败：%w", method, err)
	}
	return nil
}

// daemonUnavailableError translates socket dial failures into an actionable
// Chinese hint so AI clients can tell the user to start FlowGate.app first.
func daemonUnavailableError(socketPath string, err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("无法连接 FlowGate 引擎：守护进程未在运行（socket: %s）。请先启动 FlowGate.app（或手动运行 flowgated）后重试", socketPath)
	}
	return fmt.Errorf("连接 FlowGate 引擎失败（socket: %s）：%w", socketPath, err)
}
