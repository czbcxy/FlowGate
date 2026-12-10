//go:build windows

package mcp

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"

	"github.com/Microsoft/go-winio"
)

var testMCPPipeSeq atomic.Uint64

func listenTestIPC(t *testing.T) (string, net.Listener) {
	t.Helper()
	path := fmt.Sprintf(`\\.\pipe\FlowGate-mcp-test-%d-%d`, os.Getpid(), testMCPPipeSeq.Add(1))
	ln, err := winio.ListenPipe(path, nil)
	if err != nil {
		t.Fatalf("ListenPipe(%s): %v", path, err)
	}
	return path, ln
}
