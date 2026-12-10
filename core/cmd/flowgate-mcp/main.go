// Command flowgate-mcp is the FlowGate Model Context Protocol server: it lets
// stdio-capable AI clients (Claude Desktop, Cline, ...) query and control a
// running flowgated daemon through its Unix-socket RPC control plane.
//
// Protocol frames ride on stdout; logs go to stderr.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"flowgate.local/core/internal/mcp"
)

func main() {
	log.SetOutput(os.Stderr)
	var (
		socketPath  = flag.String("socket", "", "flowgated Unix socket path (default: per-user socket; env FLOWGATE_MCP_SOCKET also honored)")
		showVersion = flag.Bool("version", false, "Print flowgate-mcp version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Fprintf(os.Stderr, "flowgate-mcp %s (MCP over stdio -> flowgated unix RPC)\n", mcp.Version)
		return
	}

	sp := *socketPath
	if sp == "" {
		sp = os.Getenv("FLOWGATE_MCP_SOCKET")
	}

	srv := mcp.NewServer(mcp.Options{SocketPath: sp})
	if err := srv.Serve(os.Stdin, os.Stdout); err != nil {
		log.Fatalf("flowgate-mcp: %v", err)
	}
}
