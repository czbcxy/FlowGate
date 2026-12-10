// Clean-room arbitrary N-hop proxy chain composition via nested DialTCP + HandshakeOver.
package dialer

import (
	"context"
	"fmt"
	"net"
)

// ChainDialer nests N HopDialers in sequence:
//   base -> hop[0] -> hop[1] -> ... -> hop[N-1] -> target.
type ChainDialer struct {
	id             string
	hops           []HopDialer
	base           *DirectDialer
	quicFastReject bool
}

// NewChainDialer constructs an N-hop proxy chain. At least 2 hops are required.
func NewChainDialer(id string, hops []HopDialer, quicFastReject bool, base *DirectDialer) (*ChainDialer, error) {
	if len(hops) < 2 {
		return nil, fmt.Errorf("chain %q requires at least 2 hops, got %d", id, len(hops))
	}
	return &ChainDialer{
		id:             id,
		hops:           append([]HopDialer(nil), hops...),
		base:           base,
		quicFastReject: quicFastReject,
	}, nil
}

func (c *ChainDialer) ID() string           { return c.id }
func (c *ChainDialer) SupportsUDP() bool    { return false }
func (c *ChainDialer) QUICFastReject() bool { return c.quicFastReject }

// DialTCP opens a direct connection to hop[0] and nests HandshakeOver through all N hops.
func (c *ChainDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	firstAddr, err := c.hops[0].ProxyAddr()
	if err != nil {
		return nil, fmt.Errorf("chain %q hop[0] addr: %w", c.id, err)
	}
	conn, err := c.base.DialTCP(ctx, firstAddr)
	if err != nil {
		return nil, fmt.Errorf("chain %q dial hop[0] (%s): %w", c.id, c.hops[0].ID(), err)
	}

	for i := 0; i < len(c.hops); i++ {
		var nextTarget Addr
		if i < len(c.hops)-1 {
			nextTarget, err = c.hops[i+1].ProxyAddr()
			if err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("chain %q hop[%d] addr: %w", c.id, i+1, err)
			}
		} else {
			nextTarget = target
		}

		nextConn, err := c.hops[i].HandshakeOver(ctx, conn, nextTarget)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("chain %q hop[%d] (%s) handshake to %s: %w", c.id, i, c.hops[i].ID(), nextTarget.String(), err)
		}
		conn = nextConn
	}
	return conn, nil
}

// DialUDP enforces QUIC fast-reject when UDP/443 hits an N-hop TCP chain.
func (c *ChainDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	return nil, checkQUICOrUDP(c, target)
}
