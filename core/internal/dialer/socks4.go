// Clean-room SOCKS4 and SOCKS4a client implementing the NEC SOCKS4 specification
// and the SOCKS4a domain-extension protocol (0.0.0.1 sentinel + trailing NUL-terminated domain).
package dialer

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	socks4Version       byte = 0x04
	socks4CmdConnect    byte = 0x01
	socks4ReplyGranted  byte = 0x5a
)

// SOCKS4Dialer implements SOCKS4 and SOCKS4a TCP tunneling.
type SOCKS4Dialer struct {
	id             string
	address        string
	userID         string
	use4a          bool
	quicFastReject bool
	timeout        time.Duration
	base           *DirectDialer
}

// NewSOCKS4Dialer creates a SOCKS4 (use4a=false) or SOCKS4a (use4a=true) dialer.
func NewSOCKS4Dialer(id, address, userID string, use4a, quicFastReject bool, timeout time.Duration, base *DirectDialer) *SOCKS4Dialer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &SOCKS4Dialer{
		id:             id,
		address:        address,
		userID:         userID,
		use4a:          use4a,
		quicFastReject: quicFastReject,
		timeout:        timeout,
		base:           base,
	}
}

func (s *SOCKS4Dialer) ID() string             { return s.id }
func (s *SOCKS4Dialer) SupportsUDP() bool      { return false }
func (s *SOCKS4Dialer) QUICFastReject() bool   { return s.quicFastReject }
func (s *SOCKS4Dialer) ProxyAddr() (Addr, error) { return ParseAddr(s.address) }

func (s *SOCKS4Dialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	proxyAddr, err := s.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := s.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks4 dial %s: %w", s.address, err)
	}
	out, err := s.HandshakeOver(ctx, conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// HandshakeOver executes a SOCKS4/4a CONNECT handshake over an existing connection.
func (s *SOCKS4Dialer) HandshakeOver(ctx context.Context, conn net.Conn, target Addr) (net.Conn, error) {
	applyContextDeadline(ctx, conn, s.timeout)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	var ip4 [4]byte
	var appendDomain string

	if !target.IsDomain() && target.IP.IsValid() && target.IP.Unmap().Is4() {
		ip4 = target.IP.Unmap().As4()
	} else if s.use4a && target.Host != "" {
		// SOCKS4a sentinel IP: 0.0.0.x (x != 0) signals remote domain resolution.
		ip4 = [4]byte{0, 0, 0, 1}
		appendDomain = target.Host
	} else {
		// Pure SOCKS4 requires an IPv4 address; resolve locally.
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", target.Host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("socks4 resolve IPv4 for %q: %w", target.Host, err)
		}
		copy(ip4[:], ips[0].To4())
	}

	req := make([]byte, 0, 9+len(s.userID)+len(appendDomain)+1)
	req = append(req, socks4Version, socks4CmdConnect)
	var portB [2]byte
	binary.BigEndian.PutUint16(portB[:], target.Port)
	req = append(req, portB[:]...)
	req = append(req, ip4[:]...)
	req = append(req, s.userID...)
	req = append(req, 0x00)
	if appendDomain != "" {
		req = append(req, appendDomain...)
		req = append(req, 0x00)
	}

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("socks4 write request: %w", err)
	}

	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return nil, fmt.Errorf("socks4 read reply: %w", err)
	}
	if resp[1] != socks4ReplyGranted {
		if resp[1] == 0x5c || resp[1] == 0x5d {
			return nil, fmt.Errorf("%w: socks4 ident/user rejected (0x%02x)", ErrAuthFailed, resp[1])
		}
		return nil, fmt.Errorf("socks4 request rejected: code 0x%02x", resp[1])
	}
	return conn, nil
}

func (s *SOCKS4Dialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	return nil, checkQUICOrUDP(s, target)
}
