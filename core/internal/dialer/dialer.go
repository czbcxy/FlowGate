// Package dialer provides FlowGate's unified TCP/UDP outbound dialers,
// clean-room proxy protocol implementations (SOCKS5, SOCKS4/4a, HTTP/HTTPS CONNECT),
// arbitrary N-hop proxy chains, QUIC fast-reject, and TunnelGroup schedulers.
package dialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"flowgate.local/core/internal/platform"
)

var (
	// ErrRejected indicates traffic matched a REJECT policy or tunnel and must be closed/reset immediately.
	ErrRejected = errors.New("dialer: connection rejected by policy")
	// ErrAuthFailed indicates the upstream proxy rejected authentication credentials.
	ErrAuthFailed = errors.New("dialer: proxy authentication failed")
	// ErrUDPUnsupported indicates the selected tunnel or chain does not support UDP forwarding.
	ErrUDPUnsupported = errors.New("dialer: UDP forwarding not supported by tunnel")
	// ErrQUICFastRejected indicates UDP/443 was fast-rejected to trigger client HTTP/2 TCP fallback.
	ErrQUICFastRejected = errors.New("dialer: QUIC (UDP/443) fast-rejected to trigger TCP fallback")
)

// Addr represents a destination address as either a domain name or an IP address plus port.
type Addr struct {
	Host string // Domain name or IP string
	IP   netip.Addr
	Port uint16
}

// ParseAddr parses a "host:port" string into an Addr.
func ParseAddr(hostport string) (Addr, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return Addr{}, fmt.Errorf("dialer: invalid address %q: %w", hostport, err)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return Addr{}, fmt.Errorf("dialer: invalid port in %q", hostport)
	}
	a := Addr{Host: host, Port: uint16(p)}
	if ip, err := netip.ParseAddr(host); err == nil {
		a.IP = ip.Unmap()
	}
	return a, nil
}

// String formats Addr as host:port (with IPv6 brackets when appropriate).
func (a Addr) String() string {
	host := a.Host
	if host == "" && a.IP.IsValid() {
		host = a.IP.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(a.Port)))
}

// IsDomain reports whether Addr carries a non-IP hostname.
func (a Addr) IsDomain() bool {
	if a.Host == "" {
		return false
	}
	_, err := netip.ParseAddr(a.Host)
	return err != nil
}

// UDPConn abstracts a bidirectional UDP association capable of exchanging datagrams
// addressed by FlowGate Addr (domain or IP).
type UDPConn interface {
	WriteToAddr(payload []byte, dst Addr) (int, error)
	ReadFromAddr(buf []byte) (int, Addr, error)
	SetDeadline(t time.Time) error
	Close() error
}

// Dialer is the unified outbound abstraction for DIRECT, REJECT, single proxies,
// N-hop chains, and TunnelGroups.
type Dialer interface {
	ID() string
	DialTCP(ctx context.Context, target Addr) (net.Conn, error)
	DialUDP(ctx context.Context, target Addr) (UDPConn, error)
	SupportsUDP() bool
	QUICFastReject() bool
}

// HopDialer extends Dialer for single-hop proxies that can perform their handshake
// over an arbitrary underlying transport connection (enabling N-hop proxy chains).
type HopDialer interface {
	Dialer
	ProxyAddr() (Addr, error)
	HandshakeOver(ctx context.Context, conn net.Conn, target Addr) (net.Conn, error)
}

// DirectDialer connects directly to destinations via the physical uplink interface
// enforced by platform.SocketBinder.
type DirectDialer struct {
	id      string
	binder  platform.SocketBinder
	timeout time.Duration
}

// NewDirectDialer constructs a DirectDialer pinned to binder.
func NewDirectDialer(id string, binder platform.SocketBinder, timeout time.Duration) *DirectDialer {
	if id == "" {
		id = "DIRECT"
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &DirectDialer{id: id, binder: binder, timeout: timeout}
}

func (d *DirectDialer) ID() string           { return d.id }
func (d *DirectDialer) SupportsUDP() bool    { return true }
func (d *DirectDialer) QUICFastReject() bool { return false }

func (d *DirectDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	nd := &net.Dialer{Timeout: d.timeout}
	if d.binder != nil {
		nd.Control = d.binder.BindControl
	}
	return nd.DialContext(ctx, "tcp", target.String())
}

func (d *DirectDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	lc := net.ListenConfig{}
	if d.binder != nil {
		lc.Control = d.binder.BindControl
	}
	network := "udp4"
	bindAddr := "0.0.0.0:0"
	if target.IP.IsValid() && target.IP.Is6() {
		network = "udp6"
		bindAddr = "[::]:0"
	}
	pc, err := lc.ListenPacket(ctx, network, bindAddr)
	if err != nil {
		return nil, err
	}
	return &directUDPConn{pc: pc}, nil
}

type directUDPConn struct {
	pc net.PacketConn
}

func (u *directUDPConn) WriteToAddr(payload []byte, dst Addr) (int, error) {
	addr, err := net.ResolveUDPAddr("udp", dst.String())
	if err != nil {
		return 0, err
	}
	return u.pc.WriteTo(payload, addr)
}

func (u *directUDPConn) ReadFromAddr(buf []byte) (int, Addr, error) {
	n, raddr, err := u.pc.ReadFrom(buf)
	if err != nil {
		return 0, Addr{}, err
	}
	var out Addr
	if ua, ok := raddr.(*net.UDPAddr); ok {
		if ip, ok := netip.AddrFromSlice(ua.IP); ok {
			out = Addr{Host: ip.Unmap().String(), IP: ip.Unmap(), Port: uint16(ua.Port)}
		}
	}
	return n, out, nil
}

func (u *directUDPConn) SetDeadline(t time.Time) error { return u.pc.SetDeadline(t) }
func (u *directUDPConn) Close() error                  { return u.pc.Close() }

// RejectDialer immediately fails every TCP/UDP attempt with ErrRejected.
type RejectDialer struct {
	id string
}

func NewRejectDialer(id string) *RejectDialer {
	if id == "" {
		id = "REJECT"
	}
	return &RejectDialer{id: id}
}

func (r *RejectDialer) ID() string                                          { return r.id }
func (r *RejectDialer) SupportsUDP() bool                                   { return false }
func (r *RejectDialer) QUICFastReject() bool                                { return true }
func (r *RejectDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	return nil, ErrRejected
}
func (r *RejectDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	return nil, ErrRejected
}

func checkQUICOrUDP(d Dialer, target Addr) error {
	if target.Port == 443 && !d.SupportsUDP() && d.QUICFastReject() {
		return ErrQUICFastRejected
	}
	if !d.SupportsUDP() {
		return ErrUDPUnsupported
	}
	return nil
}

func applyContextDeadline(ctx context.Context, conn net.Conn, fallback time.Duration) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		return
	}
	if fallback <= 0 {
		fallback = 5 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(fallback))
}
