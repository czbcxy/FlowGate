// Clean-room SOCKS5 client implementing:
//   - RFC 1928 (SOCKS Protocol Version 5: method negotiation, CONNECT, UDP ASSOCIATE, UDP framing)
//   - RFC 1929 (Username/Password Authentication for SOCKS V5)
package dialer

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const (
	socks5Version       byte = 0x05
	socks5AuthNone      byte = 0x00
	socks5AuthUserPass  byte = 0x02
	socks5AuthNoAccept  byte = 0xff
	socks5UserPassVer   byte = 0x01
	socks5CmdConnect    byte = 0x01
	socks5CmdUDPAssoc   byte = 0x03
	socks5AtypIPv4      byte = 0x01
	socks5AtypDomain    byte = 0x03
	socks5AtypIPv6      byte = 0x04
)

// SOCKS5Dialer implements RFC 1928/1929 SOCKS5 TCP CONNECT and UDP ASSOCIATE.
type SOCKS5Dialer struct {
	id             string
	address        string
	username       string
	password       string
	udpEnabled     bool
	quicFastReject bool
	timeout        time.Duration
	base           *DirectDialer
}

// NewSOCKS5Dialer creates a SOCKS5Dialer whose underlying TCP/UDP transports use base.
func NewSOCKS5Dialer(id, address, username, password string, udpEnabled, quicFastReject bool, timeout time.Duration, base *DirectDialer) *SOCKS5Dialer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &SOCKS5Dialer{
		id:             id,
		address:        address,
		username:       username,
		password:       password,
		udpEnabled:     udpEnabled,
		quicFastReject: quicFastReject,
		timeout:        timeout,
		base:           base,
	}
}

func (s *SOCKS5Dialer) ID() string             { return s.id }
func (s *SOCKS5Dialer) SupportsUDP() bool      { return s.udpEnabled }
func (s *SOCKS5Dialer) QUICFastReject() bool   { return s.quicFastReject }
func (s *SOCKS5Dialer) ProxyAddr() (Addr, error) { return ParseAddr(s.address) }

func (s *SOCKS5Dialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	proxyAddr, err := s.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := s.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", s.address, err)
	}
	out, err := s.HandshakeOver(ctx, conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// HandshakeOver performs RFC 1928/1929 greeting, optional auth, and CONNECT over an existing conn.
func (s *SOCKS5Dialer) HandshakeOver(ctx context.Context, conn net.Conn, target Addr) (net.Conn, error) {
	applyContextDeadline(ctx, conn, s.timeout)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if err := s.negotiateAuth(conn); err != nil {
		return nil, err
	}
	if _, err := s.sendRequest(conn, socks5CmdConnect, target); err != nil {
		return nil, err
	}
	return conn, nil
}

// DialUDP establishes an RFC 1928 Section 7 UDP ASSOCIATE tunnel.
func (s *SOCKS5Dialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	if err := checkQUICOrUDP(s, target); err != nil {
		return nil, err
	}
	proxyAddr, err := s.ProxyAddr()
	if err != nil {
		return nil, err
	}
	ctrlConn, err := s.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 udp control dial %s: %w", s.address, err)
	}

	applyContextDeadline(ctx, ctrlConn, s.timeout)
	if err := s.negotiateAuth(ctrlConn); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	// RFC 1928 Section 4: UDP ASSOCIATE with unspecified client address (0.0.0.0:0).
	relayAddr, err := s.sendRequest(ctrlConn, socks5CmdUDPAssoc, Addr{IP: netip.MustParseAddr("0.0.0.0"), Port: 0})
	if err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	_ = ctrlConn.SetDeadline(time.Time{})

	// If server returns unspecified bind IP (0.0.0.0 or ::), reuse proxy server host.
	if !relayAddr.IP.IsValid() || relayAddr.IP.IsUnspecified() {
		relayAddr.Host = proxyAddr.Host
		relayAddr.IP = proxyAddr.IP
	}

	udpBase, err := s.base.DialUDP(ctx, relayAddr)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5 udp socket: %w", err)
	}
	return &socks5UDPConn{
		ctrlConn:  ctrlConn,
		udp:       udpBase,
		relayAddr: relayAddr,
	}, nil
}

func (s *SOCKS5Dialer) negotiateAuth(conn net.Conn) error {
	methods := []byte{socks5AuthNone}
	if s.username != "" || s.password != "" {
		methods = append(methods, socks5AuthUserPass)
	}
	greet := make([]byte, 2+len(methods))
	greet[0] = socks5Version
	greet[1] = byte(len(methods))
	copy(greet[2:], methods)
	if _, err := conn.Write(greet); err != nil {
		return fmt.Errorf("socks5 write greeting: %w", err)
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 read greeting reply: %w", err)
	}
	if resp[0] != socks5Version {
		return fmt.Errorf("socks5 unexpected version 0x%02x", resp[0])
	}
	switch resp[1] {
	case socks5AuthNone:
		return nil
	case socks5AuthUserPass:
		return s.doUserPassAuth(conn)
	case socks5AuthNoAccept:
		return fmt.Errorf("%w: no acceptable authentication method", ErrAuthFailed)
	default:
		return fmt.Errorf("%w: unsupported method 0x%02x", ErrAuthFailed, resp[1])
	}
}

// doUserPassAuth implements RFC 1929 Username/Password sub-negotiation.
func (s *SOCKS5Dialer) doUserPassAuth(conn net.Conn) error {
	if len(s.username) > 255 || len(s.password) > 255 {
		return fmt.Errorf("%w: credentials exceed 255 bytes", ErrAuthFailed)
	}
	req := make([]byte, 0, 3+len(s.username)+len(s.password))
	req = append(req, socks5UserPassVer, byte(len(s.username)))
	req = append(req, s.username...)
	req = append(req, byte(len(s.password)))
	req = append(req, s.password...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 write auth: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 read auth reply: %w", err)
	}
	if resp[0] != socks5UserPassVer || resp[1] != 0x00 {
		return fmt.Errorf("%w: server returned status 0x%02x", ErrAuthFailed, resp[1])
	}
	return nil
}

func (s *SOCKS5Dialer) sendRequest(conn net.Conn, cmd byte, target Addr) (Addr, error) {
	addrBytes, err := encodeSOCKS5Addr(target)
	if err != nil {
		return Addr{}, err
	}
	req := make([]byte, 3+len(addrBytes))
	req[0] = socks5Version
	req[1] = cmd
	req[2] = 0x00 // RSV
	copy(req[3:], addrBytes)
	if _, err := conn.Write(req); err != nil {
		return Addr{}, fmt.Errorf("socks5 write request: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return Addr{}, fmt.Errorf("socks5 read reply header: %w", err)
	}
	if hdr[0] != socks5Version {
		return Addr{}, fmt.Errorf("socks5 invalid reply version 0x%02x", hdr[0])
	}
	if hdr[1] != 0x00 {
		return Addr{}, fmt.Errorf("socks5 request failed: reply code 0x%02x (%s)", hdr[1], socks5ReplyText(hdr[1]))
	}
	bound, err := readSOCKS5Addr(conn, hdr[3])
	if err != nil {
		return Addr{}, err
	}
	return bound, nil
}

func encodeSOCKS5Addr(a Addr) ([]byte, error) {
	var out []byte
	if !a.IsDomain() && a.IP.IsValid() {
		ip := a.IP.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			out = make([]byte, 1+4+2)
			out[0] = socks5AtypIPv4
			copy(out[1:5], a4[:])
			binary.BigEndian.PutUint16(out[5:7], a.Port)
			return out, nil
		}
		a16 := ip.As16()
		out = make([]byte, 1+16+2)
		out[0] = socks5AtypIPv6
		copy(out[1:17], a16[:])
		binary.BigEndian.PutUint16(out[17:19], a.Port)
		return out, nil
	}
	if len(a.Host) == 0 || len(a.Host) > 255 {
		return nil, fmt.Errorf("socks5 invalid domain length %d", len(a.Host))
	}
	out = make([]byte, 1+1+len(a.Host)+2)
	out[0] = socks5AtypDomain
	out[1] = byte(len(a.Host))
	copy(out[2:2+len(a.Host)], a.Host)
	binary.BigEndian.PutUint16(out[2+len(a.Host):], a.Port)
	return out, nil
}

func readSOCKS5Addr(r io.Reader, atyp byte) (Addr, error) {
	var out Addr
	switch atyp {
	case socks5AtypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return Addr{}, err
		}
		var a4 [4]byte
		copy(a4[:], buf[:4])
		ip := netip.AddrFrom4(a4)
		out = Addr{Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(buf[4:6])}
	case socks5AtypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return Addr{}, err
		}
		var a16 [16]byte
		copy(a16[:], buf[:16])
		ip := netip.AddrFrom16(a16).Unmap()
		out = Addr{Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(buf[16:18])}
	case socks5AtypDomain:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return Addr{}, err
		}
		buf := make([]byte, int(lb[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return Addr{}, err
		}
		host := string(buf[:lb[0]])
		out = Addr{Host: host, Port: binary.BigEndian.Uint16(buf[lb[0]:])}
		if ip, err := netip.ParseAddr(host); err == nil {
			out.IP = ip.Unmap()
		}
	default:
		return Addr{}, fmt.Errorf("socks5 unsupported atyp 0x%02x", atyp)
	}
	return out, nil
}

func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}

// socks5UDPConn encapsulates/decapsulates RFC 1928 Section 7 UDP request packets.
type socks5UDPConn struct {
	ctrlConn  net.Conn
	udp       UDPConn
	relayAddr Addr
}

func (u *socks5UDPConn) WriteToAddr(payload []byte, dst Addr) (int, error) {
	addrBytes, err := encodeSOCKS5Addr(dst)
	if err != nil {
		return 0, err
	}
	pkt := make([]byte, 3+len(addrBytes)+len(payload))
	// RSV(2)=0x0000, FRAG(1)=0x00
	copy(pkt[3:], addrBytes)
	copy(pkt[3+len(addrBytes):], payload)
	if _, err := u.udp.WriteToAddr(pkt, u.relayAddr); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (u *socks5UDPConn) ReadFromAddr(buf []byte) (int, Addr, error) {
	raw := make([]byte, len(buf)+512)
	n, _, err := u.udp.ReadFromAddr(raw)
	if err != nil {
		return 0, Addr{}, err
	}
	if n < 7 {
		return 0, Addr{}, errors.New("socks5 udp datagram too short")
	}
	if raw[2] != 0x00 {
		return 0, Addr{}, errors.New("socks5 udp fragmentation not supported")
	}
	src, hdrLen, err := decodeSOCKS5AddrSlice(raw[3:n])
	if err != nil {
		return 0, Addr{}, err
	}
	payloadStart := 3 + hdrLen
	copied := copy(buf, raw[payloadStart:n])
	return copied, src, nil
}

func decodeSOCKS5AddrSlice(b []byte) (Addr, int, error) {
	if len(b) < 1 {
		return Addr{}, 0, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case socks5AtypIPv4:
		if len(b) < 7 {
			return Addr{}, 0, io.ErrUnexpectedEOF
		}
		var a4 [4]byte
		copy(a4[:], b[1:5])
		ip := netip.AddrFrom4(a4)
		return Addr{Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(b[5:7])}, 7, nil
	case socks5AtypIPv6:
		if len(b) < 19 {
			return Addr{}, 0, io.ErrUnexpectedEOF
		}
		var a16 [16]byte
		copy(a16[:], b[1:17])
		ip := netip.AddrFrom16(a16).Unmap()
		return Addr{Host: ip.String(), IP: ip, Port: binary.BigEndian.Uint16(b[17:19])}, 19, nil
	case socks5AtypDomain:
		if len(b) < 2 {
			return Addr{}, 0, io.ErrUnexpectedEOF
		}
		dlen := int(b[1])
		if len(b) < 2+dlen+2 {
			return Addr{}, 0, io.ErrUnexpectedEOF
		}
		host := string(b[2 : 2+dlen])
		port := binary.BigEndian.Uint16(b[2+dlen : 4+dlen])
		out := Addr{Host: host, Port: port}
		if ip, err := netip.ParseAddr(host); err == nil {
			out.IP = ip.Unmap()
		}
		return out, 4 + dlen, nil
	default:
		return Addr{}, 0, fmt.Errorf("socks5 udp unsupported atyp 0x%02x", b[0])
	}
}

func (u *socks5UDPConn) SetDeadline(t time.Time) error { return u.udp.SetDeadline(t) }
func (u *socks5UDPConn) Close() error {
	err1 := u.udp.Close()
	err2 := u.ctrlConn.Close()
	if err1 != nil {
		return err1
	}
	return err2
}
