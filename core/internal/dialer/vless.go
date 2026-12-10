// Clean-room VLESS v0 client implementing the public VLESS wire specification:
//   - Optional TLS + optional WebSocket stream framing
//   - Request header: Version(0x00) || UUID(16B) || AddonsLen(0x00) || Command(0x01 TCP / 0x02 UDP)
//                     || Port(uint16BE) || AddrType(1=IPv4,2=Domain,3=IPv6) || Addr
//   - Response header (consumed on first Read): Version(0x00) || AddonsLen(N) || Addons(N bytes)
package dialer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"flowgate.local/core/internal/config"
)

const (
	vlessVersion    byte = 0x00
	vlessCmdTCP     byte = 0x01
	vlessCmdUDP     byte = 0x02
	vlessAtypIPv4   byte = 0x01
	vlessAtypDomain byte = 0x02
	vlessAtypIPv6   byte = 0x03
)

// VLESSDialer implements clean-room VLESS v0 over TCP/TLS/WebSocket.
type VLESSDialer struct {
	id             string
	address        string
	uuid           [16]byte
	tlsCfg         config.TLSConfig
	transport      *config.TransportConfig
	udpEnabled     bool
	quicFastReject bool
	timeout        time.Duration
	base           *DirectDialer
}

// NewVLESSDialer creates a clean-room VLESS v0 dialer bound to base.
func NewVLESSDialer(
	id, address, uuidStr string,
	tlsCfg config.TLSConfig,
	transport *config.TransportConfig,
	udpEnabled, quicFastReject bool,
	timeout time.Duration,
	base *DirectDialer,
) (*VLESSDialer, error) {
	uid, err := config.ParseUUID(uuidStr)
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &VLESSDialer{
		id:             id,
		address:        address,
		uuid:           uid,
		tlsCfg:         tlsCfg,
		transport:      transport,
		udpEnabled:     udpEnabled,
		quicFastReject: quicFastReject,
		timeout:        timeout,
		base:           base,
	}, nil
}

func (v *VLESSDialer) ID() string             { return v.id }
func (v *VLESSDialer) SupportsUDP() bool      { return v.udpEnabled }
func (v *VLESSDialer) QUICFastReject() bool   { return v.quicFastReject }
func (v *VLESSDialer) ProxyAddr() (Addr, error) { return ParseAddr(v.address) }

func (v *VLESSDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	proxyAddr, err := v.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := v.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("vless dial %s: %w", v.address, err)
	}
	out, err := v.HandshakeOver(ctx, conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// HandshakeOver upgrades conn with configured TLS/WS transport and transmits the VLESS TCP header.
func (v *VLESSDialer) HandshakeOver(ctx context.Context, conn net.Conn, target Addr) (net.Conn, error) {
	return v.handshakeCommand(ctx, conn, vlessCmdTCP, target)
}

func (v *VLESSDialer) handshakeCommand(ctx context.Context, conn net.Conn, cmd byte, target Addr) (net.Conn, error) {
	applyContextDeadline(ctx, conn, v.timeout)

	stream, err := wrapTransport(ctx, conn, v.address, v.tlsCfg, false, v.transport)
	if err != nil {
		return nil, fmt.Errorf("vless %w", err)
	}

	hdr, err := encodeVLESSRequestHeader(v.uuid, cmd, target)
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write(hdr); err != nil {
		return nil, fmt.Errorf("vless write header: %w", err)
	}

	_ = stream.SetDeadline(time.Time{})
	return &vlessConn{Conn: stream}, nil
}

// DialUDP opens a VLESS UDP-over-stream association bound to target.
func (v *VLESSDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	if err := checkQUICOrUDP(v, target); err != nil {
		return nil, err
	}
	proxyAddr, err := v.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := v.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("vless udp dial %s: %w", v.address, err)
	}
	stream, err := v.handshakeCommand(ctx, conn, vlessCmdUDP, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &vlessUDPConn{conn: stream, target: target}, nil
}

func encodeVLESSRequestHeader(uuid [16]byte, cmd byte, target Addr) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte(vlessVersion)
	buf.Write(uuid[:])
	buf.WriteByte(0x00) // addons length = 0
	buf.WriteByte(cmd)

	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], target.Port)
	buf.Write(portBuf[:])

	if err := writeVLESSAddr(&buf, target); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeVLESSAddr writes the VLESS/VMess address type + address bytes (without port).
func writeVLESSAddr(buf *bytes.Buffer, a Addr) error {
	if !a.IsDomain() && a.IP.IsValid() {
		ip := a.IP.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			buf.WriteByte(vlessAtypIPv4)
			buf.Write(a4[:])
			return nil
		}
		a16 := ip.As16()
		buf.WriteByte(vlessAtypIPv6)
		buf.Write(a16[:])
		return nil
	}
	if len(a.Host) == 0 || len(a.Host) > 255 {
		return fmt.Errorf("vless: invalid domain length %d", len(a.Host))
	}
	buf.WriteByte(vlessAtypDomain)
	buf.WriteByte(byte(len(a.Host)))
	buf.WriteString(a.Host)
	return nil
}

// vlessConn consumes the 2+N byte VLESS response header lazily on the first Read.
type vlessConn struct {
	net.Conn
	readMu       sync.Mutex
	respConsumed bool
}

func (c *vlessConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	if !c.respConsumed {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			c.readMu.Unlock()
			return 0, err
		}
		if hdr[0] != vlessVersion {
			c.readMu.Unlock()
			return 0, fmt.Errorf("%w: vless unexpected response version 0x%02x", ErrAuthFailed, hdr[0])
		}
		if hdr[1] > 0 {
			discard := make([]byte, int(hdr[1]))
			if _, err := io.ReadFull(c.Conn, discard); err != nil {
				c.readMu.Unlock()
				return 0, err
			}
		}
		c.respConsumed = true
	}
	// The mutex guards only the one-shot header consumption; after respConsumed
	// flips true the bare Conn.Read is intentionally lock-free — net.Conn
	// already permits concurrent readers, and once the header is gone every Read
	// is a plain stream read.
	c.readMu.Unlock()
	return c.Conn.Read(p)
}

type vlessUDPConn struct {
	conn    net.Conn
	target  Addr
	writeMu sync.Mutex
	readMu  sync.Mutex
}

func (u *vlessUDPConn) WriteToAddr(payload []byte, _ Addr) (int, error) {
	if len(payload) > 0xFFFF {
		return 0, errors.New("vless udp payload exceeds 65535 bytes")
	}
	pkt := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(pkt[:2], uint16(len(payload)))
	copy(pkt[2:], payload)

	u.writeMu.Lock()
	_, err := u.conn.Write(pkt)
	u.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (u *vlessUDPConn) ReadFromAddr(buf []byte) (int, Addr, error) {
	u.readMu.Lock()
	defer u.readMu.Unlock()

	var lenBuf [2]byte
	if _, err := io.ReadFull(u.conn, lenBuf[:]); err != nil {
		return 0, Addr{}, err
	}
	length := int(binary.BigEndian.Uint16(lenBuf[:]))
	data := make([]byte, length)
	if _, err := io.ReadFull(u.conn, data); err != nil {
		return 0, Addr{}, err
	}
	n := copy(buf, data)
	return n, u.target, nil
}

func (u *vlessUDPConn) SetDeadline(t time.Time) error { return u.conn.SetDeadline(t) }
func (u *vlessUDPConn) Close() error                  { return u.conn.Close() }
