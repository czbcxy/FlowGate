// Clean-room Trojan client implementing the public Trojan protocol specification:
//   - TLS 1.2/1.3 transport (with optional WebSocket stream framing)
//   - Request header: hex(SHA224(password)) + CRLF + CMD(0x01 TCP / 0x03 UDP) + SOCKS5Addr + CRLF
//   - UDP packet framing over TLS stream: SOCKS5Addr + Length(uint16BE) + CRLF + Payload
package dialer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"flowgate.local/core/internal/config"
)

const (
	trojanCmdConnect byte = 0x01
	trojanCmdUDP     byte = 0x03
)

// TrojanDialer implements clean-room Trojan outbound tunneling over TLS (+ optional WS).
type TrojanDialer struct {
	id             string
	address        string
	passwordHash   []byte // 56 ASCII hex bytes of SHA-224(password)
	tlsCfg         config.TLSConfig
	transport      *config.TransportConfig
	udpEnabled     bool
	quicFastReject bool
	timeout        time.Duration
	base           *DirectDialer
}

// NewTrojanDialer creates a clean-room Trojan dialer bound to base.
func NewTrojanDialer(
	id, address, password string,
	tlsCfg config.TLSConfig,
	transport *config.TransportConfig,
	udpEnabled, quicFastReject bool,
	timeout time.Duration,
	base *DirectDialer,
) (*TrojanDialer, error) {
	if password == "" {
		return nil, errors.New("trojan: empty password")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	sum := sha256.Sum224([]byte(password))
	hexHash := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(hexHash, sum[:])

	// Trojan always runs over TLS per specification.
	tlsCfg.Enabled = true

	return &TrojanDialer{
		id:             id,
		address:        address,
		passwordHash:   hexHash,
		tlsCfg:         tlsCfg,
		transport:      transport,
		udpEnabled:     udpEnabled,
		quicFastReject: quicFastReject,
		timeout:        timeout,
		base:           base,
	}, nil
}

func (t *TrojanDialer) ID() string             { return t.id }
func (t *TrojanDialer) SupportsUDP() bool      { return t.udpEnabled }
func (t *TrojanDialer) QUICFastReject() bool   { return t.quicFastReject }
func (t *TrojanDialer) ProxyAddr() (Addr, error) { return ParseAddr(t.address) }

func (t *TrojanDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	proxyAddr, err := t.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := t.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("trojan dial %s: %w", t.address, err)
	}
	out, err := t.HandshakeOver(ctx, conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// HandshakeOver upgrades conn to TLS (+ optional WS) and sends the Trojan CONNECT header.
func (t *TrojanDialer) HandshakeOver(ctx context.Context, conn net.Conn, target Addr) (net.Conn, error) {
	return t.handshakeCommand(ctx, conn, trojanCmdConnect, target)
}

func (t *TrojanDialer) handshakeCommand(ctx context.Context, conn net.Conn, cmd byte, target Addr) (net.Conn, error) {
	applyContextDeadline(ctx, conn, t.timeout)

	stream, err := wrapTransport(ctx, conn, t.address, t.tlsCfg, true, t.transport)
	if err != nil {
		return nil, fmt.Errorf("trojan %w", err)
	}

	addrBytes, err := encodeSOCKS5Addr(target)
	if err != nil {
		return nil, err
	}

	var hdr bytes.Buffer
	hdr.Grow(len(t.passwordHash) + 2 + 1 + len(addrBytes) + 2)
	hdr.Write(t.passwordHash)
	hdr.WriteString("\r\n")
	hdr.WriteByte(cmd)
	hdr.Write(addrBytes)
	hdr.WriteString("\r\n")

	if _, err := stream.Write(hdr.Bytes()); err != nil {
		return nil, fmt.Errorf("trojan write header: %w", err)
	}

	_ = stream.SetDeadline(time.Time{})
	return stream, nil
}

// DialUDP opens a Trojan UDP-over-TLS association.
func (t *TrojanDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	if err := checkQUICOrUDP(t, target); err != nil {
		return nil, err
	}
	proxyAddr, err := t.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := t.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("trojan udp dial %s: %w", t.address, err)
	}
	stream, err := t.handshakeCommand(ctx, conn, trojanCmdUDP, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &trojanUDPConn{conn: stream}, nil
}

type trojanUDPConn struct {
	conn    net.Conn
	writeMu sync.Mutex
	readMu  sync.Mutex
}

func (u *trojanUDPConn) WriteToAddr(payload []byte, dst Addr) (int, error) {
	if len(payload) > 0xFFFF {
		return 0, errors.New("trojan udp payload exceeds 65535 bytes")
	}
	addrBytes, err := encodeSOCKS5Addr(dst)
	if err != nil {
		return 0, err
	}
	pkt := make([]byte, len(addrBytes)+4+len(payload))
	copy(pkt, addrBytes)
	binary.BigEndian.PutUint16(pkt[len(addrBytes):len(addrBytes)+2], uint16(len(payload)))
	pkt[len(addrBytes)+2] = '\r'
	pkt[len(addrBytes)+3] = '\n'
	copy(pkt[len(addrBytes)+4:], payload)

	u.writeMu.Lock()
	_, err = u.conn.Write(pkt)
	u.writeMu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (u *trojanUDPConn) ReadFromAddr(buf []byte) (int, Addr, error) {
	u.readMu.Lock()
	defer u.readMu.Unlock()

	var atyp [1]byte
	if _, err := io.ReadFull(u.conn, atyp[:]); err != nil {
		return 0, Addr{}, err
	}
	src, err := readSOCKS5Addr(u.conn, atyp[0])
	if err != nil {
		return 0, Addr{}, err
	}
	var meta [4]byte
	if _, err := io.ReadFull(u.conn, meta[:]); err != nil {
		return 0, Addr{}, err
	}
	if meta[2] != '\r' || meta[3] != '\n' {
		return 0, Addr{}, errors.New("trojan udp invalid CRLF delimiter")
	}
	length := int(binary.BigEndian.Uint16(meta[:2]))
	payload := make([]byte, length)
	if _, err := io.ReadFull(u.conn, payload); err != nil {
		return 0, Addr{}, err
	}
	n := copy(buf, payload)
	return n, src, nil
}

func (u *trojanUDPConn) SetDeadline(t time.Time) error { return u.conn.SetDeadline(t) }
func (u *trojanUDPConn) Close() error                  { return u.conn.Close() }
