// Clean-room Shadowsocks AEAD client implementing the public SIP002 / AEAD specification:
//   - Ciphers: aes-128-gcm, aes-256-gcm, chacha20-poly1305 (chacha20-ietf-poly1305)
//   - Master key derivation: EVP_BytesToKey (MD5)
//   - Per-session / per-datagram subkey derivation: HKDF-SHA1(masterKey, salt, "ss-subkey")
//   - TCP chunk framing: [salt] || [AEAD(uint16BE(len)) || AEAD(payload)]* (max chunk 0x3FFF)
//   - UDP datagram framing: [salt] || AEAD(zeroNonce, SOCKS5Addr || payload)
package dialer

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"flowgate.local/core/internal/config"
)

const (
	ssMaxChunkPayload = 0x3FFF // 16383 bytes per Shadowsocks AEAD spec
	ssSubkeyInfo      = "ss-subkey"
)

type ssCipherSpec struct {
	name     string
	keySize  int
	saltSize int
	newAEAD  func(key []byte) (cipher.AEAD, error)
}

func lookupSSCipher(name string) (ssCipherSpec, error) {
	norm, ok := config.NormalizeShadowsocksCipher(name)
	if !ok {
		return ssCipherSpec{}, fmt.Errorf("shadowsocks: unsupported cipher %q", name)
	}
	switch norm {
	case "aes-128-gcm":
		return ssCipherSpec{
			name:     norm,
			keySize:  16,
			saltSize: 16,
			newAEAD: func(key []byte) (cipher.AEAD, error) {
				blk, err := aes.NewCipher(key)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(blk)
			},
		}, nil
	case "aes-256-gcm":
		return ssCipherSpec{
			name:     norm,
			keySize:  32,
			saltSize: 32,
			newAEAD: func(key []byte) (cipher.AEAD, error) {
				blk, err := aes.NewCipher(key)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(blk)
			},
		}, nil
	case "chacha20-poly1305":
		return ssCipherSpec{
			name:     norm,
			keySize:  32,
			saltSize: 32,
			newAEAD:  chacha20poly1305.New,
		}, nil
	default:
		return ssCipherSpec{}, fmt.Errorf("shadowsocks: unsupported cipher %q", name)
	}
}

// evpBytesToKey implements OpenSSL's EVP_BytesToKey with MD5 and no salt
// as required by the Shadowsocks AEAD specification for master key derivation.
func evpBytesToKey(password string, keyLen int) []byte {
	var out []byte
	var prev []byte
	passBytes := []byte(password)
	for len(out) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write(passBytes)
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}

func deriveSSSubkey(masterKey, salt []byte, keySize int) ([]byte, error) {
	r := hkdf.New(sha1.New, masterKey, salt, []byte(ssSubkeyInfo))
	subkey := make([]byte, keySize)
	if _, err := io.ReadFull(r, subkey); err != nil {
		return nil, err
	}
	return subkey, nil
}

func incrementLittleEndianNonce(nonce []byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

// ShadowsocksDialer implements clean-room Shadowsocks AEAD over TCP and UDP.
type ShadowsocksDialer struct {
	id             string
	address        string
	spec           ssCipherSpec
	masterKey      []byte
	udpEnabled     bool
	quicFastReject bool
	timeout        time.Duration
	base           *DirectDialer
}

// NewShadowsocksDialer creates a clean-room AEAD Shadowsocks dialer bound to base.
func NewShadowsocksDialer(
	id, address, cipherName, password string,
	udpEnabled, quicFastReject bool,
	timeout time.Duration,
	base *DirectDialer,
) (*ShadowsocksDialer, error) {
	spec, err := lookupSSCipher(cipherName)
	if err != nil {
		return nil, err
	}
	if password == "" {
		return nil, errors.New("shadowsocks: empty password")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &ShadowsocksDialer{
		id:             id,
		address:        address,
		spec:           spec,
		masterKey:      evpBytesToKey(password, spec.keySize),
		udpEnabled:     udpEnabled,
		quicFastReject: quicFastReject,
		timeout:        timeout,
		base:           base,
	}, nil
}

func (s *ShadowsocksDialer) ID() string             { return s.id }
func (s *ShadowsocksDialer) SupportsUDP() bool      { return s.udpEnabled }
func (s *ShadowsocksDialer) QUICFastReject() bool   { return s.quicFastReject }
func (s *ShadowsocksDialer) ProxyAddr() (Addr, error) { return ParseAddr(s.address) }

func (s *ShadowsocksDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	proxyAddr, err := s.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := s.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks dial %s: %w", s.address, err)
	}
	out, err := s.HandshakeOver(ctx, conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

// HandshakeOver initializes the AEAD stream cipher over conn and transmits
// the client salt plus the encrypted SOCKS5 target address header.
func (s *ShadowsocksDialer) HandshakeOver(ctx context.Context, conn net.Conn, target Addr) (net.Conn, error) {
	applyContextDeadline(ctx, conn, s.timeout)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	addrHeader, err := encodeSOCKS5Addr(target)
	if err != nil {
		return nil, err
	}

	salt := make([]byte, s.spec.saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("shadowsocks generate salt: %w", err)
	}
	subkey, err := deriveSSSubkey(s.masterKey, salt, s.spec.keySize)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks derive subkey: %w", err)
	}
	wAEAD, err := s.spec.newAEAD(subkey)
	if err != nil {
		return nil, err
	}

	sc := &ssStreamConn{
		Conn:      conn,
		spec:      s.spec,
		masterKey: s.masterKey,
		wAEAD:     wAEAD,
		wNonce:    make([]byte, wAEAD.NonceSize()),
	}

	// Transmit salt + first encrypted chunk containing target address.
	var initBuf bytes.Buffer
	initBuf.Write(salt)
	sc.sealChunkTo(&initBuf, addrHeader)
	if _, err := conn.Write(initBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("shadowsocks write header: %w", err)
	}
	return sc, nil
}

// DialUDP opens a Shadowsocks AEAD UDP association via the physical-interface-bound DirectDialer.
func (s *ShadowsocksDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	if err := checkQUICOrUDP(s, target); err != nil {
		return nil, err
	}
	proxyAddr, err := s.ProxyAddr()
	if err != nil {
		return nil, err
	}
	udpBase, err := s.base.DialUDP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("shadowsocks udp socket: %w", err)
	}
	return &ssUDPConn{
		udp:       udpBase,
		proxyAddr: proxyAddr,
		spec:      s.spec,
		masterKey: s.masterKey,
	}, nil
}

type ssStreamConn struct {
	net.Conn
	spec      ssCipherSpec
	masterKey []byte

	writeMu sync.Mutex
	wAEAD   cipher.AEAD
	wNonce  []byte

	readMu sync.Mutex
	rAEAD  cipher.AEAD
	rNonce []byte
	rBuf   []byte
}

func (c *ssStreamConn) sealChunkTo(dst *bytes.Buffer, payload []byte) {
	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(payload)))

	encLen := c.wAEAD.Seal(nil, c.wNonce, lenPlain[:], nil)
	incrementLittleEndianNonce(c.wNonce)

	encPayload := c.wAEAD.Seal(nil, c.wNonce, payload, nil)
	incrementLittleEndianNonce(c.wNonce)

	dst.Write(encLen)
	dst.Write(encPayload)
}

func (c *ssStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > ssMaxChunkPayload {
			chunk = p[:ssMaxChunkPayload]
		}
		var frame bytes.Buffer
		frame.Grow(2 + c.wAEAD.Overhead() + len(chunk) + c.wAEAD.Overhead())
		c.sealChunkTo(&frame, chunk)
		if _, err := c.Conn.Write(frame.Bytes()); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *ssStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.rBuf) > 0 {
		n := copy(p, c.rBuf)
		c.rBuf = c.rBuf[n:]
		return n, nil
	}

	if c.rAEAD == nil {
		salt := make([]byte, c.spec.saltSize)
		if _, err := io.ReadFull(c.Conn, salt); err != nil {
			return 0, err
		}
		subkey, err := deriveSSSubkey(c.masterKey, salt, c.spec.keySize)
		if err != nil {
			return 0, err
		}
		aead, err := c.spec.newAEAD(subkey)
		if err != nil {
			return 0, err
		}
		c.rAEAD = aead
		c.rNonce = make([]byte, aead.NonceSize())
	}

	overhead := c.rAEAD.Overhead()
	encLen := make([]byte, 2+overhead)
	if _, err := io.ReadFull(c.Conn, encLen); err != nil {
		return 0, err
	}
	lenPlain, err := c.rAEAD.Open(nil, c.rNonce, encLen, nil)
	if err != nil {
		return 0, fmt.Errorf("%w: shadowsocks decrypt length failed: %v", ErrAuthFailed, err)
	}
	incrementLittleEndianNonce(c.rNonce)

	payloadLen := int(binary.BigEndian.Uint16(lenPlain))
	if payloadLen > ssMaxChunkPayload {
		return 0, fmt.Errorf("shadowsocks chunk length %d exceeds max %d", payloadLen, ssMaxChunkPayload)
	}
	// The SS AEAD spec has no empty data frame; a zero-length chunk cannot carry
	// data, so treat it as end-of-stream instead of looping on it forever.
	if payloadLen == 0 {
		return 0, io.EOF
	}

	encPayload := make([]byte, payloadLen+overhead)
	if _, err := io.ReadFull(c.Conn, encPayload); err != nil {
		return 0, err
	}
	plain, err := c.rAEAD.Open(nil, c.rNonce, encPayload, nil)
	if err != nil {
		return 0, fmt.Errorf("%w: shadowsocks decrypt payload failed: %v", ErrAuthFailed, err)
	}
	incrementLittleEndianNonce(c.rNonce)

	n := copy(p, plain)
	if n < len(plain) {
		c.rBuf = append(c.rBuf[:0], plain[n:]...)
	}
	return n, nil
}

// ssUDPConn encodes/decodes independent AEAD Shadowsocks UDP datagrams.
type ssUDPConn struct {
	udp       UDPConn
	proxyAddr Addr
	spec      ssCipherSpec
	masterKey []byte
}

func (u *ssUDPConn) WriteToAddr(payload []byte, dst Addr) (int, error) {
	addrBytes, err := encodeSOCKS5Addr(dst)
	if err != nil {
		return 0, err
	}
	salt := make([]byte, u.spec.saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return 0, err
	}
	subkey, err := deriveSSSubkey(u.masterKey, salt, u.spec.keySize)
	if err != nil {
		return 0, err
	}
	aead, err := u.spec.newAEAD(subkey)
	if err != nil {
		return 0, err
	}

	plain := make([]byte, len(addrBytes)+len(payload))
	copy(plain, addrBytes)
	copy(plain[len(addrBytes):], payload)

	zeroNonce := make([]byte, aead.NonceSize())
	sealed := aead.Seal(salt, zeroNonce, plain, nil)
	if _, err := u.udp.WriteToAddr(sealed, u.proxyAddr); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (u *ssUDPConn) ReadFromAddr(buf []byte) (int, Addr, error) {
	raw := make([]byte, len(buf)+u.spec.saltSize+512)
	n, _, err := u.udp.ReadFromAddr(raw)
	if err != nil {
		return 0, Addr{}, err
	}
	if n <= u.spec.saltSize {
		return 0, Addr{}, errors.New("shadowsocks udp packet too short")
	}
	salt := raw[:u.spec.saltSize]
	ciphertext := raw[u.spec.saltSize:n]

	subkey, err := deriveSSSubkey(u.masterKey, salt, u.spec.keySize)
	if err != nil {
		return 0, Addr{}, err
	}
	aead, err := u.spec.newAEAD(subkey)
	if err != nil {
		return 0, Addr{}, err
	}
	zeroNonce := make([]byte, aead.NonceSize())
	plain, err := aead.Open(nil, zeroNonce, ciphertext, nil)
	if err != nil {
		return 0, Addr{}, fmt.Errorf("%w: shadowsocks udp decrypt failed: %v", ErrAuthFailed, err)
	}
	src, hdrLen, err := decodeSOCKS5AddrSlice(plain)
	if err != nil {
		return 0, Addr{}, err
	}
	payload := plain[hdrLen:]
	if len(payload) > len(buf) {
		return 0, Addr{}, fmt.Errorf("shadowsocks udp payload %d bytes exceeds read buffer %d bytes", len(payload), len(buf))
	}
	copy(buf, payload)
	return len(payload), src, nil
}

func (u *ssUDPConn) SetDeadline(t time.Time) error { return u.udp.SetDeadline(t) }
func (u *ssUDPConn) Close() error                  { return u.udp.Close() }
