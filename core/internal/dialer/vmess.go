// Clean-room VMess AEAD client implementing the public VMess AEAD specification:
//   - CmdKey = MD5(UUID || "c48619fe-8f02-49e0-b9e9-edf763e17e21")
//   - Nested HMAC-SHA256 KDF ("VMess AEAD KDF")
//   - AEAD Request Header: AuthID(16B) || AEAD_Len(18B) || ConnNonce(8B) || AEAD_Header(N+16B)
//   - AEAD Response Header: AEAD_Len(18B) || AEAD_Header(M+16B), verified against ResponseAuth
//   - AEAD Body Chunks: aes-128-gcm, chacha20-poly1305, or none with SHAKE128 chunk length masking
//   - Optional TLS + optional WebSocket stream framing
package dialer

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/fnv"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"

	"flowgate.local/core/internal/config"
)

const (
	vmessVersion       byte = 1
	vmessOptChunk      byte = 0x01
	vmessOptMask       byte = 0x04
	vmessSecAES128GCM  byte = 3
	vmessSecChaCha20   byte = 4
	vmessSecNone       byte = 5
	vmessCmdTCP        byte = 0x01
	vmessMaxChunkBytes      = 16384
)

var (
	vmessCmdKeyMagic          = []byte("c48619fe-8f02-49e0-b9e9-edf763e17e21")
	vmessKDFSaltBase          = []byte("VMess AEAD KDF")
	vmessKDFSaltAuthID        = []byte("AES Auth ID Encryption")
	vmessKDFSaltHeaderLenKey  = []byte("VMess Header AEAD Key_Length")
	vmessKDFSaltHeaderLenIV   = []byte("VMess Header AEAD Nonce_Length")
	vmessKDFSaltHeaderKey     = []byte("VMess Header AEAD Key")
	vmessKDFSaltHeaderIV      = []byte("VMess Header AEAD Nonce")
	vmessKDFSaltRespLenKey    = []byte("AEAD Resp Header Len Key")
	vmessKDFSaltRespLenIV     = []byte("AEAD Resp Header Len IV")
	vmessKDFSaltRespHeaderKey = []byte("AEAD Resp Header Key")
	vmessKDFSaltRespHeaderIV  = []byte("AEAD Resp Header IV")
)

// VMessDialer implements clean-room VMess AEAD over TCP/TLS/WebSocket.
type VMessDialer struct {
	id             string
	address        string
	cmdKey         [16]byte
	security       byte
	tlsCfg         config.TLSConfig
	transport      *config.TransportConfig
	quicFastReject bool
	timeout        time.Duration
	base           *DirectDialer
}

// NewVMessDialer creates a clean-room VMess AEAD dialer bound to base.
func NewVMessDialer(
	id, address, uuidStr, cipherName string,
	tlsCfg config.TLSConfig,
	transport *config.TransportConfig,
	quicFastReject bool,
	timeout time.Duration,
	base *DirectDialer,
) (*VMessDialer, error) {
	uid, err := config.ParseUUID(uuidStr)
	if err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	normCipher, ok := config.NormalizeVMessCipher(cipherName)
	if !ok {
		return nil, fmt.Errorf("vmess: unsupported cipher %q", cipherName)
	}
	sec := vmessSecAES128GCM
	switch normCipher {
	case "aes-128-gcm":
		sec = vmessSecAES128GCM
	case "chacha20-poly1305":
		sec = vmessSecChaCha20
	case "none":
		sec = vmessSecNone
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	h := md5.New()
	h.Write(uid[:])
	h.Write(vmessCmdKeyMagic)
	var cmdKey [16]byte
	copy(cmdKey[:], h.Sum(nil))

	return &VMessDialer{
		id:             id,
		address:        address,
		cmdKey:         cmdKey,
		security:       sec,
		tlsCfg:         tlsCfg,
		transport:      transport,
		quicFastReject: quicFastReject,
		timeout:        timeout,
		base:           base,
	}, nil
}

func (v *VMessDialer) ID() string             { return v.id }
func (v *VMessDialer) SupportsUDP() bool      { return false }
func (v *VMessDialer) QUICFastReject() bool   { return v.quicFastReject }
func (v *VMessDialer) ProxyAddr() (Addr, error) { return ParseAddr(v.address) }

func (v *VMessDialer) DialTCP(ctx context.Context, target Addr) (net.Conn, error) {
	proxyAddr, err := v.ProxyAddr()
	if err != nil {
		return nil, err
	}
	conn, err := v.base.DialTCP(ctx, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("vmess dial %s: %w", v.address, err)
	}
	out, err := v.HandshakeOver(ctx, conn, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return out, nil
}

func (v *VMessDialer) DialUDP(ctx context.Context, target Addr) (UDPConn, error) {
	return nil, checkQUICOrUDP(v, target)
}

// HandshakeOver layers TLS/WS and transmits the VMess AEAD request header.
func (v *VMessDialer) HandshakeOver(ctx context.Context, conn net.Conn, target Addr) (net.Conn, error) {
	applyContextDeadline(ctx, conn, v.timeout)

	stream, err := wrapTransport(ctx, conn, v.address, v.tlsCfg, false, v.transport)
	if err != nil {
		return nil, fmt.Errorf("vmess %w", err)
	}

	// Generate per-connection random body key, body IV, response auth byte, and 8-byte conn nonce.
	var randMaterial [16 + 16 + 1 + 8 + 1]byte
	if _, err := io.ReadFull(rand.Reader, randMaterial[:]); err != nil {
		return nil, fmt.Errorf("vmess random: %w", err)
	}
	var bodyIV, bodyKey [16]byte
	copy(bodyIV[:], randMaterial[0:16])
	copy(bodyKey[:], randMaterial[16:32])
	respAuth := randMaterial[32]
	connNonce := randMaterial[33:41]
	padLen := int(randMaterial[41] & 0x0F)

	// Build plaintext VMess request header.
	var hdr bytes.Buffer
	hdr.WriteByte(vmessVersion)
	hdr.Write(bodyIV[:])
	hdr.Write(bodyKey[:])
	hdr.WriteByte(respAuth)
	hdr.WriteByte(vmessOptChunk | vmessOptMask) // StandardFormat + ChunkMasking
	hdr.WriteByte(byte(padLen<<4) | (v.security & 0x0F))
	hdr.WriteByte(0x00) // reserved
	hdr.WriteByte(vmessCmdTCP)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], target.Port)
	hdr.Write(portBuf[:])
	if err := writeVLESSAddr(&hdr, target); err != nil {
		return nil, err
	}
	if padLen > 0 {
		pad := make([]byte, padLen)
		_, _ = io.ReadFull(rand.Reader, pad)
		hdr.Write(pad)
	}
	fnvSum := fnv.New32a()
	_, _ = fnvSum.Write(hdr.Bytes())
	var fnvBuf [4]byte
	binary.BigEndian.PutUint32(fnvBuf[:], fnvSum.Sum32())
	hdr.Write(fnvBuf[:])

	// Seal AEAD header envelope.
	authID, err := vmessCreateAuthID(v.cmdKey[:], time.Now().Unix())
	if err != nil {
		return nil, err
	}
	envelope, err := vmessSealAEADRequestHeader(v.cmdKey[:], authID, connNonce, hdr.Bytes())
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write(envelope); err != nil {
		return nil, fmt.Errorf("vmess write aead header: %w", err)
	}

	// Derive response key & IV = SHA-256(bodyKey)[:16], SHA-256(bodyIV)[:16].
	rKeySum := sha256.Sum256(bodyKey[:])
	rIVSum := sha256.Sum256(bodyIV[:])
	var respKey, respIV [16]byte
	copy(respKey[:], rKeySum[:16])
	copy(respIV[:], rIVSum[:16])

	wAEAD, err := vmessBuildBodyAEAD(v.security, bodyKey[:])
	if err != nil {
		return nil, err
	}
	rAEAD, err := vmessBuildBodyAEAD(v.security, respKey[:])
	if err != nil {
		return nil, err
	}

	wMask := sha3.NewShake128()
	_, _ = wMask.Write(bodyIV[:])
	rMask := sha3.NewShake128()
	_, _ = rMask.Write(respIV[:])

	_ = stream.SetDeadline(time.Time{})
	return &vmessConn{
		Conn:     stream,
		security: v.security,
		bodyIV:   bodyIV,
		respKey:  respKey,
		respIV:   respIV,
		respAuth: respAuth,
		wAEAD:    wAEAD,
		wMask:    wMask,
		rAEAD:    rAEAD,
		rMask:    rMask,
	}, nil
}

// vmessKDF computes the nested HMAC-SHA256 key derivation defined by the VMess AEAD spec.
func vmessKDF(key []byte, paths ...[]byte) []byte {
	baseFactory := func() hash.Hash {
		return hmac.New(sha256.New, vmessKDFSaltBase)
	}
	curFactory := baseFactory
	for _, p := range paths {
		prev := curFactory
		salt := p
		curFactory = func() hash.Hash {
			return hmac.New(prev, salt)
		}
	}
	h := curFactory()
	_, _ = h.Write(key)
	return h.Sum(nil)
}

func vmessCreateAuthID(cmdKey []byte, unixSec int64) ([]byte, error) {
	var plain [16]byte
	binary.BigEndian.PutUint64(plain[0:8], uint64(unixSec))
	if _, err := io.ReadFull(rand.Reader, plain[8:12]); err != nil {
		return nil, err
	}
	crc := crc32.ChecksumIEEE(plain[0:12])
	binary.BigEndian.PutUint32(plain[12:16], crc)

	aesKey := vmessKDF(cmdKey, vmessKDFSaltAuthID)[:16]
	blk, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	blk.Encrypt(out, plain[:])
	return out, nil
}

func vmessSealAEADRequestHeader(cmdKey, authID, connNonce, headerPlain []byte) ([]byte, error) {
	var lenPlain [2]byte
	binary.BigEndian.PutUint16(lenPlain[:], uint16(len(headerPlain)))

	lenKey := vmessKDF(cmdKey, vmessKDFSaltHeaderLenKey, authID, connNonce)[:16]
	lenIV := vmessKDF(cmdKey, vmessKDFSaltHeaderLenIV, authID, connNonce)[:12]
	lenBlk, err := aes.NewCipher(lenKey)
	if err != nil {
		return nil, err
	}
	lenGCM, err := cipher.NewGCM(lenBlk)
	if err != nil {
		return nil, err
	}
	encLen := lenGCM.Seal(nil, lenIV, lenPlain[:], authID)

	hdrKey := vmessKDF(cmdKey, vmessKDFSaltHeaderKey, authID, connNonce)[:16]
	hdrIV := vmessKDF(cmdKey, vmessKDFSaltHeaderIV, authID, connNonce)[:12]
	hdrBlk, err := aes.NewCipher(hdrKey)
	if err != nil {
		return nil, err
	}
	hdrGCM, err := cipher.NewGCM(hdrBlk)
	if err != nil {
		return nil, err
	}
	encHdr := hdrGCM.Seal(nil, hdrIV, headerPlain, authID)

	out := make([]byte, 0, len(authID)+len(encLen)+len(connNonce)+len(encHdr))
	out = append(out, authID...)
	out = append(out, encLen...)
	out = append(out, connNonce...)
	out = append(out, encHdr...)
	return out, nil
}

func vmessBuildBodyAEAD(security byte, key16 []byte) (cipher.AEAD, error) {
	switch security {
	case vmessSecAES128GCM:
		blk, err := aes.NewCipher(key16)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case vmessSecChaCha20:
		k1 := md5.Sum(key16)
		k2 := md5.Sum(k1[:])
		var fullKey [32]byte
		copy(fullKey[:16], k1[:])
		copy(fullKey[16:], k2[:])
		return chacha20poly1305.New(fullKey[:])
	case vmessSecNone:
		return nil, nil
	default:
		return nil, fmt.Errorf("vmess: unknown security byte %d", security)
	}
}

func vmessChunkNonce(count uint16, iv16 []byte) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint16(nonce[0:2], count)
	copy(nonce[2:12], iv16[2:12])
	return nonce
}

func nextShakeMask(s sha3.ShakeHash) uint16 {
	var b [2]byte
	_, _ = s.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

type vmessConn struct {
	net.Conn
	security byte
	bodyIV   [16]byte
	respKey  [16]byte
	respIV   [16]byte
	respAuth byte

	writeMu sync.Mutex
	wAEAD   cipher.AEAD
	wMask   sha3.ShakeHash
	// wCount is the 16-bit chunk counter embedded in each AEAD nonce. It wraps
	// after 2^16 chunks (~1 GiB at the 16 KiB chunk size). The VMess spec gives
	// the counter only 16 bits with no mid-stream rekey, so a single connection
	// exceeding that would reuse nonces under the same key — the caller is
	// expected to rotate (re-dial) long-lived streams rather than run past it.
	wCount uint16

	readMu       sync.Mutex
	respConsumed bool
	rAEAD        cipher.AEAD
	rMask        sha3.ShakeHash
	rCount       uint16 // see wCount: 16-bit nonce counter, wraps at ~1 GiB
	rBuf         []byte
}

func (c *vmessConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > vmessMaxChunkBytes {
			chunk = p[:vmessMaxChunkBytes]
		}
		var payload []byte
		if c.wAEAD != nil {
			nonce := vmessChunkNonce(c.wCount, c.bodyIV[:])
			c.wCount++
			payload = c.wAEAD.Seal(nil, nonce, chunk, nil)
		} else {
			payload = chunk
		}
		mask := nextShakeMask(c.wMask)
		maskedLen := uint16(len(payload)) ^ mask

		frame := make([]byte, 2+len(payload))
		binary.BigEndian.PutUint16(frame[:2], maskedLen)
		copy(frame[2:], payload)
		if _, err := c.Conn.Write(frame); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *vmessConn) consumeResponseHeaderLocked() error {
	lenKey := vmessKDF(c.respKey[:], vmessKDFSaltRespLenKey)[:16]
	lenIV := vmessKDF(c.respIV[:], vmessKDFSaltRespLenIV)[:12]
	lenBlk, err := aes.NewCipher(lenKey)
	if err != nil {
		return err
	}
	lenGCM, err := cipher.NewGCM(lenBlk)
	if err != nil {
		return err
	}
	var encLen [18]byte
	if _, err := io.ReadFull(c.Conn, encLen[:]); err != nil {
		return err
	}
	lenPlain, err := lenGCM.Open(nil, lenIV, encLen[:], nil)
	if err != nil {
		return fmt.Errorf("%w: vmess decrypt response length: %v", ErrAuthFailed, err)
	}
	hdrLen := int(binary.BigEndian.Uint16(lenPlain))
	if hdrLen < 4 {
		return fmt.Errorf("%w: vmess response header too short (%d)", ErrAuthFailed, hdrLen)
	}

	hdrKey := vmessKDF(c.respKey[:], vmessKDFSaltRespHeaderKey)[:16]
	hdrIV := vmessKDF(c.respIV[:], vmessKDFSaltRespHeaderIV)[:12]
	hdrBlk, err := aes.NewCipher(hdrKey)
	if err != nil {
		return err
	}
	hdrGCM, err := cipher.NewGCM(hdrBlk)
	if err != nil {
		return err
	}
	encHdr := make([]byte, hdrLen+16)
	if _, err := io.ReadFull(c.Conn, encHdr); err != nil {
		return err
	}
	hdrPlain, err := hdrGCM.Open(nil, hdrIV, encHdr, nil)
	if err != nil {
		return fmt.Errorf("%w: vmess decrypt response header: %v", ErrAuthFailed, err)
	}
	if len(hdrPlain) < 4 || hdrPlain[0] != c.respAuth {
		return fmt.Errorf("%w: vmess response auth mismatch", ErrAuthFailed)
	}
	c.respConsumed = true
	return nil
}

func (c *vmessConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.rBuf) > 0 {
		n := copy(p, c.rBuf)
		c.rBuf = c.rBuf[n:]
		return n, nil
	}

	if !c.respConsumed {
		if err := c.consumeResponseHeaderLocked(); err != nil {
			return 0, err
		}
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(c.Conn, lenBuf[:]); err != nil {
		return 0, err
	}
	mask := nextShakeMask(c.rMask)
	chunkLen := int(binary.BigEndian.Uint16(lenBuf[:]) ^ mask)

	overhead := 0
	if c.rAEAD != nil {
		overhead = c.rAEAD.Overhead()
	}
	if chunkLen == overhead {
		// Standard VMess AEAD EOF marker (zero-length plaintext chunk).
		if overhead > 0 {
			eofTag := make([]byte, overhead)
			_, _ = io.ReadFull(c.Conn, eofTag)
		}
		return 0, io.EOF
	}
	if chunkLen < overhead {
		return 0, errors.New("vmess invalid chunk length")
	}

	enc := make([]byte, chunkLen)
	if _, err := io.ReadFull(c.Conn, enc); err != nil {
		return 0, err
	}
	var plain []byte
	if c.rAEAD != nil {
		nonce := vmessChunkNonce(c.rCount, c.respIV[:])
		c.rCount++
		var err error
		plain, err = c.rAEAD.Open(nil, nonce, enc, nil)
		if err != nil {
			return 0, fmt.Errorf("%w: vmess decrypt body chunk: %v", ErrAuthFailed, err)
		}
	} else {
		plain = enc
	}

	n := copy(p, plain)
	if n < len(plain) {
		c.rBuf = append(c.rBuf[:0], plain[n:]...)
	}
	return n, nil
}
