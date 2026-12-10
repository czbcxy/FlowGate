// Clean-room read-only first-packet protocol sniffer implementing:
//   - TLS ClientHello SNI extraction (RFC 5246, RFC 6066 Section 3, RFC 8446)
//   - HTTP/1.x Host header extraction (RFC 9110 Section 7.2)
//   - QUIC v1/v2 Initial packet decryption & CRYPTO frame SNI extraction
//     (RFC 9000 Section 17.2.2, RFC 9001 Section 5.2, RFC 9369)
package dns

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"strings"
)

// SniffResult captures the detected application protocol and target hostname.
type SniffResult struct {
	Protocol string // "tls", "http", "quic", or ""
	Domain   string
}

// SniffOptions controls which protocol sniffers are active.
type SniffOptions struct {
	TLSSNI   bool
	QUICSNI  bool
	HTTPHost bool
}

// SniffTCP inspects the first bytes of a TCP stream without modifying them.
func SniffTCP(data []byte, opts SniffOptions) SniffResult {
	if len(data) == 0 {
		return SniffResult{}
	}
	if opts.TLSSNI {
		if sni, ok := ExtractTLSSNI(data); ok {
			return SniffResult{Protocol: "tls", Domain: sni}
		}
	}
	if opts.HTTPHost {
		if host, ok := ExtractHTTPHost(data); ok {
			return SniffResult{Protocol: "http", Domain: host}
		}
	}
	return SniffResult{}
}

// SniffUDP inspects a UDP datagram (specifically QUIC Initial packets) for SNI.
func SniffUDP(datagram []byte, opts SniffOptions) SniffResult {
	if len(datagram) == 0 || !opts.QUICSNI {
		return SniffResult{}
	}
	if sni, ok := ExtractQUICSNI(datagram); ok {
		return SniffResult{Protocol: "quic", Domain: sni}
	}
	return SniffResult{}
}

// ExtractTLSSNI parses a TLS record layer ClientHello (RFC 5246 / RFC 6066 / RFC 8446)
// and extracts the server_name (extension 0x0000) host_name value.
func ExtractTLSSNI(record []byte) (string, bool) {
	// TLS record header: ContentType(1) + LegacyVersion(2) + Length(2)
	if len(record) < 5 {
		return "", false
	}
	// ContentType 22 (0x16) = Handshake; major version 0x03 (TLS 1.0 - 1.3).
	if record[0] != 0x16 || record[1] != 0x03 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	payload := record[5:]
	if len(payload) > recLen {
		payload = payload[:recLen]
	}
	return extractSNIFromHandshake(payload)
}

// extractSNIFromHandshake parses a raw TLS Handshake message (starting with 0x01 ClientHello),
// shared by both TLS over TCP and QUIC CRYPTO frames.
func extractSNIFromHandshake(hs []byte) (string, bool) {
	// Handshake header: HandshakeType(1) + Length(3)
	if len(hs) < 4 || hs[0] != 0x01 {
		return "", false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	body := hs[4:]
	if len(body) > hsLen {
		body = body[:hsLen]
	}
	// ClientHello: legacy_version(2) + random(32) + session_id_len(1)
	if len(body) < 35 {
		return "", false
	}
	off := 34
	sessionIDLen := int(body[off])
	off++
	if off+sessionIDLen+2 > len(body) {
		return "", false
	}
	off += sessionIDLen

	// CipherSuites: length(2) + bytes
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+csLen+1 > len(body) {
		return "", false
	}
	off += csLen

	// CompressionMethods: length(1) + bytes
	compLen := int(body[off])
	off++
	if off+compLen+2 > len(body) {
		return "", false
	}
	off += compLen

	// Extensions: total_length(2) + repeated (type(2) + length(2) + data)
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	end := off + extTotal
	if end > len(body) {
		end = len(body)
	}
	for off+4 <= end {
		extType := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > end {
			break
		}
		if extType == 0x0000 { // server_name (RFC 6066 Section 3)
			ext := body[off : off+extLen]
			if len(ext) < 5 {
				return "", false
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			pos := 2
			listEnd := pos + listLen
			if listEnd > len(ext) {
				listEnd = len(ext)
			}
			for pos+3 <= listEnd {
				nameType := ext[pos]
				nameLen := int(binary.BigEndian.Uint16(ext[pos+1 : pos+3]))
				pos += 3
				if pos+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					host := normalizeDomain(string(ext[pos : pos+nameLen]))
					if host != "" {
						return host, true
					}
				}
				pos += nameLen
			}
		}
		off += extLen
	}
	return "", false
}

var httpMethodPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

// ExtractHTTPHost extracts the Host header from an HTTP/1.x request (RFC 9110 Section 7.2).
func ExtractHTTPHost(data []byte) (string, bool) {
	matched := false
	for _, pfx := range httpMethodPrefixes {
		if bytes.HasPrefix(data, pfx) {
			matched = true
			break
		}
	}
	if !matched {
		return "", false
	}

	// Scan header lines up to CRLFCRLF or end of buffer.
	lines := bytes.Split(data, []byte("\n"))
	for i := 1; i < len(lines); i++ {
		line := strings.TrimRight(string(lines[i]), "\r")
		if line == "" {
			break
		}
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			val := strings.TrimSpace(line[5:])
			if val == "" {
				return "", false
			}
			host := stripHostPort(val)
			if host != "" {
				return normalizeDomain(host), true
			}
		}
	}
	return "", false
}

func stripHostPort(hostport string) string {
	if strings.HasPrefix(hostport, "[") {
		if h, _, err := net.SplitHostPort(hostport); err == nil {
			return h
		}
		return strings.Trim(hostport, "[]")
	}
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// QUIC Initial salts per RFC 9001 Section 5.2 (v1) and RFC 9369 Section 3.3.1 (v2).
var (
	quicV1InitialSalt = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}
	quicV2InitialSalt = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
		0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
	}
)

const (
	quicVersion1 uint32 = 0x00000001
	quicVersion2 uint32 = 0x6b3343cf
)

// ExtractQUICSNI parses a QUIC v1/v2 Initial packet (RFC 9000/9001/9369),
// removes header protection, decrypts the AEAD payload using the public Initial salt,
// reassembles CRYPTO frames, and extracts the TLS ClientHello SNI.
func ExtractQUICSNI(pkt []byte) (string, bool) {
	if len(pkt) < 20 {
		return "", false
	}
	firstByte := pkt[0]
	// Long header bit (0x80) and Fixed bit (0x40) must be set.
	if (firstByte & 0xc0) != 0xc0 {
		return "", false
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	pktType := (firstByte & 0x30) >> 4
	switch version {
	case quicVersion1:
		if pktType != 0x00 { // Initial = 0b00 in v1
			return "", false
		}
		salt = quicV1InitialSalt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersion2:
		if pktType != 0x01 { // Initial = 0b01 in v2 (RFC 9369)
			return "", false
		}
		salt = quicV2InitialSalt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return "", false
	}

	off := 5
	if off >= len(pkt) {
		return "", false
	}
	dcidLen := int(pkt[off])
	off++
	if off+dcidLen+1 > len(pkt) {
		return "", false
	}
	dcid := pkt[off : off+dcidLen]
	off += dcidLen

	scidLen := int(pkt[off])
	off++
	if off+scidLen > len(pkt) {
		return "", false
	}
	off += scidLen

	// Token length (varint) + Token bytes
	tokenLen, n, ok := readQUICVarInt(pkt[off:])
	if !ok || off+n+int(tokenLen) > len(pkt) {
		return "", false
	}
	off += n + int(tokenLen)

	// Packet payload length (varint): covers PacketNumber + EncryptedPayload + Tag(16)
	payloadLen, n, ok := readQUICVarInt(pkt[off:])
	if !ok {
		return "", false
	}
	off += n
	pnOffset := off
	if pnOffset+int(payloadLen) > len(pkt) || payloadLen < 20 {
		return "", false
	}

	// Derive client Initial secret, key, iv, and hp key via HKDF-SHA256 (RFC 9001 Section 5.2).
	initialSecret := hkdfExtractSHA256(salt, dcid)
	clientInitialSecret := hkdfExpandLabelSHA256(initialSecret, "client in", 32)
	key := hkdfExpandLabelSHA256(clientInitialSecret, keyLabel, 16)
	iv := hkdfExpandLabelSHA256(clientInitialSecret, ivLabel, 12)
	hpKey := hkdfExpandLabelSHA256(clientInitialSecret, hpLabel, 16)

	// Header protection sample starts 4 bytes after Packet Number offset (RFC 9001 Section 5.4.2).
	sampleOffset := pnOffset + 4
	if sampleOffset+16 > len(pkt) {
		return "", false
	}
	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return "", false
	}
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, pkt[sampleOffset:sampleOffset+16])

	// Work on a copy of the header so input buffer stays read-only.
	unprotectedFirst := firstByte ^ (mask[0] & 0x0f)
	pnLen := int(unprotectedFirst&0x03) + 1
	if pnOffset+pnLen+16 > pnOffset+int(payloadLen) {
		return "", false
	}

	header := make([]byte, pnOffset+pnLen)
	copy(header, pkt[:pnOffset+pnLen])
	header[0] = unprotectedFirst
	var pn uint64
	for i := 0; i < pnLen; i++ {
		header[pnOffset+i] ^= mask[1+i]
		pn = (pn << 8) | uint64(header[pnOffset+i])
	}

	// Build AEAD nonce = iv XOR left-padded packet number.
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", false
	}

	ciphertext := pkt[pnOffset+pnLen : pnOffset+int(payloadLen)]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return "", false
	}

	cryptoData := extractQUICCryptoFrames(plaintext)
	if len(cryptoData) == 0 {
		return "", false
	}
	return extractSNIFromHandshake(cryptoData)
}

func extractQUICCryptoFrames(frames []byte) []byte {
	var assembled []byte
	off := 0
	for off < len(frames) {
		frameType := frames[off]
		off++
		switch frameType {
		case 0x00, 0x01: // PADDING or PING
			continue
		case 0x06: // CRYPTO frame: offset(varint) + length(varint) + data
			cOff, n1, ok1 := readQUICVarInt(frames[off:])
			if !ok1 {
				return assembled
			}
			off += n1
			cLen, n2, ok2 := readQUICVarInt(frames[off:])
			if !ok2 || off+n2+int(cLen) > len(frames) {
				return assembled
			}
			off += n2
			end := int(cOff) + int(cLen)
			if end > 65536 {
				return assembled
			}
			if end > len(assembled) {
				grown := make([]byte, end)
				copy(grown, assembled)
				assembled = grown
			}
			copy(assembled[cOff:end], frames[off:off+int(cLen)])
			off += int(cLen)
		default:
			// Unknown/non-CRYPTO frame encountered in Initial packet; stop scanning safely.
			return assembled
		}
	}
	return assembled
}

// readQUICVarInt decodes an RFC 9000 Section 16 variable-length integer.
func readQUICVarInt(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length, true
}

func hkdfExtractSHA256(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandLabelSHA256(secret []byte, label string, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0x00) // empty context

	out := make([]byte, 0, length)
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(sha256.New, secret)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

// BufferedConn wraps a net.Conn so bytes read during protocol sniffing are replayed
// transparently on subsequent Read calls.
type BufferedConn struct {
	net.Conn
	buf []byte
}

// NewBufferedConn returns a net.Conn that serves prefix before reading from conn.
func NewBufferedConn(conn net.Conn, prefix []byte) *BufferedConn {
	cp := make([]byte, len(prefix))
	copy(cp, prefix)
	return &BufferedConn{Conn: conn, buf: cp}
}

func (b *BufferedConn) Read(p []byte) (int, error) {
	if len(b.buf) > 0 {
		n := copy(p, b.buf)
		b.buf = b.buf[n:]
		return n, nil
	}
	return b.Conn.Read(p)
}

// PeekFirstBytes reads up to maxBytes once from conn and returns a BufferedConn
// that replays the exact bytes read.
func PeekFirstBytes(conn net.Conn, maxBytes int) ([]byte, net.Conn, error) {
	if maxBytes <= 0 {
		maxBytes = 2048
	}
	buf := make([]byte, maxBytes)
	n, err := conn.Read(buf)
	if n > 0 {
		return buf[:n], NewBufferedConn(conn, buf[:n]), nil
	}
	if err == nil {
		err = io.EOF
	}
	return nil, conn, err
}
