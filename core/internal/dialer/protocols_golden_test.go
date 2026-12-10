package dialer

// Golden (known-answer) protocol vectors and malformed-input negatives.
//
// Every expectation below is a constant baked into this file, NOT derived by
// re-running production code at test time. The key derivations were
// additionally cross-checked against an independent implementation
// (EVP_BytesToKey/MD5, RFC 5869 HKDF-SHA1, SHA-224, MD5 CmdKey, and the nested
// HMAC-SHA256 "VMess AEAD KDF" were recomputed outside this codebase and
// matched byte-for-byte), so a wrong magic string, salt path, nonce order,
// or framing byte on the production side breaks these tests even though the
// self-mirroring round-trip tests keep passing.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/sha3"

	"flowgate.local/core/internal/config"
)

// bufConn is a net.Conn test double: reads come from r, writes are captured in w.
type bufConn struct {
	r io.Reader
	w bytes.Buffer
}

func (c *bufConn) Read(p []byte) (int, error)         { return c.r.Read(p) }
func (c *bufConn) Write(p []byte) (int, error)        { return c.w.Write(p) }
func (c *bufConn) Close() error                       { return nil }
func (c *bufConn) LocalAddr() net.Addr                { return nil }
func (c *bufConn) RemoteAddr() net.Addr               { return nil }
func (c *bufConn) SetDeadline(time.Time) error        { return nil }
func (c *bufConn) SetReadDeadline(time.Time) error    { return nil }
func (c *bufConn) SetWriteDeadline(time.Time) error   { return nil }

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad golden hex: %v", err)
	}
	return b
}

// --- SOCKS5 address encoding (shared by SS/Trojan/VLESS/VMess) ---

func TestSOCKS5AddrGoldenVectors(t *testing.T) {
	cases := []struct {
		name string
		addr Addr
		want string
	}{
		{"domain", Addr{Host: "golden.example.com", Port: 443}, "0312676f6c64656e2e6578616d706c652e636f6d01bb"},
		{"ipv4", Addr{Host: "93.184.216.34", IP: netip.MustParseAddr("93.184.216.34"), Port: 8443}, "015db8d82220fb"},
		{"ipv6", Addr{Host: "2606:2800:220:1:248:1893:25c8:1946", IP: netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"), Port: 443}, "0426062800022000010248189325c8194601bb"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := encodeSOCKS5Addr(tc.addr)
			if err != nil {
				t.Fatalf("encodeSOCKS5Addr: %v", err)
			}
			if !bytes.Equal(got, mustHex(t, tc.want)) {
				t.Fatalf("golden mismatch: got %x, want %s", got, tc.want)
			}
		})
	}
}

// --- Shadowsocks AEAD: EVP key, HKDF-SHA1 subkey, first chunk, decrypt, negatives ---

func TestShadowsocksGoldenVectors(t *testing.T) {
	const password = "golden-vector-password-2026"
	addrHeader := mustHex(t, "0312676f6c64656e2e6578616d706c652e636f6d01bb") // golden.example.com:443

	cases := []struct {
		cipher     string
		masterKey  string
		salt       string
		subkey     string
		firstChunk string // AEAD(len) || AEAD(addrHeader) with zero LE nonce
	}{
		{
			cipher:     "aes-128-gcm",
			masterKey:  "7c08b7986466bd958e9ea8b3bd221f32",
			salt:       "000102030405060708090a0b0c0d0e0f",
			subkey:     "c0301bed183ab9d47a71a7a51a8becb8",
			firstChunk: "d33d0a9e83240923f318f47dc1a777dd79b7c41909e820605bc58797286c9d59d9c780b668c702da703b11d41c39925777d6e28ff44e1606",
		},
		{
			cipher:     "aes-256-gcm",
			masterKey:  "7c08b7986466bd958e9ea8b3bd221f325414e36061ebe5b5a1af5c1de2986d4b",
			salt:       "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			subkey:     "e94aaa79fb8aedb78b51be5da2b45bca8e06ad6801f88815b67e0b6a3dba7018",
			firstChunk: "3632fb687625a6ba8383601df1c2313b88d34593eaefb29816578213ff6ac60281c1518bc38bec402e248262c30acf5d3b7dd6bb81eecc83",
		},
		{
			cipher:     "chacha20-poly1305",
			masterKey:  "7c08b7986466bd958e9ea8b3bd221f325414e36061ebe5b5a1af5c1de2986d4b",
			salt:       "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			subkey:     "e94aaa79fb8aedb78b51be5da2b45bca8e06ad6801f88815b67e0b6a3dba7018",
			firstChunk: "9aa1ac73824d9306e2b49b2d99a1aa360337ac20673e0968bb50245facf13ff97de5a8347214b3e822ba6a7f5de733eba6d92c6e05590c3f",
		},
	}

	for _, tc := range cases {
		t.Run(tc.cipher, func(t *testing.T) {
			spec, err := lookupSSCipher(tc.cipher)
			if err != nil {
				t.Fatalf("lookupSSCipher: %v", err)
			}
			salt := mustHex(t, tc.salt)
			chunk := mustHex(t, tc.firstChunk)

			// Golden 1: EVP_BytesToKey master key.
			mk := evpBytesToKey(password, spec.keySize)
			if !bytes.Equal(mk, mustHex(t, tc.masterKey)) {
				t.Fatalf("master key: got %x, want %s", mk, tc.masterKey)
			}

			// Golden 2: HKDF-SHA1 subkey (pins the "ss-subkey" info string).
			subkey, err := deriveSSSubkey(mk, salt, spec.keySize)
			if err != nil {
				t.Fatalf("deriveSSSubkey: %v", err)
			}
			if !bytes.Equal(subkey, mustHex(t, tc.subkey)) {
				t.Fatalf("subkey: got %x, want %s", subkey, tc.subkey)
			}

			// Golden 3: first TCP chunk = AEAD(len) || AEAD(payload), zero LE nonce.
			aead, err := spec.newAEAD(subkey)
			if err != nil {
				t.Fatalf("newAEAD: %v", err)
			}
			sc := &ssStreamConn{spec: spec, masterKey: mk, wAEAD: aead, wNonce: make([]byte, aead.NonceSize())}
			var out bytes.Buffer
			sc.sealChunkTo(&out, addrHeader)
			if !bytes.Equal(out.Bytes(), chunk) {
				t.Fatalf("first chunk: got %x, want %s", out.Bytes(), tc.firstChunk)
			}

			// Golden 4: the read path decrypts the same golden wire bytes.
			reader := &ssStreamConn{Conn: &bufConn{r: bytes.NewReader(append(append([]byte{}, salt...), chunk...))}, spec: spec, masterKey: mk}
			got := make([]byte, len(addrHeader))
			if _, err := io.ReadFull(reader, got); err != nil {
				t.Fatalf("read golden chunk: %v", err)
			}
			if !bytes.Equal(got, addrHeader) {
				t.Fatalf("decrypted %x, want %x", got, addrHeader)
			}

			// Negative 1: tampered auth tag must fail (AEAD integrity).
			tampered := append([]byte{}, chunk...)
			tampered[len(tampered)-1] ^= 0x01
			badReader := &ssStreamConn{Conn: &bufConn{r: bytes.NewReader(append(append([]byte{}, salt...), tampered...))}, spec: spec, masterKey: mk}
			if _, err := badReader.Read(make([]byte, 64)); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("tampered tag: got %v, want ErrAuthFailed", err)
			}

			// Negative 2: truncated chunk (len frame intact, payload cut short).
			overhead := aead.Overhead()
			truncated := append(append([]byte{}, salt...), chunk[:2+overhead+3]...)
			trReader := &ssStreamConn{Conn: &bufConn{r: bytes.NewReader(truncated)}, spec: spec, masterKey: mk}
			if _, err := trReader.Read(make([]byte, 64)); err == nil {
				t.Fatal("truncated chunk must fail")
			}
		})
	}
}

// --- Trojan: SHA-224 password hash + CONNECT header + UDP framing ---

func TestTrojanGoldenVectors(t *testing.T) {
	// sha256.Sum224("trojan-super-secret"), frozen as a literal.
	const wantHashHex = "3727f0963832760163ebaa0ab97713779e0c2b12cd8d735e7f1316ca"

	direct := NewDirectDialer("DIRECT", nil, 3*time.Second)
	d, err := NewTrojanDialer(
		"tr-golden", "127.0.0.1:1", "trojan-super-secret",
		config.TLSConfig{Enabled: true, ServerName: "trojan.test.local", InsecureSkipVerify: true},
		nil, true, false, 3*time.Second, direct,
	)
	if err != nil {
		t.Fatalf("NewTrojanDialer: %v", err)
	}
	if string(d.passwordHash) != wantHashHex {
		t.Fatalf("password hash: got %q, want %q", string(d.passwordHash), wantHashHex)
	}

	// UDP packet framing: SOCKS5Addr || u16BE(len) || CRLF || payload.
	u := &trojanUDPConn{conn: &bufConn{}}
	dst := Addr{Host: "1.1.1.1", IP: netip.MustParseAddr("1.1.1.1"), Port: 53}
	if _, err := u.WriteToAddr([]byte("dns-query"), dst); err != nil {
		t.Fatalf("WriteToAddr: %v", err)
	}
	want := append(mustHex(t, "01010101010035"), []byte{0x00, 0x09, 0x0d, 0x0a}...)
	want = append(want, []byte("dns-query")...)
	got := u.conn.(*bufConn).w.Bytes()
	if !bytes.Equal(got, want) {
		t.Fatalf("udp frame: got %x, want %x", got, want)
	}
}

func TestTrojanMalformedInputs(t *testing.T) {
	// Negative 1: bad bytes where the CRLF delimiter must be.
	badCRLF := &trojanUDPConn{conn: &bufConn{r: bytes.NewReader(append(mustHex(t, "01010101010035"), []byte{0x00, 0x03, 'X', 'Y'}...))}}
	if _, _, err := badCRLF.ReadFromAddr(make([]byte, 64)); err == nil {
		t.Fatal("expected invalid CRLF error")
	}

	// Negative 2: declared length longer than the remaining stream.
	truncated := &trojanUDPConn{conn: &bufConn{r: bytes.NewReader(append(mustHex(t, "01010101010035"), []byte{0xff, 0xff, 0x0d, 0x0a, 'a', 'b'}...))}}
	if _, _, err := truncated.ReadFromAddr(make([]byte, 64)); err == nil {
		t.Fatal("truncated payload must fail")
	}
}

// --- VLESS request header golden vectors + malformed response header ---

func TestVLESSRequestHeaderGoldenVectors(t *testing.T) {
	uid, err := config.ParseUUID("12345678-9abc-def0-1234-56789abcdef0")
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	cases := []struct {
		name   string
		cmd    byte
		target Addr
		want   string
	}{
		{
			"tcp-domain", vlessCmdTCP,
			Addr{Host: "golden.example.com", Port: 443},
			"00123456789abcdef0123456789abcdef0000101bb0212676f6c64656e2e6578616d706c652e636f6d",
		},
		{
			"udp-ipv4", vlessCmdUDP,
			Addr{Host: "8.8.8.8", IP: netip.MustParseAddr("8.8.8.8"), Port: 53},
			"00123456789abcdef0123456789abcdef0000200350108080808",
		},
		{
			"tcp-ipv6", vlessCmdTCP,
			Addr{Host: "2606:2800:220:1:248:1893:25c8:1946", IP: netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"), Port: 443},
			"00123456789abcdef0123456789abcdef0000101bb0326062800022000010248189325c81946",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := encodeVLESSRequestHeader(uid, tc.cmd, tc.target)
			if err != nil {
				t.Fatalf("encodeVLESSRequestHeader: %v", err)
			}
			if !bytes.Equal(got, mustHex(t, tc.want)) {
				t.Fatalf("golden mismatch: got %x, want %s", got, tc.want)
			}
		})
	}
}

func TestVLESSMalformedResponseHeader(t *testing.T) {
	// Wrong version byte in the response header must be rejected as auth failure.
	badVer := &vlessConn{Conn: &bufConn{r: bytes.NewReader([]byte{0x01, 0x00, 'x'})}}
	if _, err := badVer.Read(make([]byte, 8)); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("bad version: got %v, want ErrAuthFailed", err)
	}

	// addonsLen promises 5 bytes but the stream ends after 2.
	trunc := &vlessConn{Conn: &bufConn{r: bytes.NewReader([]byte{0x00, 0x05, 'a', 'b'})}}
	if _, err := trunc.Read(make([]byte, 8)); err == nil {
		t.Fatal("truncated addons must fail")
	}

	// UDP: declared datagram length exceeds the remaining stream.
	longLen := &vlessUDPConn{conn: &bufConn{r: bytes.NewReader([]byte{0xff, 0xff, 'a', 'b', 'c'})}}
	if _, _, err := longLen.ReadFromAddr(make([]byte, 8)); err == nil {
		t.Fatal("over-long datagram length must fail")
	}
}

// --- VMess: CmdKey, nested KDF, AEAD envelope, response header verify, negatives ---

func TestVMessGoldenVectors(t *testing.T) {
	const uuidStr = "a1b2c3d4-e5f6-4789-abcd-ef0123456789"

	d, err := NewVMessDialer("vm-golden", "127.0.0.1:1", uuidStr, "aes-128-gcm", config.TLSConfig{}, nil, true, 0, nil)
	if err != nil {
		t.Fatalf("NewVMessDialer: %v", err)
	}

	// Golden 1: CmdKey = MD5(UUID || "c48619fe-8f02-49e0-b9e9-edf763e17e21").
	if want := mustHex(t, "95bb29c8183b1dc93a87d5d6345c4de5"); !bytes.Equal(d.cmdKey[:], want) {
		t.Fatalf("cmdKey: got %x, want %x", d.cmdKey, want)
	}

	// Golden 2: nested HMAC-SHA256 KDF output for the AuthID path
	// (pins base salt "VMess AEAD KDF" + path "AES Auth ID Encryption").
	if want := mustHex(t, "33987c422fde54525e105522cea040ce"); !bytes.Equal(vmessKDF(d.cmdKey[:], vmessKDFSaltAuthID)[:16], want) {
		t.Fatalf("kdf(authid): got %x, want %x", vmessKDF(d.cmdKey[:], vmessKDFSaltAuthID)[:16], want)
	}

	// Golden 3: AuthID(16) || AEAD_Len(18) || ConnNonce(8) || AEAD_Header envelope.
	authID := mustHex(t, "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
	connNonce := mustHex(t, "0102030405060708")
	headerPlain := mustHex(t, "0111223344")
	env, err := vmessSealAEADRequestHeader(d.cmdKey[:], authID, connNonce, headerPlain)
	if err != nil {
		t.Fatalf("vmessSealAEADRequestHeader: %v", err)
	}
	wantEnv := mustHex(t, "a0a1a2a3a4a5a6a7a8a9aaabacadaeafcc19a6b88ad39b962703644ed657bab47498010203040506070854cb9245155de05809aa0ca459fcdf24701ca4cc17")
	if !bytes.Equal(env, wantEnv) {
		t.Fatalf("envelope: got %x, want %x", env, wantEnv)
	}
}

func TestVMessAuthIDStructure(t *testing.T) {
	const uuidStr = "a1b2c3d4-e5f6-4789-abcd-ef0123456789"
	d, err := NewVMessDialer("vm-authid", "127.0.0.1:1", uuidStr, "aes-128-gcm", config.TLSConfig{}, nil, true, 0, nil)
	if err != nil {
		t.Fatalf("NewVMessDialer: %v", err)
	}

	const fixedUnix = int64(1767000000)
	authID, err := vmessCreateAuthID(d.cmdKey[:], fixedUnix)
	if err != nil {
		t.Fatalf("vmessCreateAuthID: %v", err)
	}
	if len(authID) != 16 {
		t.Fatalf("authID len %d, want 16", len(authID))
	}

	// Decrypt with the (golden-verified) AuthID AES key and check the spec layout:
	// timestamp(8) || random(4) || crc32(timestamp||random)(4).
	key := vmessKDF(d.cmdKey[:], vmessKDFSaltAuthID)[:16]
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	var plain [16]byte
	blk.Decrypt(plain[:], authID)
	if binary.BigEndian.Uint64(plain[0:8]) != uint64(fixedUnix) {
		t.Fatalf("authID timestamp: got %d, want %d", binary.BigEndian.Uint64(plain[0:8]), fixedUnix)
	}
	if crc32.ChecksumIEEE(plain[0:12]) != binary.BigEndian.Uint32(plain[12:16]) {
		t.Fatal("authID crc32 mismatch")
	}
}

// goldenVMessResponseWire builds spec-shaped VMess AEAD response wire bytes:
// encLen(18) || encHeader(4+16) || maskedLen(2) || sealedChunk, for the
// response header-verification tests below.
func goldenVMessResponseWire(t *testing.T, respKey, respIV []byte, respAuth byte, payload []byte) []byte {
	t.Helper()
	hdrPlain := []byte{respAuth, 0x00, 0x00, 0x00}
	var rlPlain [2]byte
	binary.BigEndian.PutUint16(rlPlain[:], uint16(len(hdrPlain)))

	rlBlk, err := aes.NewCipher(vmessKDF(respKey, vmessKDFSaltRespLenKey)[:16])
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	rlGCM, _ := cipher.NewGCM(rlBlk)
	encLen := rlGCM.Seal(nil, vmessKDF(respIV, vmessKDFSaltRespLenIV)[:12], rlPlain[:], nil)

	rhBlk, err := aes.NewCipher(vmessKDF(respKey, vmessKDFSaltRespHeaderKey)[:16])
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	rhGCM, _ := cipher.NewGCM(rhBlk)
	encHdr := rhGCM.Seal(nil, vmessKDF(respIV, vmessKDFSaltRespHeaderIV)[:12], hdrPlain, nil)

	mask := sha3.NewShake128()
	_, _ = mask.Write(respIV)
	aead, err := vmessBuildBodyAEAD(vmessSecAES128GCM, respKey)
	if err != nil {
		t.Fatalf("body aead: %v", err)
	}
	sealed := aead.Seal(nil, vmessChunkNonce(0, respIV), payload, nil)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(sealed))^nextShakeMask(mask))

	var wire bytes.Buffer
	wire.Write(encLen)
	wire.Write(encHdr)
	wire.Write(lb[:])
	wire.Write(sealed)
	return wire.Bytes()
}

func newGoldenVMessConn(t *testing.T, wire []byte, respKey, respIV [16]byte, respAuth byte) *vmessConn {
	t.Helper()
	rAEAD, err := vmessBuildBodyAEAD(vmessSecAES128GCM, respKey[:])
	if err != nil {
		t.Fatalf("body aead: %v", err)
	}
	rMask := sha3.NewShake128()
	_, _ = rMask.Write(respIV[:])
	return &vmessConn{
		Conn:     &bufConn{r: bytes.NewReader(wire)},
		security: vmessSecAES128GCM,
		respKey:  respKey,
		respIV:   respIV,
		respAuth: respAuth,
		rAEAD:    rAEAD,
		rMask:    rMask,
	}
}

func TestVMessResponseHeaderGoldenAndNegatives(t *testing.T) {
	respKey := [16]byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	respIV := [16]byte{0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}
	const respAuth byte = 0x77

	// Golden wire bytes (frozen): header plaintext {0x77,00,00,00} + body "pong".
	wire := mustHex(t, "372c3ff38799d24b9f3ede5bc797f1823b814a10912f9d546d1a0516d824c5a3bf130954cde5e49cac63f09f216d3bbd68dae8fb14f5e57755935c35")

	// Happy path: header verifies, respAuth matches, body decrypts to "pong".
	c := newGoldenVMessConn(t, wire, respKey, respIV, respAuth)
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read golden response: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("golden body: got %q, want %q", string(got), "pong")
	}

	// Negative 1: tampered auth tag in the encrypted length field.
	tampered := append([]byte{}, wire...)
	tampered[10] ^= 0x01
	if _, err := newGoldenVMessConn(t, tampered, respKey, respIV, respAuth).Read(make([]byte, 64)); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("tampered len tag: got %v, want ErrAuthFailed", err)
	}

	// Negative 2: response auth byte mismatch (server answered for another request).
	wrongAuth := goldenVMessResponseWire(t, respKey[:], respIV[:], 0x99, []byte("pong"))
	if _, err := newGoldenVMessConn(t, wrongAuth, respKey, respIV, respAuth).Read(make([]byte, 64)); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("respAuth mismatch: got %v, want ErrAuthFailed", err)
	}

	// Negative 3: truncated stream (header envelope cut short).
	if _, err := newGoldenVMessConn(t, wire[:20], respKey, respIV, respAuth).Read(make([]byte, 64)); err == nil {
		t.Fatal("truncated envelope must fail")
	}

	// Negative 4: chunk length below the AEAD overhead ("invalid chunk length").
	hdrOnly := wire[:38] // encLen(18) + encHdr(20)
	mask := sha3.NewShake128()
	_, _ = mask.Write(respIV[:])
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(5)^nextShakeMask(mask))
	underLen := append(append([]byte{}, hdrOnly...), append(lb[:], []byte("12345")...)...)
	if _, err := newGoldenVMessConn(t, underLen, respKey, respIV, respAuth).Read(make([]byte, 64)); err == nil {
		t.Fatal("under-length chunk must fail")
	}
}
