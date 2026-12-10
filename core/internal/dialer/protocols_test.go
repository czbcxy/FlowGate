package dialer

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/sha3"

	"flowgate.local/core/internal/config"
)

func generateLoopbackTLSCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost", "trojan.test.local", "vless.test.local", "vmess.test.local"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestShadowsocksAEADTCPEndToEnd(t *testing.T) {
	ciphers := []string{"aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"}
	const password = "clean-room-ss-password-!@#"

	for _, cipherName := range ciphers {
		t.Run(cipherName, func(t *testing.T) {
			spec, err := lookupSSCipher(cipherName)
			if err != nil {
				t.Fatalf("lookupSSCipher: %v", err)
			}
			masterKey := evpBytesToKey(password, spec.keySize)

			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			gotTargetCh := make(chan Addr, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()

				// Read client salt and decrypt first chunk (target address).
				clientSalt := make([]byte, spec.saltSize)
				if _, err := io.ReadFull(conn, clientSalt); err != nil {
					return
				}
				cSubkey, _ := deriveSSSubkey(masterKey, clientSalt, spec.keySize)
				rAEAD, _ := spec.newAEAD(cSubkey)
				rNonce := make([]byte, rAEAD.NonceSize())

				readChunk := func() ([]byte, error) {
					encLen := make([]byte, 2+rAEAD.Overhead())
					if _, err := io.ReadFull(conn, encLen); err != nil {
						return nil, err
					}
					lp, err := rAEAD.Open(nil, rNonce, encLen, nil)
					if err != nil {
						return nil, err
					}
					incrementLittleEndianNonce(rNonce)
					plen := int(binary.BigEndian.Uint16(lp)) & ssMaxChunkPayload
					encP := make([]byte, plen+rAEAD.Overhead())
					if _, err := io.ReadFull(conn, encP); err != nil {
						return nil, err
					}
					p, err := rAEAD.Open(nil, rNonce, encP, nil)
					if err != nil {
						return nil, err
					}
					incrementLittleEndianNonce(rNonce)
					return p, nil
				}

				firstPlain, err := readChunk()
				if err != nil {
					return
				}
				dst, hdrLen, err := decodeSOCKS5AddrSlice(firstPlain)
				if err != nil {
					return
				}
				gotTargetCh <- dst

				payload := append([]byte(nil), firstPlain[hdrLen:]...)
				if len(payload) == 0 {
					payload, err = readChunk()
					if err != nil {
						return
					}
				}

				// Server encrypts response with fresh salt + HKDF subkey.
				srvSalt := make([]byte, spec.saltSize)
				_, _ = io.ReadFull(rand.Reader, srvSalt)
				sSubkey, _ := deriveSSSubkey(masterKey, srvSalt, spec.keySize)
				wAEAD, _ := spec.newAEAD(sSubkey)
				wNonce := make([]byte, wAEAD.NonceSize())

				reply := append([]byte("ss-echo:"), payload...)
				var lp [2]byte
				binary.BigEndian.PutUint16(lp[:], uint16(len(reply)))
				encLen := wAEAD.Seal(nil, wNonce, lp[:], nil)
				incrementLittleEndianNonce(wNonce)
				encBody := wAEAD.Seal(nil, wNonce, reply, nil)
				incrementLittleEndianNonce(wNonce)

				var out bytes.Buffer
				out.Write(srvSalt)
				out.Write(encLen)
				out.Write(encBody)
				_, _ = conn.Write(out.Bytes())
			}()

			direct := NewDirectDialer("DIRECT", nil, 3*time.Second)
			d, err := NewShadowsocksDialer("ss-1", ln.Addr().String(), cipherName, password, true, false, 3*time.Second, direct)
			if err != nil {
				t.Fatalf("NewShadowsocksDialer: %v", err)
			}

			wantTarget := Addr{Host: "example.org", Port: 443}
			conn, err := d.DialTCP(context.Background(), wantTarget)
			if err != nil {
				t.Fatalf("DialTCP: %v", err)
			}
			defer conn.Close()

			msg := []byte("hello-flowgate-shadowsocks")
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write: %v", err)
			}
			reply := make([]byte, len("ss-echo:")+len(msg))
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if string(reply) != "ss-echo:hello-flowgate-shadowsocks" {
				t.Fatalf("unexpected echo: %q", string(reply))
			}

			gotTarget := <-gotTargetCh
			if gotTarget.Host != wantTarget.Host || gotTarget.Port != wantTarget.Port {
				t.Fatalf("server decoded target %+v, want %+v", gotTarget, wantTarget)
			}
		})
	}
}

func TestShadowsocksAEADUDPEndToEnd(t *testing.T) {
	const password = "ss-udp-secret-password"
	spec, _ := lookupSSCipher("chacha20-poly1305")
	masterKey := evpBytesToKey(password, spec.keySize)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 4096)
		n, raddr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		salt := buf[:spec.saltSize]
		ct := buf[spec.saltSize:n]
		subkey, _ := deriveSSSubkey(masterKey, salt, spec.keySize)
		aead, _ := spec.newAEAD(subkey)
		zeroNonce := make([]byte, aead.NonceSize())
		plain, err := aead.Open(nil, zeroNonce, ct, nil)
		if err != nil {
			return
		}
		dst, hdrLen, err := decodeSOCKS5AddrSlice(plain)
		if err != nil {
			return
		}
		replyPayload := append([]byte("udp-ack:"), plain[hdrLen:]...)
		addrBytes, _ := encodeSOCKS5Addr(dst)
		respPlain := append(addrBytes, replyPayload...)

		srvSalt := make([]byte, spec.saltSize)
		_, _ = io.ReadFull(rand.Reader, srvSalt)
		srvSub, _ := deriveSSSubkey(masterKey, srvSalt, spec.keySize)
		srvAEAD, _ := spec.newAEAD(srvSub)
		sealed := srvAEAD.Seal(srvSalt, zeroNonce, respPlain, nil)
		_, _ = pc.WriteTo(sealed, raddr)
	}()

	direct := NewDirectDialer("DIRECT", nil, 3*time.Second)
	d, err := NewShadowsocksDialer("ss-udp", pc.LocalAddr().String(), "chacha20-poly1305", password, true, false, 3*time.Second, direct)
	if err != nil {
		t.Fatalf("NewShadowsocksDialer: %v", err)
	}
	dst := Addr{Host: "1.1.1.1", IP: netip.MustParseAddr("1.1.1.1"), Port: 53}
	uc, err := d.DialUDP(context.Background(), dst)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := uc.WriteToAddr([]byte("dns-query"), dst); err != nil {
		t.Fatalf("WriteToAddr: %v", err)
	}
	out := make([]byte, 256)
	n, src, err := uc.ReadFromAddr(out)
	if err != nil {
		t.Fatalf("ReadFromAddr: %v", err)
	}
	if string(out[:n]) != "udp-ack:dns-query" {
		t.Fatalf("unexpected udp reply %q", string(out[:n]))
	}
	if src.Host != "1.1.1.1" || src.Port != 53 {
		t.Fatalf("unexpected udp src %+v", src)
	}
}

func TestTrojanTLSAndWebSocketEndToEnd(t *testing.T) {
	const password = "trojan-super-secret"
	wantHash := sha256.Sum224([]byte(password))
	wantHashHex := hex.EncodeToString(wantHash[:])
	cert := generateLoopbackTLSCert(t)

	t.Run("TLS", func(t *testing.T) {
		ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		})
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		defer ln.Close()

		gotTargetCh := make(chan Addr, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()

			hdrHash := make([]byte, 58)
			if _, err := io.ReadFull(conn, hdrHash); err != nil {
				return
			}
			if string(hdrHash[:56]) != wantHashHex || string(hdrHash[56:58]) != "\r\n" {
				return
			}
			var cmdAtyp [2]byte
			if _, err := io.ReadFull(conn, cmdAtyp[:]); err != nil {
				return
			}
			dst, err := readSOCKS5Addr(conn, cmdAtyp[1])
			if err != nil {
				return
			}
			var crlf [2]byte
			if _, err := io.ReadFull(conn, crlf[:]); err != nil || string(crlf[:]) != "\r\n" {
				return
			}
			gotTargetCh <- dst

			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			_, _ = conn.Write(append([]byte("trojan-ok:"), buf[:n]...))
		}()

		direct := NewDirectDialer("DIRECT", nil, 3*time.Second)
		d, err := NewTrojanDialer(
			"tr-1",
			ln.Addr().String(),
			password,
			config.TLSConfig{Enabled: true, ServerName: "trojan.test.local", InsecureSkipVerify: true},
			nil,
			false,
			true,
			3*time.Second,
			direct,
		)
		if err != nil {
			t.Fatalf("NewTrojanDialer: %v", err)
		}

		wantTarget := Addr{Host: "api.github.com", Port: 443}
		conn, err := d.DialTCP(context.Background(), wantTarget)
		if err != nil {
			t.Fatalf("DialTCP: %v", err)
		}
		defer conn.Close()

		if _, err := conn.Write([]byte("ping-trojan")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		resp := make([]byte, len("trojan-ok:ping-trojan"))
		if _, err := io.ReadFull(conn, resp); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		if string(resp) != "trojan-ok:ping-trojan" {
			t.Fatalf("unexpected trojan reply: %q", string(resp))
		}
		gotTarget := <-gotTargetCh
		if gotTarget.Host != wantTarget.Host || gotTarget.Port != wantTarget.Port {
			t.Fatalf("decoded target %+v, want %+v", gotTarget, wantTarget)
		}
	})

	t.Run("TLS+WebSocket", func(t *testing.T) {
		upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
		mux := http.NewServeMux()
		mux.HandleFunc("/trojan-ws", func(w http.ResponseWriter, r *http.Request) {
			ws, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer ws.Close()
			c := &wsNetConn{ws: ws}
			hdrHash := make([]byte, 58)
			if _, err := io.ReadFull(c, hdrHash); err != nil || string(hdrHash[:56]) != wantHashHex {
				return
			}
			var cmdAtyp [2]byte
			if _, err := io.ReadFull(c, cmdAtyp[:]); err != nil {
				return
			}
			if _, err := readSOCKS5Addr(c, cmdAtyp[1]); err != nil {
				return
			}
			var crlf [2]byte
			_, _ = io.ReadFull(c, crlf[:])
			buf := make([]byte, 64)
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			_, _ = c.Write(append([]byte("trojan-ws:"), buf[:n]...))
		})

		rawLn, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
		if err != nil {
			t.Fatalf("tls.Listen: %v", err)
		}
		srv := &http.Server{Handler: mux}
		go func() { _ = srv.Serve(rawLn) }()
		defer srv.Close()

		direct := NewDirectDialer("DIRECT", nil, 3*time.Second)
		d, err := NewTrojanDialer(
			"tr-ws",
			rawLn.Addr().String(),
			password,
			config.TLSConfig{Enabled: true, ServerName: "trojan.test.local", InsecureSkipVerify: true},
			&config.TransportConfig{Type: config.TransportWS, Path: "/trojan-ws", Host: "trojan.test.local"},
			false,
			true,
			3*time.Second,
			direct,
		)
		if err != nil {
			t.Fatalf("NewTrojanDialer ws: %v", err)
		}
		conn, err := d.DialTCP(context.Background(), Addr{Host: "example.com", Port: 443})
		if err != nil {
			t.Fatalf("DialTCP ws: %v", err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("ws-hello"))
		resp := make([]byte, len("trojan-ws:ws-hello"))
		if _, err := io.ReadFull(conn, resp); err != nil {
			t.Fatalf("ReadFull ws: %v", err)
		}
		if string(resp) != "trojan-ws:ws-hello" {
			t.Fatalf("unexpected ws reply: %q", string(resp))
		}
	})
}

func TestVLESSTLSAndWSEndToEnd(t *testing.T) {
	const uuidStr = "12345678-9abc-def0-1234-56789abcdef0"
	wantUUID, _ := config.ParseUUID(uuidStr)
	cert := generateLoopbackTLSCert(t)

	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	gotTargetCh := make(chan Addr, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		var ver [1]byte
		var uid [16]byte
		var addonsLen [1]byte
		var cmdPortAtyp [4]byte
		if _, err := io.ReadFull(conn, ver[:]); err != nil || ver[0] != 0x00 {
			return
		}
		if _, err := io.ReadFull(conn, uid[:]); err != nil || uid != wantUUID {
			return
		}
		if _, err := io.ReadFull(conn, addonsLen[:]); err != nil {
			return
		}
		if addonsLen[0] > 0 {
			_, _ = io.ReadFull(conn, make([]byte, addonsLen[0]))
		}
		if _, err := io.ReadFull(conn, cmdPortAtyp[:]); err != nil {
			return
		}
		port := binary.BigEndian.Uint16(cmdPortAtyp[1:3])
		var host string
		switch cmdPortAtyp[3] {
		case vlessAtypDomain:
			var dl [1]byte
			_, _ = io.ReadFull(conn, dl[:])
			db := make([]byte, dl[0])
			_, _ = io.ReadFull(conn, db)
			host = string(db)
		case vlessAtypIPv4:
			var b [4]byte
			_, _ = io.ReadFull(conn, b[:])
			host = netip.AddrFrom4(b).String()
		}
		gotTargetCh <- Addr{Host: host, Port: port}

		// Send VLESS v0 response header (version=0x00, addonsLen=0x00) + echoed payload.
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		_, _ = conn.Write(append([]byte{0x00, 0x00}, append([]byte("vless-ok:"), buf[:n]...)...))
	}()

	direct := NewDirectDialer("DIRECT", nil, 3*time.Second)
	d, err := NewVLESSDialer(
		"vl-1",
		ln.Addr().String(),
		uuidStr,
		config.TLSConfig{Enabled: true, ServerName: "vless.test.local", InsecureSkipVerify: true},
		nil,
		false,
		true,
		3*time.Second,
		direct,
	)
	if err != nil {
		t.Fatalf("NewVLESSDialer: %v", err)
	}

	wantTarget := Addr{Host: "golang.org", Port: 443}
	conn, err := d.DialTCP(context.Background(), wantTarget)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello-vless")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	resp := make([]byte, len("vless-ok:hello-vless"))
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(resp) != "vless-ok:hello-vless" {
		t.Fatalf("unexpected vless reply: %q", string(resp))
	}
	gotTarget := <-gotTargetCh
	if gotTarget.Host != wantTarget.Host || gotTarget.Port != wantTarget.Port {
		t.Fatalf("server decoded target %+v, want %+v", gotTarget, wantTarget)
	}
}

// Regression test for the VLESS UDP first-datagram misalignment: the server
// response header (version + addons) must be consumed before the first
// [u16 len][payload] frame, identical to the TCP path's lazy consumption.
func TestVLESSUDPEndToEnd(t *testing.T) {
	const uuidStr = "12345678-9abc-def0-1234-56789abcdef0"
	wantUUID, _ := config.ParseUUID(uuidStr)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	gotTargetCh := make(chan Addr, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer conn.Close()

		// Parse request header: ver || uuid || addonsLen || cmd || port || atyp || addr.
		var ver [1]byte
		var uid [16]byte
		var addonsLen [1]byte
		var cmdPortAtyp [4]byte
		if _, err := io.ReadFull(conn, ver[:]); err != nil || ver[0] != 0x00 {
			srvErrCh <- fmt.Errorf("ver read: %v ver=%x", err, ver[0])
			return
		}
		if _, err := io.ReadFull(conn, uid[:]); err != nil || uid != wantUUID {
			srvErrCh <- fmt.Errorf("uid read: %v uid=%x", err, uid)
			return
		}
		if _, err := io.ReadFull(conn, addonsLen[:]); err != nil {
			srvErrCh <- fmt.Errorf("addonsLen read: %v", err)
			return
		}
		if addonsLen[0] > 0 {
			_, _ = io.ReadFull(conn, make([]byte, addonsLen[0]))
		}
		if _, err := io.ReadFull(conn, cmdPortAtyp[:]); err != nil || cmdPortAtyp[0] != vlessCmdUDP {
			srvErrCh <- fmt.Errorf("cmd read: %v cmdPortAtyp=%x", err, cmdPortAtyp)
			return
		}
		port := binary.BigEndian.Uint16(cmdPortAtyp[1:3])
		var host string
		switch cmdPortAtyp[3] {
		case vlessAtypIPv4:
			var b [4]byte
			_, _ = io.ReadFull(conn, b[:])
			host = netip.AddrFrom4(b).String()
		case vlessAtypDomain:
			var dl [1]byte
			_, _ = io.ReadFull(conn, dl[:])
			db := make([]byte, dl[0])
			_, _ = io.ReadFull(conn, db)
			host = string(db)
		}
		gotTargetCh <- Addr{Host: host, Port: port}

		// Read the client's first UDP frame [u16 len][payload].
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			srvErrCh <- fmt.Errorf("frame len read: %v", err)
			return
		}
		payload := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
		if _, err := io.ReadFull(conn, payload); err != nil {
			srvErrCh <- fmt.Errorf("frame payload read: %v", err)
			return
		}

		// Reply: response header with NON-zero addons (0x00 || 0x02 || 2 addon bytes)
		// followed by the echo datagram frame.
		reply := append([]byte("vless-udp-ack:"), payload...)
		var out bytes.Buffer
		out.Write([]byte{0x00, 0x02, 0xAA, 0xBB})
		var rb [2]byte
		binary.BigEndian.PutUint16(rb[:], uint16(len(reply)))
		out.Write(rb[:])
		out.Write(reply)
		_, _ = conn.Write(out.Bytes())
		srvErrCh <- nil
	}()

	direct := NewDirectDialer("DIRECT", nil, 3*time.Second)
	d, err := NewVLESSDialer(
		"vl-udp",
		ln.Addr().String(),
		uuidStr,
		config.TLSConfig{},
		nil,
		true,
		false,
		3*time.Second,
		direct,
	)
	if err != nil {
		t.Fatalf("NewVLESSDialer: %v", err)
	}

	dst := Addr{Host: "8.8.8.8", IP: netip.MustParseAddr("8.8.8.8"), Port: 53}
	uc, err := d.DialUDP(context.Background(), dst)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := uc.WriteToAddr([]byte("dns-query"), dst); err != nil {
		t.Fatalf("WriteToAddr: %v", err)
	}
	buf := make([]byte, 256)
	n, src, err := uc.ReadFromAddr(buf)
	if err != nil {
		select {
		case srvErr := <-srvErrCh:
			t.Fatalf("ReadFromAddr: %v (server: %v)", err, srvErr)
		default:
			t.Fatalf("ReadFromAddr: %v", err)
		}
	}
	if string(buf[:n]) != "vless-udp-ack:dns-query" {
		t.Fatalf("unexpected udp reply %q", string(buf[:n]))
	}
	if src.Host != "8.8.8.8" || src.Port != 53 {
		t.Fatalf("unexpected udp src %+v", src)
	}

	gotTarget := <-gotTargetCh
	if gotTarget.Host != dst.Host || gotTarget.Port != dst.Port {
		t.Fatalf("server decoded target %+v, want %+v", gotTarget, dst)
	}
}

func TestVMessAEADEndToEnd(t *testing.T) {
	const uuidStr = "a1b2c3d4-e5f6-4789-abcd-ef0123456789"
	uid, _ := config.ParseUUID(uuidStr)

	ciphers := []string{"aes-128-gcm", "chacha20-poly1305"}
	for _, cipherName := range ciphers {
		t.Run(cipherName, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			// Compute expected server CmdKey = MD5(UUID || magic).
			dTmp, err := NewVMessDialer("tmp", ln.Addr().String(), uuidStr, cipherName, config.TLSConfig{}, nil, true, 3*time.Second, nil)
			if err != nil {
				t.Fatalf("NewVMessDialer: %v", err)
			}
			cmdKey := dTmp.cmdKey[:]

			gotTargetCh := make(chan Addr, 1)
			errCh := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()

				// 1. Read AuthID(16) || EncLen(18) || ConnNonce(8).
				var prefix [42]byte
				if _, err := io.ReadFull(conn, prefix[:]); err != nil {
					errCh <- err
					return
				}
				authID := prefix[0:16]
				encLen := prefix[16:34]
				connNonce := prefix[34:42]

				// Verify AuthID decrypts and CRC32 matches.
				authKey := vmessKDF(cmdKey, vmessKDFSaltAuthID)[:16]
				authBlk, _ := aes.NewCipher(authKey)
				var authPlain [16]byte
				authBlk.Decrypt(authPlain[:], authID)
				if crc32.ChecksumIEEE(authPlain[:12]) != binary.BigEndian.Uint32(authPlain[12:16]) {
					errCh <- fmt.Errorf("authID crc32 mismatch for uuid %x", uid)
					return
				}

				// Decrypt header length.
				lenKey := vmessKDF(cmdKey, vmessKDFSaltHeaderLenKey, authID, connNonce)[:16]
				lenIV := vmessKDF(cmdKey, vmessKDFSaltHeaderLenIV, authID, connNonce)[:12]
				lenBlk, _ := aes.NewCipher(lenKey)
				lenGCM, _ := cipher.NewGCM(lenBlk)
				lenPlain, err := lenGCM.Open(nil, lenIV, encLen, authID)
				if err != nil {
					errCh <- fmt.Errorf("open header len: %w", err)
					return
				}
				hdrLen := int(binary.BigEndian.Uint16(lenPlain))

				encHdr := make([]byte, hdrLen+16)
				if _, err := io.ReadFull(conn, encHdr); err != nil {
					errCh <- err
					return
				}
				hdrKey := vmessKDF(cmdKey, vmessKDFSaltHeaderKey, authID, connNonce)[:16]
				hdrIV := vmessKDF(cmdKey, vmessKDFSaltHeaderIV, authID, connNonce)[:12]
				hdrBlk, _ := aes.NewCipher(hdrKey)
				hdrGCM, _ := cipher.NewGCM(hdrBlk)
				hdrPlain, err := hdrGCM.Open(nil, hdrIV, encHdr, authID)
				if err != nil {
					errCh <- fmt.Errorf("open header: %w", err)
					return
				}

				// Verify FNV1a-32 checksum.
				fnvCheck := fnv.New32a()
				_, _ = fnvCheck.Write(hdrPlain[:len(hdrPlain)-4])
				if fnvCheck.Sum32() != binary.BigEndian.Uint32(hdrPlain[len(hdrPlain)-4:]) {
					errCh <- fmt.Errorf("header fnv32 mismatch")
					return
				}

				bodyIV := hdrPlain[1:17]
				bodyKey := hdrPlain[17:33]
				respAuth := hdrPlain[33]
				sec := hdrPlain[35] & 0x0F
				port := binary.BigEndian.Uint16(hdrPlain[38:40])
				atyp := hdrPlain[40]
				var host string
				if atyp == vlessAtypDomain {
					dlen := int(hdrPlain[41])
					host = string(hdrPlain[42 : 42+dlen])
				}
				gotTargetCh <- Addr{Host: host, Port: port}

				// Read one masked AEAD body chunk from client.
				cMask := sha3.NewShake128()
				_, _ = cMask.Write(bodyIV)
				cAEAD, _ := vmessBuildBodyAEAD(sec, bodyKey)

				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					errCh <- err
					return
				}
				chunkLen := int(binary.BigEndian.Uint16(lb[:]) ^ nextShakeMask(cMask))
				encChunk := make([]byte, chunkLen)
				if _, err := io.ReadFull(conn, encChunk); err != nil {
					errCh <- err
					return
				}
				clientMsg, err := cAEAD.Open(nil, vmessChunkNonce(0, bodyIV), encChunk, nil)
				if err != nil {
					errCh <- fmt.Errorf("open client chunk: %w", err)
					return
				}

				// Send AEAD response header + one AEAD response chunk.
				rKeySum := sha256.Sum256(bodyKey)
				rIVSum := sha256.Sum256(bodyIV)
				respKey := rKeySum[:16]
				respIV := rIVSum[:16]

				respHdrPlain := []byte{respAuth, 0x00, 0x00, 0x00}
				var rlPlain [2]byte
				binary.BigEndian.PutUint16(rlPlain[:], uint16(len(respHdrPlain)))

				rlKey := vmessKDF(respKey, vmessKDFSaltRespLenKey)[:16]
				rlIV := vmessKDF(respIV, vmessKDFSaltRespLenIV)[:12]
				rlBlk, _ := aes.NewCipher(rlKey)
				rlGCM, _ := cipher.NewGCM(rlBlk)
				encRespLen := rlGCM.Seal(nil, rlIV, rlPlain[:], nil)

				rhKey := vmessKDF(respKey, vmessKDFSaltRespHeaderKey)[:16]
				rhIV := vmessKDF(respIV, vmessKDFSaltRespHeaderIV)[:12]
				rhBlk, _ := aes.NewCipher(rhKey)
				rhGCM, _ := cipher.NewGCM(rhBlk)
				encRespHdr := rhGCM.Seal(nil, rhIV, respHdrPlain, nil)

				sMask := sha3.NewShake128()
				_, _ = sMask.Write(respIV)
				sAEAD, _ := vmessBuildBodyAEAD(sec, respKey)
				replyBody := append([]byte("vmess-aead:"), clientMsg...)
				sealedBody := sAEAD.Seal(nil, vmessChunkNonce(0, respIV), replyBody, nil)
				var slb [2]byte
				binary.BigEndian.PutUint16(slb[:], uint16(len(sealedBody))^nextShakeMask(sMask))

				var wire bytes.Buffer
				wire.Write(encRespLen)
				wire.Write(encRespHdr)
				wire.Write(slb[:])
				wire.Write(sealedBody)
				_, _ = conn.Write(wire.Bytes())
				errCh <- nil
			}()

			direct := NewDirectDialer("DIRECT", nil, 3*time.Second)
			d, err := NewVMessDialer("vm-1", ln.Addr().String(), uuidStr, cipherName, config.TLSConfig{}, nil, true, 3*time.Second, direct)
			if err != nil {
				t.Fatalf("NewVMessDialer: %v", err)
			}

			wantTarget := Addr{Host: "vmess.target.example", Port: 443}
			conn, err := d.DialTCP(context.Background(), wantTarget)
			if err != nil {
				t.Fatalf("DialTCP: %v", err)
			}
			defer conn.Close()

			if _, err := conn.Write([]byte("ping-vmess")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			reply := make([]byte, len("vmess-aead:ping-vmess"))
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if string(reply) != "vmess-aead:ping-vmess" {
				t.Fatalf("unexpected vmess reply: %q", string(reply))
			}

			if srvErr := <-errCh; srvErr != nil {
				t.Fatalf("mock vmess server error: %v", srvErr)
			}
			gotTarget := <-gotTargetCh
			if gotTarget.Host != wantTarget.Host || gotTarget.Port != wantTarget.Port {
				t.Fatalf("server decoded target %+v, want %+v", gotTarget, wantTarget)
			}
		})
	}
}

// ssWriteRawChunk encrypts one SS AEAD length+payload pair with a fresh salt and
// writes salt+encLen+encPayload onto w (test server side). Runs off-test
// goroutine, so it returns errors instead of calling t.Fatal.
func ssWriteRawChunk(w io.Writer, spec ssCipherSpec, masterKey []byte, lenVal uint16, payload []byte) error {
	salt := make([]byte, spec.saltSize)
	_, _ = io.ReadFull(rand.Reader, salt)
	subkey, err := deriveSSSubkey(masterKey, salt, spec.keySize)
	if err != nil {
		return err
	}
	aead, err := spec.newAEAD(subkey)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	var lp [2]byte
	binary.BigEndian.PutUint16(lp[:], lenVal)
	var out bytes.Buffer
	out.Write(salt)
	out.Write(aead.Seal(nil, nonce, lp[:], nil))
	incrementLittleEndianNonce(nonce)
	if len(payload) > 0 {
		out.Write(aead.Seal(nil, nonce, payload, nil))
	}
	_, err = w.Write(out.Bytes())
	return err
}

// P2 regression: a decrypted SS AEAD length field >0x3FFF must be rejected,
// not silently masked down to a smaller length.
func TestSSStreamRejectsOverLengthChunk(t *testing.T) {
	spec, err := lookupSSCipher("aes-256-gcm")
	if err != nil {
		t.Fatalf("lookupSSCipher: %v", err)
	}
	masterKey := evpBytesToKey("ss-overlen-pw", spec.keySize)

	c1, c2 := net.Pipe()
	defer c1.Close()
	go func() {
		defer c2.Close()
		_ = ssWriteRawChunk(c2, spec, masterKey, ssMaxChunkPayload+1, []byte("x"))
	}()

	conn := &ssStreamConn{Conn: c1, spec: spec, masterKey: masterKey}
	_, err = conn.Read(make([]byte, 256))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected over-length error, got %v", err)
	}
}

// P2: a zero-length SS AEAD chunk maps to io.EOF (documented spec semantics).
func TestSSStreamZeroLengthChunkIsEOF(t *testing.T) {
	spec, err := lookupSSCipher("aes-256-gcm")
	if err != nil {
		t.Fatalf("lookupSSCipher: %v", err)
	}
	masterKey := evpBytesToKey("ss-eof-pw", spec.keySize)

	c1, c2 := net.Pipe()
	defer c1.Close()
	go func() {
		defer c2.Close()
		_ = ssWriteRawChunk(c2, spec, masterKey, 0, nil)
	}()

	conn := &ssStreamConn{Conn: c1, spec: spec, masterKey: masterKey}
	if _, err := conn.Read(make([]byte, 64)); err != io.EOF {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}

type mockUDPConn struct {
	pkt       []byte
	delivered int
}

func (m *mockUDPConn) WriteToAddr(p []byte, _ Addr) (int, error) { return len(p), nil }
func (m *mockUDPConn) ReadFromAddr(buf []byte) (int, Addr, error) {
	if m.delivered > 0 {
		return 0, Addr{}, io.EOF
	}
	m.delivered++
	return copy(buf, m.pkt), Addr{}, nil
}
func (m *mockUDPConn) SetDeadline(time.Time) error { return nil }
func (m *mockUDPConn) Close() error                { return nil }

// P2 regression: an SS UDP payload larger than the caller's buffer must error
// instead of silently truncating.
func TestSSUDPRejectsOversizedPayload(t *testing.T) {
	spec, err := lookupSSCipher("chacha20-poly1305")
	if err != nil {
		t.Fatalf("lookupSSCipher: %v", err)
	}
	masterKey := evpBytesToKey("ss-udp-oversize", spec.keySize)

	// Build a valid packet: salt + AEAD(addr + oversized payload).
	salt := make([]byte, spec.saltSize)
	_, _ = io.ReadFull(rand.Reader, salt)
	subkey, err := deriveSSSubkey(masterKey, salt, spec.keySize)
	if err != nil {
		t.Fatalf("deriveSSSubkey: %v", err)
	}
	aead, err := spec.newAEAD(subkey)
	if err != nil {
		t.Fatalf("newAEAD: %v", err)
	}
	src := Addr{Host: "9.9.9.9", IP: netip.MustParseAddr("9.9.9.9"), Port: 443}
	addrBytes, err := encodeSOCKS5Addr(src)
	if err != nil {
		t.Fatalf("encodeSOCKS5Addr: %v", err)
	}
	plain := append(addrBytes, make([]byte, 1100)...) // 1100-byte payload
	zeroNonce := make([]byte, aead.NonceSize())
	pkt := aead.Seal(salt, zeroNonce, plain, nil)

	u := &ssUDPConn{udp: &mockUDPConn{pkt: pkt}, spec: spec, masterKey: masterKey}
	_, _, err = u.ReadFromAddr(make([]byte, 1024))
	if err == nil || !strings.Contains(err.Error(), "exceeds read buffer") {
		t.Fatalf("expected oversize error, got %v", err)
	}
}

// P2 regression: CRLF inside custom WS headers must be rejected before the
// HTTP upgrade request is written.
func TestWSTransportRejectsCRLFInHeaders(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	for _, headers := range []map[string]string{
		{"X-Token": "ok\r\nX-Injected: evil"},
		{"X-Bad\r\nName": "v"},
	} {
		_, err := upgradeWebSocket(context.Background(), c1, "example.com:443", false, &config.TransportConfig{
			Type:    config.TransportWS,
			Path:    "/p",
			Headers: headers,
		})
		if err == nil || !strings.Contains(err.Error(), "换行") {
			t.Fatalf("headers=%v: expected CRLF rejection, got %v", headers, err)
		}
	}
}
