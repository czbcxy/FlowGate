package dns

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"flowgate.local/core/internal/config"
)

func TestFakeIPPoolBidirectionalAndLRU(t *testing.T) {
	pool, err := NewFakeIPPool("198.18.0.0/15", 3)
	if err != nil {
		t.Fatalf("NewFakeIPPool: %v", err)
	}

	ipA := pool.Allocate("api.openai.com.")
	ipB := pool.Allocate("CLAUDE.AI")
	ipC := pool.Allocate("github.com")

	if !pool.Contains(ipA) || !pool.Contains(ipB) || !pool.Contains(ipC) {
		t.Fatalf("allocated IPs not inside 198.18.0.0/15: %v %v %v", ipA, ipB, ipC)
	}
	if ipA == ipB || ipB == ipC || ipA == ipC {
		t.Fatalf("expected distinct Fake-IPs, got %v %v %v", ipA, ipB, ipC)
	}

	// Idempotent forward lookup refreshes recency of api.openai.com.
	if got := pool.Allocate("api.openai.com"); got != ipA {
		t.Fatalf("expected idempotent IP %v, got %v", ipA, got)
	}
	if dom, ok := pool.Lookup(ipA); !ok || dom != "api.openai.com" {
		t.Fatalf("reverse lookup failed: got (%q, %v)", dom, ok)
	}

	// Adding 4th domain should evict LRU ("claude.ai") and reuse ipB.
	ipD := pool.Allocate("google.com")
	if ipD != ipB {
		t.Fatalf("expected LRU recycled IP %v, got %v", ipB, ipD)
	}
	if dom, ok := pool.Lookup(ipD); !ok || dom != "google.com" {
		t.Fatalf("reverse lookup after eviction failed: got (%q, %v)", dom, ok)
	}
	if pool.Len() != 3 {
		t.Fatalf("expected pool len 3, got %d", pool.Len())
	}

	// Concurrent stress test for -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ip := pool.Allocate("service.example.com")
				_, _ = pool.Lookup(ip)
			}
		}(i)
	}
	wg.Wait()
}

func captureRealTLSClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()

	var hello []byte
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		n, _ := s.Read(buf)
		hello = append([]byte(nil), buf[:n]...)
		_ = s.Close()
	}()

	tlsConn := tls.Client(c, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	_ = tlsConn.SetDeadline(time.Now().Add(time.Second))
	_ = tlsConn.Handshake()
	<-done
	if len(hello) < 10 {
		t.Fatalf("failed to capture TLS ClientHello")
	}
	return hello
}

func TestSniffTLSAndHTTP(t *testing.T) {
	hello := captureRealTLSClientHello(t, "api.anthropic.com")
	res := SniffTCP(hello, SniffOptions{TLSSNI: true, HTTPHost: true})
	if res.Protocol != "tls" || res.Domain != "api.anthropic.com" {
		t.Fatalf("TLS sniff mismatch: %+v", res)
	}

	httpReq := []byte("GET /v1/models HTTP/1.1\r\nHost: api.openai.com:443\r\nUser-Agent: flowgate\r\n\r\n")
	resHTTP := SniffTCP(httpReq, SniffOptions{TLSSNI: true, HTTPHost: true})
	if resHTTP.Protocol != "http" || resHTTP.Domain != "api.openai.com" {
		t.Fatalf("HTTP sniff mismatch: %+v", resHTTP)
	}
}

func TestSniffQUICInitialSNI(t *testing.T) {
	// Capture real TLS ClientHello record, strip 5-byte TLS record header -> raw handshake bytes.
	tlsRec := captureRealTLSClientHello(t, "quic.example.org")
	rawHandshake := tlsRec[5:]

	// Build a CRYPTO frame (type 0x06, offset 0, len varint, rawHandshake) + padding.
	var cryptoFrame bytes.Buffer
	cryptoFrame.WriteByte(0x06) // CRYPTO frame
	cryptoFrame.WriteByte(0x00) // offset = 0
	// 2-byte QUIC varint length (0x4000 | len)
	var lenB [2]byte
	binary.BigEndian.PutUint16(lenB[:], 0x4000|uint16(len(rawHandshake)))
	cryptoFrame.Write(lenB[:])
	cryptoFrame.Write(rawHandshake)
	for cryptoFrame.Len() < 64 {
		cryptoFrame.WriteByte(0x00) // PADDING
	}
	plaintext := cryptoFrame.Bytes()

	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	scid := []byte{0x01, 0x02, 0x03, 0x04}

	// Derive QUIC v1 Initial client keys per RFC 9001 Section 5.2.
	initialSecret := hkdfExtractSHA256(quicV1InitialSalt, dcid)
	clientSecret := hkdfExpandLabelSHA256(initialSecret, "client in", 32)
	key := hkdfExpandLabelSHA256(clientSecret, "quic key", 16)
	iv := hkdfExpandLabelSHA256(clientSecret, "quic iv", 12)
	hpKey := hkdfExpandLabelSHA256(clientSecret, "quic hp", 16)

	// Packet number = 2 (2 bytes: 0x00, 0x02) -> pnLen = 2 -> first byte low 2 bits = 0x01.
	pnBytes := []byte{0x00, 0x02}
	firstByte := byte(0xc0 | 0x01) // Long header + Fixed bit + Initial(00) + pnLen=2(01)

	var hdr bytes.Buffer
	hdr.WriteByte(firstByte)
	_ = binary.Write(&hdr, binary.BigEndian, quicVersion1)
	hdr.WriteByte(byte(len(dcid)))
	hdr.Write(dcid)
	hdr.WriteByte(byte(len(scid)))
	hdr.Write(scid)
	hdr.WriteByte(0x00) // token len = 0
	// Payload len = len(pnBytes) + len(plaintext) + 16(GCM tag)
	payloadLen := len(pnBytes) + len(plaintext) + 16
	binary.BigEndian.PutUint16(lenB[:], 0x4000|uint16(payloadLen))
	hdr.Write(lenB[:])
	pnOffset := hdr.Len()
	hdr.Write(pnBytes)
	unprotectedHeader := hdr.Bytes()

	nonce := make([]byte, 12)
	copy(nonce, iv)
	nonce[11] ^= 0x02

	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	ciphertext := gcm.Seal(nil, nonce, plaintext, unprotectedHeader)

	pkt := append(append([]byte(nil), unprotectedHeader...), ciphertext...)

	// Apply header protection (RFC 9001 Section 5.4).
	sample := pkt[pnOffset+4 : pnOffset+20]
	hpBlk, _ := aes.NewCipher(hpKey)
	mask := make([]byte, 16)
	hpBlk.Encrypt(mask, sample)
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOffset] ^= mask[1]
	pkt[pnOffset+1] ^= mask[2]

	res := SniffUDP(pkt, SniffOptions{QUICSNI: true})
	if res.Protocol != "quic" || res.Domain != "quic.example.org" {
		t.Fatalf("QUIC Initial SNI sniff mismatch: got %+v", res)
	}
}

func TestDNSRouterFakeIPDirectTCPAndDoH(t *testing.T) {
	// Start a local mock UDP DNS server for direct local-domain resolution.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			var q mdns.Msg
			if err := q.Unpack(buf[:n]); err != nil {
				continue
			}
			resp := new(mdns.Msg)
			resp.SetReply(&q)
			resp.Answer = []mdns.RR{
				&mdns.A{
					Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 30},
					A:   net.IPv4(192, 168, 1, 50),
				},
			}
			out, _ := resp.Pack()
			_, _ = udpConn.WriteTo(out, addr)
		}
	}()

	// Start a local mock RFC 1035 TCP DNS server for DNS-over-Proxy testing.
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				body := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(conn, body); err != nil {
					return
				}
				var q mdns.Msg
				if err := q.Unpack(body); err != nil {
					return
				}
				resp := new(mdns.Msg)
				resp.SetReply(&q)
				resp.Answer = []mdns.RR{
					&mdns.A{
						Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
						A:   net.IPv4(93, 184, 216, 34),
					},
				}
				out, _ := resp.Pack()
				frame := make([]byte, 2+len(out))
				binary.BigEndian.PutUint16(frame[0:2], uint16(len(out)))
				copy(frame[2:], out)
				_, _ = conn.Write(frame)
			}(c)
		}
	}()

	// Start a local mock RFC 8484 DoH server.
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q mdns.Msg
		if err := q.Unpack(raw); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := new(mdns.Msg)
		resp.SetReply(&q)
		resp.Answer = []mdns.RR{
			&mdns.A{
				Hdr: mdns.RR_Header{Name: q.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60},
				A:   net.IPv4(1, 1, 1, 1),
			},
		}
		out, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer dohSrv.Close()

	cfg := config.DNSConfig{
		FakeIP: config.FakeIPConfig{
			Enabled:       true,
			CIDR:          "198.18.0.0/15",
			PoolSize:      1024,
			TTLSeconds:    60,
			BypassDomains: []string{"*.local", "*.lan"},
		},
		UpstreamDirect: []string{udpConn.LocalAddr().String()},
		UpstreamProxy: config.ProxyDNSConfig{
			Mode:   config.DNSModeTCP,
			Server: tcpLn.Addr().String(),
		},
	}

	router, err := NewRouter(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}

	// 1. External domain should receive a Fake-IP in 198.18.0.0/15.
	qExt := new(mdns.Msg)
	qExt.SetQuestion("api.openai.com.", mdns.TypeA)
	respExt, err := router.HandleMsg(context.Background(), qExt)
	if err != nil {
		t.Fatalf("HandleMsg(external): %v", err)
	}
	if len(respExt.Answer) != 1 {
		t.Fatalf("expected 1 Fake-IP answer, got %d", len(respExt.Answer))
	}
	gotIP, ok := netip.AddrFromSlice(respExt.Answer[0].(*mdns.A).A.To4())
	if !ok || !router.Pool().Contains(gotIP) {
		t.Fatalf("expected Fake-IP in pool, got %v", gotIP)
	}
	if rev, ok := router.Pool().Lookup(gotIP); !ok || rev != "api.openai.com" {
		t.Fatalf("reverse lookup mismatch: %q %v", rev, ok)
	}

	// 2. Local bypass domain should hit direct UDP upstream and return 192.168.1.50.
	qLocal := new(mdns.Msg)
	qLocal.SetQuestion("nas.local.", mdns.TypeA)
	respLocal, err := router.HandleMsg(context.Background(), qLocal)
	if err != nil {
		t.Fatalf("HandleMsg(local): %v", err)
	}
	if got := respLocal.Answer[0].(*mdns.A).A.String(); got != "192.168.1.50" {
		t.Fatalf("expected direct local IP 192.168.1.50, got %s", got)
	}

	// 3. RFC 1035 TCP DNS over proxy.
	respTCP, err := ExchangeTCP(context.Background(), tcpLn.Addr().String(), qExt, func(ctx context.Context, addr string) (net.Conn, error) {
		return net.DialTimeout("tcp", addr, time.Second)
	})
	if err != nil {
		t.Fatalf("ExchangeTCP: %v", err)
	}
	if got := respTCP.Answer[0].(*mdns.A).A.String(); got != "93.184.216.34" {
		t.Fatalf("expected TCP DNS 93.184.216.34, got %s", got)
	}

	// 4. RFC 8484 DoH over proxy.
	respDoH, err := ExchangeDoH(context.Background(), dohSrv.URL, qExt, func(ctx context.Context, addr string) (net.Conn, error) {
		return net.DialTimeout("tcp", addr, time.Second)
	})
	if err != nil {
		t.Fatalf("ExchangeDoH: %v", err)
	}
	if got := respDoH.Answer[0].(*mdns.A).A.String(); got != "1.1.1.1" {
		t.Fatalf("expected DoH 1.1.1.1, got %s", got)
	}
}
