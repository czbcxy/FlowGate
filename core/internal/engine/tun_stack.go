// Gear 2: System-wide macOS utun + gVisor userspace TCP/UDP stack (Apache-2.0).
// Mounts platform.TunDevice onto gvisor.dev/gvisor/pkg/tcpip, performs 1-shot
// kernel process attribution per new flow into ConnContext, intercepts port-53 DNS,
// enforces self-PID loop protection, and routes TCP/UDP/QUIC via the shared policy engine.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"flowgate.local/core/internal/config"
	"flowgate.local/core/internal/dialer"
	"flowgate.local/core/internal/dns"
	"flowgate.local/core/internal/platform"
	"flowgate.local/core/internal/policy"
)

const (
	tunNICID            tcpip.NICID = 1
	tunChannelQueueSize             = 512
	tcpForwarderMaxConn             = 1024
	udpIdleTimeout                  = 30 * time.Second
)

// ConnContext captures per-flow attribution created once at connection arrival.
type ConnContext struct {
	Protocol string
	Src      netip.AddrPort
	Dst      netip.AddrPort
	Process  *platform.ProcessInfo
}

// TunStack bridges a platform.TunDevice with gVisor's userspace TCP/UDP stack.
type TunStack struct {
	engine *Engine
	dev    platform.TunDevice
	netStk *stack.Stack
	linkEP *channel.Endpoint

	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// StartTunStack opens (or attaches an injected) TunDevice, configures routes when requested,
// and mounts the gVisor userspace TCP/UDP stack.
func StartTunStack(eng *Engine, cfg config.UtunConfig, injectedDev platform.TunDevice) (*TunStack, error) {
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1500
	}

	dev := injectedDev
	if dev == nil {
		var err error
		dev, err = platform.OpenTun(platform.TunConfig{
			InterfaceName: cfg.InterfaceName,
			MTU:           mtu,
			IPv4CIDR:      cfg.IPv4CIDR,
			IPv6CIDR:      cfg.IPv6CIDR,
			AutoRoute:     cfg.AutoRoute,
			BypassRFC1918: cfg.BypassRFC1918,
			BypassCIDRs:   cfg.BypassCIDRs,
			PhysicalIf:    cfg.BindInterface,
		})
		if err != nil {
			return nil, fmt.Errorf("utun_tun open device: %w", err)
		}
		if err := dev.ConfigureRoutes(platform.TunConfig{
			InterfaceName: dev.Name(),
			MTU:           mtu,
			IPv4CIDR:      cfg.IPv4CIDR,
			IPv6CIDR:      cfg.IPv6CIDR,
			AutoRoute:     cfg.AutoRoute,
			BypassRFC1918: cfg.BypassRFC1918,
			BypassCIDRs:   cfg.BypassCIDRs,
			PhysicalIf:    cfg.BindInterface,
		}); err != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("utun_tun configure routes: %w", err)
		}
	}

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	linkEP := channel.New(tunChannelQueueSize, uint32(mtu), "")
	if tcpipErr := s.CreateNIC(tunNICID, linkEP); tcpipErr != nil {
		_ = dev.Close()
		s.Destroy()
		return nil, fmt.Errorf("utun_tun create NIC: %v", tcpipErr)
	}
	if tcpipErr := s.SetPromiscuousMode(tunNICID, true); tcpipErr != nil {
		_ = dev.Close()
		s.Destroy()
		return nil, fmt.Errorf("utun_tun promiscuous mode: %v", tcpipErr)
	}
	if tcpipErr := s.SetSpoofing(tunNICID, true); tcpipErr != nil {
		_ = dev.Close()
		s.Destroy()
		return nil, fmt.Errorf("utun_tun spoofing mode: %v", tcpipErr)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: tunNICID},
		{Destination: header.IPv6EmptySubnet, NIC: tunNICID},
	})

	ctx, cancel := context.WithCancel(context.Background())
	ts := &TunStack{
		engine: eng,
		dev:    dev,
		netStk: s,
		linkEP: linkEP,
		ctx:    ctx,
		cancel: cancel,
	}

	tcpFwd := tcp.NewForwarder(s, 0, tcpForwarderMaxConn, ts.handleTCPForwarder)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, ts.handleUDPForwarder)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	// Start bidirectional packet pumps between utun fd and gVisor link channel.
	ts.wg.Add(2)
	go ts.tunToStackLoop()
	go ts.stackToTunLoop()

	return ts, nil
}

// InterfaceName returns the active utun interface name (e.g. "utun4").
func (t *TunStack) InterfaceName() string {
	if t.dev == nil {
		return ""
	}
	return t.dev.Name()
}

// Close tears down packet pumps, cleans up routes, closes utun, and destroys the gVisor stack.
func (t *TunStack) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	t.mu.Unlock()

	t.cancel()
	var err error
	if t.dev != nil {
		err = t.dev.Close()
	}
	t.linkEP.Close()
	t.wg.Wait()
	t.netStk.Destroy()
	return err
}

func (t *TunStack) tunToStackLoop() {
	defer t.wg.Done()
	mtu := t.dev.MTU()
	if mtu <= 0 {
		mtu = 1500
	}
	buf := make([]byte, mtu+64)
	for {
		if t.ctx.Err() != nil {
			return
		}
		n, err := t.dev.ReadPacket(buf)
		if err != nil {
			if t.ctx.Err() != nil {
				return
			}
			continue
		}
		if n <= 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch buf[0] >> 4 {
		case 4:
			proto = ipv4.ProtocolNumber
		case 6:
			proto = ipv6.ProtocolNumber
		default:
			continue
		}
		raw := make([]byte, n)
		copy(raw, buf[:n])
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw),
		})
		t.linkEP.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
}

func (t *TunStack) stackToTunLoop() {
	defer t.wg.Done()
	for {
		pkt := t.linkEP.ReadContext(t.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		_, _ = t.dev.WritePacket(view.AsSlice())
		view.Release()
		pkt.DecRef()
	}
}

func (t *TunStack) handleTCPForwarder(r *tcp.ForwarderRequest) {
	id := r.ID()
	srcAP := unmapAddrPort(id.Remote)
	dstAP := unmapAddrPort(id.Local)

	// 1-shot process lookup at connection establishment stored in ConnContext.
	proc, _ := t.engine.LookupProcess("tcp", srcAP, dstAP)
	if proc != nil && t.engine.IsSelfPID(proc.PID) {
		// Self-PID loop circuit breaker: send TCP RST immediately.
		r.Complete(true)
		return
	}

	cctx := ConnContext{
		Protocol: "tcp",
		Src:      srcAP,
		Dst:      dstAP,
		Process:  proc,
	}

	var wq waiter.Queue
	ep, tcpipErr := r.CreateEndpoint(&wq)
	if tcpipErr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)

	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		t.serveTCPConn(gonet.NewTCPConn(&wq, ep), cctx)
	}()
}

func (t *TunStack) serveTCPConn(clientConn net.Conn, cctx ConnContext) {
	defer clientConn.Close()

	target := dialer.Addr{
		Host: cctx.Dst.Addr().String(),
		IP:   cctx.Dst.Addr(),
		Port: cctx.Dst.Port(),
	}
	target, domain, domainSrc := t.engine.ResolveTargetDomain(target)

	// If no Fake-IP domain was mapped and sniffing is enabled, read-only peek first bytes for TLS SNI / HTTP Host.
	activeClient := clientConn
	sniffOpts := t.engine.SniffOptions()
	if domain == "" && (sniffOpts.TLSSNI || sniffOpts.HTTPHost) {
		_ = clientConn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		firstBytes, replayConn, err := dns.PeekFirstBytes(clientConn, 2048)
		_ = clientConn.SetReadDeadline(time.Time{})
		activeClient = replayConn
		if err == nil && len(firstBytes) > 0 {
			sn := dns.SniffTCP(firstBytes, sniffOpts)
			if sn.Domain != "" {
				domain = sn.Domain
				target.Host = sn.Domain
				switch sn.Protocol {
				case "tls":
					domainSrc = policy.DomainSourceSNITLS
				case "http":
					domainSrc = policy.DomainSourceHTTPHost
				}
			}
		}
	}

	flow := policy.FlowMetadata{
		Protocol:     "tcp",
		Domain:       domain,
		DomainSource: domainSrc,
		DestIP:       cctx.Dst.Addr().String(),
		DestPort:     cctx.Dst.Port(),
		Process:      cctx.Process,
	}
	exp := t.engine.Explain(flow)
	tc := t.engine.Tracker().Register(
		config.ModeUtunTun,
		"tcp",
		cctx.Src.String(),
		domainOrHost(domain, target),
		cctx.Dst.Addr().String(),
		cctx.Dst.Port(),
		cctx.Process,
		exp,
	)

	ctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
	upstream, err := t.engine.DialTCP(ctx, exp.FinalTarget, target)
	cancel()
	if err != nil {
		status := "error"
		if errors.Is(err, dialer.ErrRejected) {
			status = "rejected"
		}
		t.engine.Tracker().Finish(tc, status, err)
		return
	}

	relErr := relayBidirectional(activeClient, upstream, tc)
	t.engine.Tracker().Finish(tc, "closed", relErr)
}

func (t *TunStack) handleUDPForwarder(r *udp.ForwarderRequest) bool {
	id := r.ID()
	srcAP := unmapAddrPort(id.Remote)
	dstAP := unmapAddrPort(id.Local)

	// Intercept UDP/53 DNS queries directly into FlowGate's DNS Router (Fake-IP / local direct / DoP).
	if dstAP.Port() == 53 {
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			t.serveInterceptedDNS(gonet.NewUDPConn(&wq, ep))
		}()
		return true
	}

	proc, _ := t.engine.LookupProcess("udp", srcAP, dstAP)
	if proc != nil && t.engine.IsSelfPID(proc.PID) {
		return false
	}

	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return false
	}
	cctx := ConnContext{
		Protocol: "udp",
		Src:      srcAP,
		Dst:      dstAP,
		Process:  proc,
	}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		t.serveUDPConn(gonet.NewUDPConn(&wq, ep), cctx)
	}()
	return true
}

func (t *TunStack) serveInterceptedDNS(conn *gonet.UDPConn) {
	defer conn.Close()
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(t.ctx, 5*time.Second)
	resp, err := t.engine.DNSRouter().HandleQuery(ctx, buf[:n])
	cancel()
	if err != nil || len(resp) == 0 {
		return
	}
	_, _ = conn.Write(resp)
}

func (t *TunStack) serveUDPConn(clientConn *gonet.UDPConn, cctx ConnContext) {
	defer clientConn.Close()

	firstBuf := make([]byte, 65535)
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := clientConn.Read(firstBuf)
	if err != nil || n == 0 {
		return
	}
	firstPayload := firstBuf[:n]

	target := dialer.Addr{
		Host: cctx.Dst.Addr().String(),
		IP:   cctx.Dst.Addr(),
		Port: cctx.Dst.Port(),
	}
	target, domain, domainSrc := t.engine.ResolveTargetDomain(target)
	if domain == "" {
		if sn := dns.SniffUDP(firstPayload, t.engine.SniffOptions()); sn.Domain != "" {
			domain = sn.Domain
			target.Host = sn.Domain
			domainSrc = policy.DomainSourceSNIQUIC
		}
	}

	flow := policy.FlowMetadata{
		Protocol:     "udp",
		Domain:       domain,
		DomainSource: domainSrc,
		DestIP:       cctx.Dst.Addr().String(),
		DestPort:     cctx.Dst.Port(),
		Process:      cctx.Process,
	}
	exp := t.engine.Explain(flow)
	tc := t.engine.Tracker().Register(
		config.ModeUtunTun,
		"udp",
		cctx.Src.String(),
		domainOrHost(domain, target),
		cctx.Dst.Addr().String(),
		cctx.Dst.Port(),
		cctx.Process,
		exp,
	)

	ctx, cancel := context.WithTimeout(t.ctx, 5*time.Second)
	uconn, uerr := t.engine.DialUDP(ctx, exp.FinalTarget, target)
	cancel()
	if uerr != nil {
		status := "error"
		if errors.Is(uerr, dialer.ErrRejected) || errors.Is(uerr, dialer.ErrQUICFastRejected) {
			status = "rejected"
		}
		t.engine.Tracker().Finish(tc, status, uerr)
		return
	}
	defer uconn.Close()

	tc.SetCancel(func() {
		_ = clientConn.Close()
		_ = uconn.Close()
	})

	// Send first captured datagram immediately.
	if _, err := uconn.WriteToAddr(firstPayload, target); err != nil {
		t.engine.Tracker().Finish(tc, "error", err)
		return
	}
	tc.AddTx(uint64(len(firstPayload)))

	done := make(chan struct{}, 2)
	go func() {
		buf := make([]byte, 65535)
		for {
			_ = clientConn.SetReadDeadline(time.Now().Add(udpIdleTimeout))
			rn, rerr := clientConn.Read(buf)
			if rerr != nil {
				done <- struct{}{}
				return
			}
			if _, werr := uconn.WriteToAddr(buf[:rn], target); werr != nil {
				done <- struct{}{}
				return
			}
			tc.AddTx(uint64(rn))
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			_ = uconn.SetDeadline(time.Now().Add(udpIdleTimeout))
			rn, _, rerr := uconn.ReadFromAddr(buf)
			if rerr != nil {
				done <- struct{}{}
				return
			}
			if _, werr := clientConn.Write(buf[:rn]); werr != nil {
				done <- struct{}{}
				return
			}
			tc.AddRx(uint64(rn))
		}
	}()

	<-done
	_ = clientConn.Close()
	_ = uconn.Close()
	<-done
	t.engine.Tracker().Finish(tc, "closed", nil)
}

func unmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return ap
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
