// Package dns provides FlowGate's RFC 2544 Fake-IP bidirectional LRU pool,
// DNS interception/splitting (direct local + Fake-IP + RFC 1035 TCP / RFC 8484 DoH),
// and read-only first-packet protocol sniffing (TLS SNI, QUIC Initial SNI, HTTP Host).
package dns

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

type fakeIPEntry struct {
	domain string
	ip     netip.Addr
}

// FakeIPPool manages a concurrency-safe, O(1) bidirectional LRU pool of IPv4 addresses
// within an RFC 2544 benchmark prefix (default 198.18.0.0/15).
type FakeIPPool struct {
	mu           sync.Mutex
	prefix       netip.Prefix
	baseAddr     uint32
	maxAlloc     uint32
	nextOffset   uint32
	capacity     int
	lru          *list.List
	domainToElem map[string]*list.Element
	ipToElem     map[netip.Addr]*list.Element
}

// NewFakeIPPool constructs a FakeIPPool from an IPv4 CIDR (e.g. "198.18.0.0/15") and capacity.
func NewFakeIPPool(cidr string, capacity int) (*FakeIPPool, error) {
	if cidr == "" {
		cidr = "198.18.0.0/15"
	}
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("dns: parse fake-ip cidr %q: %w", cidr, err)
	}
	pfx = pfx.Masked()
	if !pfx.Addr().Is4() {
		return nil, fmt.Errorf("dns: fake-ip cidr %q must be IPv4", cidr)
	}
	hostBits := 32 - pfx.Bits()
	if hostBits < 4 {
		return nil, fmt.Errorf("dns: fake-ip cidr %q is too small", cidr)
	}
	totalAddrs := uint32(1) << uint32(hostBits)
	// Reserve offset 0 (network), 1 (utun gateway), and totalAddrs-1 (broadcast).
	usable := totalAddrs - 3
	if capacity <= 0 || uint32(capacity) > usable {
		capacity = int(usable)
	}
	a4 := pfx.Addr().As4()
	base := binary.BigEndian.Uint32(a4[:])

	return &FakeIPPool{
		prefix:       pfx,
		baseAddr:     base,
		maxAlloc:     totalAddrs - 2, // offsets 2 .. totalAddrs-2 inclusive
		nextOffset:   2,
		capacity:     capacity,
		lru:          list.New(),
		domainToElem: make(map[string]*list.Element, min(capacity, 1024)),
		ipToElem:     make(map[netip.Addr]*list.Element, min(capacity, 1024)),
	}, nil
}

// Contains reports whether ip falls within this pool's Fake-IP CIDR.
func (p *FakeIPPool) Contains(ip netip.Addr) bool {
	if p == nil || !ip.IsValid() {
		return false
	}
	return p.prefix.Contains(ip.Unmap())
}

// Prefix returns the Fake-IP CIDR prefix.
func (p *FakeIPPool) Prefix() netip.Prefix {
	return p.prefix
}

// Allocate returns the Fake-IPv4 mapped to domain, allocating a new one or recycling
// the least-recently-used entry in O(1) time.
func (p *FakeIPPool) Allocate(domain string) netip.Addr {
	norm := normalizeDomain(domain)
	p.mu.Lock()
	defer p.mu.Unlock()

	if elem, ok := p.domainToElem[norm]; ok {
		p.lru.MoveToFront(elem)
		return elem.Value.(*fakeIPEntry).ip
	}

	var ip netip.Addr
	if p.lru.Len() < p.capacity && p.nextOffset <= p.maxAlloc {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], p.baseAddr+p.nextOffset)
		p.nextOffset++
		ip = netip.AddrFrom4(b)
		entry := &fakeIPEntry{domain: norm, ip: ip}
		elem := p.lru.PushFront(entry)
		p.domainToElem[norm] = elem
		p.ipToElem[ip] = elem
		return ip
	}

	// Pool at capacity: recycle the tail (LRU) entry and reuse its IP.
	tail := p.lru.Back()
	old := tail.Value.(*fakeIPEntry)
	delete(p.domainToElem, old.domain)
	old.domain = norm
	p.domainToElem[norm] = tail
	p.lru.MoveToFront(tail)
	return old.ip
}

// Lookup resolves a Fake-IP back to its domain in O(1) time and refreshes LRU recency.
func (p *FakeIPPool) Lookup(ip netip.Addr) (string, bool) {
	if p == nil || !ip.IsValid() {
		return "", false
	}
	ip = ip.Unmap()
	p.mu.Lock()
	defer p.mu.Unlock()

	elem, ok := p.ipToElem[ip]
	if !ok {
		return "", false
	}
	p.lru.MoveToFront(elem)
	return elem.Value.(*fakeIPEntry).domain, true
}

// Len returns the current number of active domain <-> Fake-IP mappings.
func (p *FakeIPPool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lru.Len()
}

func normalizeDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	return strings.TrimSuffix(d, ".")
}
