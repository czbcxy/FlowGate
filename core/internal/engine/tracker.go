// Package engine implements FlowGate's Dual-Gear routing runtime
// (Gear 1: Local Mixed Gateway, Gear 2: macOS utun + gVisor userspace stack),
// lock-free atomic traffic telemetry, and staged connectivity diagnostics.
package engine

import (
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"flowgate.local/core/internal/platform"
	"flowgate.local/core/internal/policy"
)

const (
	ringSampleCapacity = 60
	recentClosedLimit  = 256
	defaultMaxProcs    = 512
)

// ConnectionSnapshot is a JSON-serializable view of a live or recently closed connection.
type ConnectionSnapshot struct {
	ID                string                `json:"id"`
	Gear              string                `json:"gear"`
	Protocol          string                `json:"protocol"`
	Status            string                `json:"status"`
	StartedAt         time.Time             `json:"started_at"`
	EndedAt           *time.Time            `json:"ended_at,omitempty"`
	SourceAddr        string                `json:"source_addr"`
	DestHost          string                `json:"dest_host"`
	DestIP            string                `json:"dest_ip,omitempty"`
	DestPort          uint16                `json:"dest_port"`
	Target            string                `json:"target"`
	MatchedPolicyID   string                `json:"matched_policy_id,omitempty"`
	MatchedPolicyName string                `json:"matched_policy_name,omitempty"`
	TxBytes           uint64                `json:"tx_bytes"`
	RxBytes           uint64                `json:"rx_bytes"`
	Process           *platform.ProcessInfo `json:"process,omitempty"`
	Explain           policy.ExplainResult  `json:"explain"`
	Error             string                `json:"error,omitempty"`
}

// RateSample stores one 1Hz telemetry tick in the ring buffer.
type RateSample struct {
	Timestamp   time.Time `json:"timestamp"`
	TxBytesPerS uint64    `json:"tx_bytes_per_sec"`
	RxBytesPerS uint64    `json:"rx_bytes_per_sec"`
	ActiveConns int       `json:"active_conns"`
}

// ProcessTrafficStats aggregates total and instantaneous traffic rates per process.
type ProcessTrafficStats struct {
	PID         int32  `json:"pid"`
	ProcessName string `json:"process_name"`
	BundleName  string `json:"bundle_name,omitempty"`
	ProcessPath string `json:"process_path,omitempty"`
	ActiveConns int    `json:"active_conns"`
	TotalConns  uint64 `json:"total_conns"`
	TxBytes     uint64 `json:"tx_bytes"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxBytesPerS uint64 `json:"tx_bytes_per_sec"`
	RxBytesPerS uint64 `json:"rx_bytes_per_sec"`
}

// TrafficSummary is the aggregated telemetry snapshot exposed over RPC.
type TrafficSummary struct {
	TotalTxBytes uint64                `json:"total_tx_bytes"`
	TotalRxBytes uint64                `json:"total_rx_bytes"`
	TxBytesPerS  uint64                `json:"tx_bytes_per_sec"`
	RxBytesPerS  uint64                `json:"rx_bytes_per_sec"`
	ActiveConns  int                   `json:"active_conns"`
	History      []RateSample          `json:"history"`
	ByProcess    []ProcessTrafficStats `json:"by_process"`
}

type processCounter struct {
	pid         int32
	name        string
	bundle      string
	path        string
	txBytes     atomic.Uint64
	rxBytes     atomic.Uint64
	totalConns  atomic.Uint64
	activeConns atomic.Int64
	lastSeenNS  atomic.Int64

	prevTx uint64
	prevRx uint64
	txBps  atomic.Uint64
	rxBps  atomic.Uint64
}

// TrackedConn represents one active or recently completed flow with lock-free counters.
type TrackedConn struct {
	id         string
	gear       string
	protocol   string
	startedAt  time.Time
	sourceAddr string
	destHost   string
	destIP     string
	destPort   uint16
	process    *platform.ProcessInfo
	explain    policy.ExplainResult

	txBytes atomic.Uint64
	rxBytes atomic.Uint64

	mu       sync.Mutex
	status   string
	endedAt  *time.Time
	errMsg   string
	cancelFn func()

	tracker *TrafficTracker
	procCtr *processCounter
}

// ID returns the unique connection identifier.
func (c *TrackedConn) ID() string { return c.id }

// AddTx increments upload byte counters lock-free.
func (c *TrackedConn) AddTx(n uint64) {
	if n == 0 {
		return
	}
	c.txBytes.Add(n)
	if c.tracker != nil {
		c.tracker.totalTx.Add(n)
	}
	if c.procCtr != nil {
		c.procCtr.txBytes.Add(n)
	}
}

// AddRx increments download byte counters lock-free.
func (c *TrackedConn) AddRx(n uint64) {
	if n == 0 {
		return
	}
	c.rxBytes.Add(n)
	if c.tracker != nil {
		c.tracker.totalRx.Add(n)
	}
	if c.procCtr != nil {
		c.procCtr.rxBytes.Add(n)
	}
}

// SetCancel registers a cancellation callback invoked by Disconnect.
func (c *TrackedConn) SetCancel(fn func()) {
	c.mu.Lock()
	c.cancelFn = fn
	c.mu.Unlock()
}

// Disconnect forcefully tears down this connection.
func (c *TrackedConn) Disconnect() {
	c.mu.Lock()
	fn := c.cancelFn
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// Snapshot returns a thread-safe copy of this connection's metadata and counters.
func (c *TrackedConn) Snapshot() ConnectionSnapshot {
	c.mu.Lock()
	status := c.status
	endedAt := c.endedAt
	errMsg := c.errMsg
	c.mu.Unlock()

	return ConnectionSnapshot{
		ID:                c.id,
		Gear:              c.gear,
		Protocol:          c.protocol,
		Status:            status,
		StartedAt:         c.startedAt,
		EndedAt:           endedAt,
		SourceAddr:        c.sourceAddr,
		DestHost:          c.destHost,
		DestIP:            c.destIP,
		DestPort:          c.destPort,
		Target:            c.explain.FinalTarget,
		MatchedPolicyID:   c.explain.MatchedPolicyID,
		MatchedPolicyName: c.explain.MatchedPolicyName,
		TxBytes:           c.txBytes.Load(),
		RxBytes:           c.rxBytes.Load(),
		Process:           c.process,
		Explain:           c.explain,
		Error:             errMsg,
	}
}

// TrafficTracker manages live connections, recent history, lock-free global byte counters,
// and 1Hz ring-buffer rate sampling.
type TrafficTracker struct {
	nextID  atomic.Uint64
	totalTx atomic.Uint64
	totalRx atomic.Uint64

	mu       sync.RWMutex
	active   map[string]*TrackedConn
	recent   []ConnectionSnapshot
	procs    map[string]*processCounter
	maxProcs int

	sampleMu   sync.RWMutex
	ring       [ringSampleCapacity]RateSample
	ringHead   int
	ringCount  int
	lastTxSnap uint64
	lastRxSnap uint64
	txBps      atomic.Uint64
	rxBps      atomic.Uint64

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewTrafficTracker initializes the tracker and starts its 1Hz rate sampling goroutine.
func NewTrafficTracker() *TrafficTracker {
	return NewTrafficTrackerWithCap(defaultMaxProcs)
}

// NewTrafficTrackerWithCap initializes a TrafficTracker with a bounded process stats LRU capacity.
func NewTrafficTrackerWithCap(maxProcs int) *TrafficTracker {
	if maxProcs <= 0 {
		maxProcs = defaultMaxProcs
	}
	t := &TrafficTracker{
		active:   make(map[string]*TrackedConn, 64),
		recent:   make([]ConnectionSnapshot, 0, recentClosedLimit),
		procs:    make(map[string]*processCounter, 32),
		maxProcs: maxProcs,
		stopCh:   make(chan struct{}),
	}
	t.wg.Add(1)
	go t.sampleLoop()
	return t
}

// Close stops the 1Hz sampler and disconnects all active connections.
func (t *TrafficTracker) Close() {
	select {
	case <-t.stopCh:
	default:
		close(t.stopCh)
	}
	t.DisconnectAll()
	t.wg.Wait()
}

// Register creates and registers a new active TrackedConn.
func (t *TrafficTracker) Register(gear, proto, srcAddr, destHost, destIP string, destPort uint16, proc *platform.ProcessInfo, exp policy.ExplainResult) *TrackedConn {
	id := fmt.Sprintf("conn-%d", t.nextID.Add(1))
	pc := t.getOrCreateProcCounter(proc)
	if pc != nil {
		pc.totalConns.Add(1)
		pc.activeConns.Add(1)
	}
	tc := &TrackedConn{
		id:         id,
		gear:       gear,
		protocol:   proto,
		startedAt:  time.Now(),
		sourceAddr: srcAddr,
		destHost:   destHost,
		destIP:     destIP,
		destPort:   destPort,
		process:    proc,
		explain:    exp,
		status:     "active",
		tracker:    t,
		procCtr:    pc,
	}
	t.mu.Lock()
	t.active[id] = tc
	t.mu.Unlock()
	return tc
}

// Finish marks a TrackedConn as completed/rejected/errored and archives its snapshot.
func (t *TrafficTracker) Finish(tc *TrackedConn, status string, err error) {
	if tc == nil {
		return
	}
	now := time.Now()
	tc.mu.Lock()
	if tc.endedAt != nil {
		tc.mu.Unlock()
		return
	}
	tc.status = status
	tc.endedAt = &now
	if err != nil {
		tc.errMsg = err.Error()
	}
	tc.cancelFn = nil
	tc.mu.Unlock()

	if tc.procCtr != nil {
		tc.procCtr.activeConns.Add(-1)
		tc.procCtr.lastSeenNS.Store(now.UnixNano())
	}

	snap := tc.Snapshot()
	t.mu.Lock()
	delete(t.active, tc.id)
	if len(t.recent) >= recentClosedLimit {
		copy(t.recent, t.recent[1:])
		t.recent[len(t.recent)-1] = snap
	} else {
		t.recent = append(t.recent, snap)
	}
	t.mu.Unlock()
}

// Disconnect terminates a single active connection by ID.
func (t *TrafficTracker) Disconnect(id string) bool {
	t.mu.RLock()
	tc, ok := t.active[id]
	t.mu.RUnlock()
	if !ok {
		return false
	}
	tc.Disconnect()
	return true
}

// DisconnectAll terminates all active connections.
func (t *TrafficTracker) DisconnectAll() int {
	t.mu.RLock()
	list := make([]*TrackedConn, 0, len(t.active))
	for _, tc := range t.active {
		list = append(list, tc)
	}
	t.mu.RUnlock()
	for _, tc := range list {
		tc.Disconnect()
	}
	return len(list)
}

// ListConnections returns active connections and optionally recently completed flows.
func (t *TrafficTracker) ListConnections(includeClosed bool) []ConnectionSnapshot {
	t.mu.RLock()
	out := make([]ConnectionSnapshot, 0, len(t.active)+len(t.recent))
	for _, tc := range t.active {
		out = append(out, tc.Snapshot())
	}
	if includeClosed {
		out = append(out, t.recent...)
	}
	t.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out
}

// Summary returns global counters, 1Hz rate history, and per-process stats.
func (t *TrafficTracker) Summary() TrafficSummary {
	t.mu.RLock()
	activeCount := len(t.active)
	procs := make([]ProcessTrafficStats, 0, len(t.procs))
	for _, pc := range t.procs {
		ac := pc.activeConns.Load()
		if ac < 0 {
			ac = 0
		}
		procs = append(procs, ProcessTrafficStats{
			PID:         pc.pid,
			ProcessName: pc.name,
			BundleName:  pc.bundle,
			ProcessPath: pc.path,
			ActiveConns: int(ac),
			TotalConns:  pc.totalConns.Load(),
			TxBytes:     pc.txBytes.Load(),
			RxBytes:     pc.rxBytes.Load(),
			TxBytesPerS: pc.txBps.Load(),
			RxBytesPerS: pc.rxBps.Load(),
		})
	}
	t.mu.RUnlock()

	sort.Slice(procs, func(i, j int) bool {
		return (procs[i].TxBytes + procs[i].RxBytes) > (procs[j].TxBytes + procs[j].RxBytes)
	})

	t.sampleMu.RLock()
	history := make([]RateSample, 0, t.ringCount)
	start := (t.ringHead - t.ringCount + ringSampleCapacity) % ringSampleCapacity
	for i := 0; i < t.ringCount; i++ {
		history = append(history, t.ring[(start+i)%ringSampleCapacity])
	}
	t.sampleMu.RUnlock()

	return TrafficSummary{
		TotalTxBytes: t.totalTx.Load(),
		TotalRxBytes: t.totalRx.Load(),
		TxBytesPerS:  t.txBps.Load(),
		RxBytesPerS:  t.rxBps.Load(),
		ActiveConns:  activeCount,
		History:      history,
		ByProcess:    procs,
	}
}

func (t *TrafficTracker) getOrCreateProcCounter(proc *platform.ProcessInfo) *processCounter {
	if proc == nil {
		return nil
	}
	key := proc.Path
	if key == "" {
		key = fmt.Sprintf("%s:%d", proc.Name, proc.PID)
	}
	nowNS := time.Now().UnixNano()
	t.mu.Lock()
	defer t.mu.Unlock()
	if pc, ok := t.procs[key]; ok {
		pc.lastSeenNS.Store(nowNS)
		return pc
	}
	if t.maxProcs > 0 && len(t.procs) >= t.maxProcs {
		t.evictIdleProcLocked()
	}
	pc := &processCounter{
		pid:    proc.PID,
		name:   proc.Name,
		bundle: proc.BundleName,
		path:   proc.Path,
	}
	pc.lastSeenNS.Store(nowNS)
	t.procs[key] = pc
	return pc
}

// evictIdleProcLocked evicts the least-recently-used process entry with zero active connections
// so long-running daemons cannot accumulate unbounded process telemetry entries.
func (t *TrafficTracker) evictIdleProcLocked() {
	var oldestKey string
	var oldestTS int64
	found := false
	for k, pc := range t.procs {
		if pc.activeConns.Load() > 0 {
			continue
		}
		ts := pc.lastSeenNS.Load()
		if !found || ts < oldestTS {
			oldestKey = k
			oldestTS = ts
			found = true
		}
	}
	if found {
		delete(t.procs, oldestKey)
	}
}

func (t *TrafficTracker) sampleLoop() {
	defer t.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.stopCh:
			return
		case now := <-ticker.C:
			t.sampleOnce(now)
		}
	}
}

func (t *TrafficTracker) sampleOnce(now time.Time) {
	curTx := t.totalTx.Load()
	curRx := t.totalRx.Load()

	t.mu.RLock()
	activeCount := len(t.active)
	procList := make([]*processCounter, 0, len(t.procs))
	for _, pc := range t.procs {
		procList = append(procList, pc)
	}
	t.mu.RUnlock()

	t.sampleMu.Lock()
	dTx := curTx - t.lastTxSnap
	dRx := curRx - t.lastRxSnap
	t.lastTxSnap = curTx
	t.lastRxSnap = curRx
	t.txBps.Store(dTx)
	t.rxBps.Store(dRx)
	t.ring[t.ringHead] = RateSample{
		Timestamp:   now,
		TxBytesPerS: dTx,
		RxBytesPerS: dRx,
		ActiveConns: activeCount,
	}
	t.ringHead = (t.ringHead + 1) % ringSampleCapacity
	if t.ringCount < ringSampleCapacity {
		t.ringCount++
	}
	for _, pc := range procList {
		ptx := pc.txBytes.Load()
		prx := pc.rxBytes.Load()
		pc.txBps.Store(ptx - pc.prevTx)
		pc.rxBps.Store(prx - pc.prevRx)
		pc.prevTx = ptx
		pc.prevRx = prx
	}
	t.sampleMu.Unlock()
}

// relayBidirectional copies bytes between client and upstream while updating lock-free atomic counters.
func relayBidirectional(client, upstream net.Conn, tc *TrackedConn) error {
	tc.SetCancel(func() {
		_ = client.Close()
		_ = upstream.Close()
	})

	errCh := make(chan error, 2)
	go func() {
		errCh <- copyCounting(upstream, client, tc.AddTx)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		errCh <- copyCounting(client, upstream, tc.AddRx)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	err1 := <-errCh
	_ = client.SetDeadline(time.Now().Add(200 * time.Millisecond))
	_ = upstream.SetDeadline(time.Now().Add(200 * time.Millisecond))
	err2 := <-errCh
	_ = client.Close()
	_ = upstream.Close()
	if err1 != nil && !isBenignCloseErr(err1) {
		return err1
	}
	if err2 != nil && !isBenignCloseErr(err2) {
		return err2
	}
	return nil
}

func copyCounting(dst io.Writer, src io.Reader, addFn func(uint64)) error {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			if wn > 0 && addFn != nil {
				addFn(uint64(wn))
			}
			if werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return nil
			}
			return rerr
		}
	}
}

func isBenignCloseErr(err error) bool {
	if err == nil || err == io.EOF || err == net.ErrClosed {
		return true
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	return false
}
