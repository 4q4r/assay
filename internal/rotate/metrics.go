package rotate

import (
	"sync"
	"sync/atomic"
)

// NamedCounters is a zero-value-usable set of atomic counters keyed by name.
// It backs the labelled §16.2 counters (trigger names, skip reasons): the map
// exists only for labelled families, never on the pool hot path, and each
// counter is still an atomic.
type NamedCounters struct {
	mu       sync.Mutex
	counters map[string]*atomic.Uint64
}

// Add increments the named counter, creating it on first use.
func (n *NamedCounters) Add(name string) {
	n.mu.Lock()
	if n.counters == nil {
		n.counters = make(map[string]*atomic.Uint64)
	}
	counter := n.counters[name]
	if counter == nil {
		counter = new(atomic.Uint64)
		n.counters[name] = counter
	}
	n.mu.Unlock()
	counter.Add(1)
}

// Load reports the named counter; an unknown name is zero.
func (n *NamedCounters) Load(name string) uint64 {
	n.mu.Lock()
	counter := n.counters[name]
	n.mu.Unlock()
	if counter == nil {
		return 0
	}
	return counter.Load()
}

// Counters aggregates the rotation engine's operational counters (§6.5.8).
// Every field is atomic: the request path increments without a mutex and the
// future status surface reads them without the pool lock. The zero value is
// usable and counters are reset on process start (§13.4).
type Counters struct {
	Acquires   atomic.Uint64 // completed acquires (a slot was pinned)
	Releases   atomic.Uint64 // completed releases (a slot was returned)
	Cycles     atomic.Uint64 // rotation_cycle_start: cursor wraps
	Exhausted  atomic.Uint64 // rotation_exhausted_total: no available node or slot
	PoolEmpty  atomic.Uint64 // rotation_pool_empty: zero candidates after intersection
	Waits      atomic.Uint64 // acquires that had to wait for a free slot
	WaitMillis atomic.Uint64 // rotation_wait_ms_total
	Overrides  atomic.Uint64 // successfully applied balancer overrides
	// OverrideFailures counts override RPCs and replacement-tunnel
	// establishments that did not complete (cancellation included; cools, not
	// removes).
	OverrideFailures atomic.Uint64

	Requests      atomic.Uint64 // rotation_requests_total: client requests handled
	Triggers      atomic.Uint64 // rotation_triggers_total: any trigger fired
	TriggerByName NamedCounters // rotation_triggers_total{trigger}
	Retries       atomic.Uint64 // rotation_retries_total: silent replays and tunnel reopens
	ReplaySkipped atomic.Uint64 // rotation_replay_skipped_total: committed responses not replayed
	SkipByReason  NamedCounters // rotation_replay_skipped_total{reason}

	// Return-policy counters (§6.5.8). Every field stays atomic: the release
	// path increments without taking the pool mutex.
	Cooling         atomic.Int64  // rotation_cooling: nodes currently cooling (gauge)
	ReturnsByPolicy NamedCounters // rotation_returns_total{policy}
	ProbeAttempts   atomic.Uint64 // rotation_probe_attempts_total
	ProbeFailures   atomic.Uint64 // rotation_probe_failures_total
	ExtractFailures atomic.Uint64 // rotation_extract_failures_total
	GateHits        atomic.Uint64 // rotation_gate_hits_total

	// UDP association counters. FlowsOpen is the live association gauge;
	// FlowsTotal counts every established association. UDPDrops counts
	// datagrams dropped by the association relay (oversize or FRAG != 0).
	FlowsOpen  atomic.Int64  // rotation_quic_flows: live UDP associations (gauge)
	FlowsTotal atomic.Uint64 // rotation_quic_flows_total: established UDP associations
	UDPDrops   atomic.Uint64 // rotation_udp_drops_total: oversized/fragmented datagrams dropped
}
