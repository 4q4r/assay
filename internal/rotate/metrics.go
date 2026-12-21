package rotate

import "sync/atomic"

// counterTotals aggregates the rotation engine's operational counters. The
// zero value is usable and counters reset on process start.
type counterTotals struct {
	Hits         atomic.Uint64
	Retries      atomic.Uint64
	HitsFailed   atomic.Uint64
	PinsApplied  atomic.Uint64
	PinFailures  atomic.Uint64
	PoolEmpty    atomic.Uint64
	Repins       atomic.Uint64
	AuthFailures atomic.Uint64

	// UDP association counters (kept for Task 3/T6 observability).
	FlowsOpen  atomic.Int64
	FlowsTotal atomic.Uint64
	UDPDrops   atomic.Uint64
}

// Counters is the status/control snapshot of the counters.
type Counters struct {
	Hits            uint64 `json:"hits"`
	Retries         uint64 `json:"retries"`
	HitsFailed      uint64 `json:"hits_failed"`
	PinsApplied     uint64 `json:"pins_applied"`
	PinFailures     uint64 `json:"pin_failures"`
	PoolEmpty       uint64 `json:"pool_empty"`
	AuthFailures    uint64 `json:"auth_failures"`
	UDPAssociations uint64 `json:"udp_associations"`
}

// Snapshot returns the status/control counter view.
func (c *counterTotals) Snapshot() Counters {
	if c == nil {
		return Counters{}
	}
	return Counters{
		Hits:            c.Hits.Load(),
		Retries:         c.Retries.Load(),
		HitsFailed:      c.HitsFailed.Load(),
		PinsApplied:     c.PinsApplied.Load(),
		PinFailures:     c.PinFailures.Load(),
		PoolEmpty:       c.PoolEmpty.Load(),
		AuthFailures:    c.AuthFailures.Load(),
		UDPAssociations: c.FlowsTotal.Load(),
	}
}
