package rotate

import "sync/atomic"

// Counters aggregates the rotation engine's operational counters (§6.5.8).
// Every field is atomic: the request path increments without a mutex and the
// future status surface reads them without the pool lock. The zero value is
// usable and counters are reset on process start (§13.4).
type Counters struct {
	Acquires         atomic.Uint64 // completed acquires (a slot was pinned)
	Releases         atomic.Uint64 // completed releases (a slot was returned)
	Cycles           atomic.Uint64 // rotation_cycle_start: cursor wraps
	Exhausted        atomic.Uint64 // rotation_exhausted_total: no available node or slot
	PoolEmpty        atomic.Uint64 // rotation_pool_empty: zero candidates after intersection
	Waits            atomic.Uint64 // acquires that had to wait for a free slot
	WaitMillis       atomic.Uint64 // rotation_wait_ms_total
	Overrides        atomic.Uint64 // successfully applied balancer overrides
	OverrideFailures atomic.Uint64 // override RPCs that did not complete (cancellation included; cools, not removes)
}
