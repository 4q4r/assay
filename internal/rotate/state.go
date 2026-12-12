package rotate

import (
	"time"

	"assay/internal/pool"
)

// nodeStatus is the per-node lifecycle from §6.5.1. Task 5 implements the
// built-in cycle policy: every release cools the node, and the next cursor
// wrap makes cooling nodes available again.
type nodeStatus uint8

const (
	nodeAvailable nodeStatus = iota
	nodeInUse
	nodeCooling
	nodeRemoved
)

// nodeState is the engine-owned state of one snapshot position.
type nodeState struct {
	status    nodeStatus
	plan      ReturnPlan
	attempt   int
	planGen   uint64
	coolingAt time.Time
}

// Snapshot is one immutable generation of the ordered rotation pool. The
// pointer is published atomically; the slice is never mutated after publish.
type Snapshot struct {
	Generation uint64
	Candidates []pool.Candidate
}

// intersectByTag applies the R20 live-set semantics: nil means "no live-set
// intersection" (daemon start before the core is queried); any non-nil slice,
// including an empty one, is an exact tag intersection.
func intersectByTag(candidates []pool.Candidate, liveTags []string) []pool.Candidate {
	if liveTags == nil {
		return candidates
	}
	live := make(map[string]struct{}, len(liveTags))
	for _, tag := range liveTags {
		live[tag] = struct{}{}
	}
	filtered := make([]pool.Candidate, 0, len(candidates))
	for _, candidate := range candidates {
		if _, ok := live[candidate.Tag]; ok {
			filtered = append(filtered, candidate)
		}
	}
	return filtered
}

// sameCandidateTags reports whether two candidate slices describe the same
// tag sequence (a reconcile that changes nothing keeps the generation).
func sameCandidateTags(left, right []pool.Candidate) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i].Tag != right[i].Tag || left[i].Key != right[i].Key {
			return false
		}
	}
	return true
}

// pickLocked takes the first available candidate at/after the cursor, marks
// it used at assignment, and advances the cursor. When the scan reaches the
// end, one wrap starts the next lap: cycle increments, the used set clears,
// and cooling nodes become available (§6.3). A wrap is attempted when the
// cursor moved this lap or a cooling node exists, so a failed lap that already
// wrapped cannot strand a released node: the next attempt wraps again and
// re-enables it. The caller holds e.mu.
func (e *Engine) pickLocked() (pool.Candidate, bool) {
	snapshot := e.snapshot.Load()
	if snapshot == nil || len(snapshot.Candidates) == 0 {
		return pool.Candidate{}, false
	}
	now := e.clock.Now()
	if e.gateActiveLocked(now) {
		e.counters.GateHits.Add(1)
		return pool.Candidate{}, false
	}
	if candidate, ok := e.scanLocked(snapshot, e.cursor); ok {
		return candidate, true
	}
	e.refreshCoolingLocked(now)
	if candidate, ok := e.scanLocked(snapshot, e.cursor); ok {
		return candidate, true
	}
	if e.cursor == 0 && !e.hasCycleCoolingLocked() {
		return pool.Candidate{}, false
	}
	e.beginLapLocked()
	if candidate, ok := e.scanLocked(snapshot, 0); ok {
		return candidate, true
	}
	return pool.Candidate{}, false
}

// scanLocked searches [from, len) for an available node. Used-this-lap and
// in-use nodes are not available by construction (their status is cooling or
// in_use), so the scan is position-ordered and allocation-free.
func (e *Engine) scanLocked(snapshot *Snapshot, from int) (pool.Candidate, bool) {
	for i := from; i < len(snapshot.Candidates) && i < len(e.states); i++ {
		if e.states[i].status != nodeAvailable {
			continue
		}
		key := snapshot.Candidates[i].Key
		if e.used[key] {
			continue
		}
		e.states[i].status = nodeInUse
		e.used[key] = true
		e.cursor = i + 1
		return snapshot.Candidates[i], true
	}
	return pool.Candidate{}, false
}

// beginLapLocked starts the next lap: the cursor wraps, the used set clears,
// and cooling nodes whose policy is the built-in cycle become available
// again. Policy-managed cooling (fixed/probe/extract/chain) is not resurrected
// by a wrap; only the scheduler or a due deadline returns it.
func (e *Engine) beginLapLocked() {
	e.cycle++
	e.counters.Cycles.Add(1)
	e.cursor = 0
	clear(e.used)
	for i := range e.states {
		state := &e.states[i]
		if state.status == nodeCooling && state.cycleReturnable() {
			state.status = nodeAvailable
		}
	}
	e.updateCoolingGaugeLocked()
}

// cycleReturnable reports whether a lap wrap may re-enable this cooling node:
// a legacy/cycle plan has no deadline and returns on the next lap.
func (s *nodeState) cycleReturnable() bool {
	return s.plan.Policy == nil || s.plan.Policy.Kind == PolicyCycle
}

// hasCycleCoolingLocked reports whether a wrap can re-enable at least one
// cycle-cooled node. Policy-managed cooling does not justify a wrap.
func (e *Engine) hasCycleCoolingLocked() bool {
	for i := range e.states {
		state := &e.states[i]
		if state.status == nodeCooling && state.cycleReturnable() {
			return true
		}
	}
	return false
}

// refreshCoolingLocked applies elapsed deadlines without a scheduler hop: it
// runs only on the exhaustion path (nothing available), so its O(N) scan is
// bounded by the pool size. Expired gates are dropped here too.
func (e *Engine) refreshCoolingLocked(now time.Time) {
	for i := range e.states {
		state := &e.states[i]
		if state.status != nodeCooling || state.plan.Policy == nil {
			continue
		}
		switch state.plan.Policy.Kind {
		case PolicyFixed, PolicyExtract:
			if state.plan.Job == jobNone && !state.plan.Due.IsZero() && !state.plan.Due.After(now) {
				state.status = nodeAvailable
			}
		case PolicyCycle, PolicyProbe, PolicyChain:
			// Cycle returns on a lap; probe/chain are advanced by the
			// scheduler, never by a pick-time refresh.
		}
	}
	for key, due := range e.gates {
		if !due.After(now) {
			delete(e.gates, key)
		}
	}
	e.updateCoolingGaugeLocked()
}

// gateActiveLocked reports an active provider-level gate. Gates are checked at
// pick time, so no slot can bypass them.
func (e *Engine) gateActiveLocked(now time.Time) bool {
	for _, due := range e.gates {
		if due.After(now) {
			return true
		}
	}
	return false
}

// updateCoolingGaugeLocked refreshes rotation_cooling.
func (e *Engine) updateCoolingGaugeLocked() {
	var cooling int64
	for i := range e.states {
		if e.states[i].status == nodeCooling {
			cooling++
		}
	}
	e.counters.Cooling.Store(cooling)
}

// nextReturnLocked reports the earliest cooling deadline inside budget, or
// the end of the budget while a probe is in flight (§6.5.7). A zero result
// means no bounded wait can help. R53 ruling: only node cooling deadlines
// participate — provider gates are not cooling deadlines and intentionally do
// not shorten this wait; do not "fix" the scan to include them.
func (e *Engine) nextReturnLocked(now time.Time, budget time.Duration) time.Time {
	if budget <= 0 {
		return time.Time{}
	}
	window := now.Add(budget)
	var earliest time.Time
	for i := range e.states {
		state := &e.states[i]
		if state.status != nodeCooling || state.plan.Due.IsZero() || state.plan.Due.After(window) {
			continue
		}
		if earliest.IsZero() || state.plan.Due.Before(earliest) {
			earliest = state.plan.Due
		}
	}
	if !earliest.IsZero() {
		return earliest
	}
	if e.probeInFlight.Load() > 0 {
		return window
	}
	return time.Time{}
}

// markRemovedLocked drops a node whose override failed out of the ring until
// a later snapshot re-admits it as available (§6.5.1).
func (e *Engine) markRemovedLocked(key string) {
	snapshot := e.snapshot.Load()
	if snapshot == nil {
		return
	}
	for i, candidate := range snapshot.Candidates {
		if candidate.Key == key && i < len(e.states) && e.states[i].status == nodeInUse {
			e.states[i] = nodeState{status: nodeRemoved}
			e.updateCoolingGaugeLocked()
			return
		}
	}
}

// markCoolingLocked parks a released node until the next lap (the legacy
// cycle/pre-policy path).
func (e *Engine) markCoolingLocked(key string) {
	snapshot := e.snapshot.Load()
	if snapshot == nil {
		return
	}
	for i, candidate := range snapshot.Candidates {
		if candidate.Key == key && i < len(e.states) && e.states[i].status == nodeInUse {
			e.states[i].status = nodeCooling
			e.states[i].plan = ReturnPlan{}
			e.states[i].attempt = 0
			e.states[i].planGen = 0
			e.states[i].coolingAt = e.clock.Now()
			e.updateCoolingGaugeLocked()
			return
		}
	}
}

// ringCountsLocked summarises the ring for the exhaustion error/diagnostic
// line. It runs only when nothing is available, so its O(N) cost is bounded
// by the pool size (§13.1).
func (e *Engine) ringCountsLocked(snapshot *Snapshot) (int, int, int) {
	var available, inUse, cooling int
	for i := range snapshot.Candidates {
		if i >= len(e.states) {
			break
		}
		switch e.states[i].status {
		case nodeAvailable:
			available++
		case nodeInUse:
			inUse++
		case nodeCooling:
			cooling++
		case nodeRemoved:
			// A removed node is not part of the live ring; it is counted
			// nowhere and re-enters only through a later snapshot.
		}
	}
	return available, inUse, cooling
}
