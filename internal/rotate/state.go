package rotate

import "assay/internal/pool"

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
	status nodeStatus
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
	if candidate, ok := e.scanLocked(snapshot, e.cursor); ok {
		return candidate, true
	}
	if e.cursor == 0 && !e.hasCoolingLocked() {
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
// and every cooling node becomes available again. Nodes still in_use and
// removed nodes never re-enter through a wrap.
func (e *Engine) beginLapLocked() {
	e.cycle++
	e.counters.Cycles.Add(1)
	e.cursor = 0
	clear(e.used)
	for i := range e.states {
		if e.states[i].status == nodeCooling {
			e.states[i].status = nodeAvailable
		}
	}
}

// hasCoolingLocked reports whether a wrap can re-enable at least one node.
// It distinguishes "every node is genuinely in use" (no wrap) from "a failed
// lap left a released node cooling" (wrap immediately, C1).
func (e *Engine) hasCoolingLocked() bool {
	for i := range e.states {
		if e.states[i].status == nodeCooling {
			return true
		}
	}
	return false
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
			e.states[i].status = nodeRemoved
			return
		}
	}
}

// markCoolingLocked parks a released node until the next lap.
func (e *Engine) markCoolingLocked(key string) {
	snapshot := e.snapshot.Load()
	if snapshot == nil {
		return
	}
	for i, candidate := range snapshot.Candidates {
		if candidate.Key == key && i < len(e.states) && e.states[i].status == nodeInUse {
			e.states[i].status = nodeCooling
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
