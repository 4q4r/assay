package rotate

import (
	"context"
	"errors"
	"net"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"assay/internal/pool"
)

// Mode selects how the engine hands exits to clients.
type Mode string

// The three rotation modes (design §4.1).
const (
	ModeCommon Mode = "common"
	ModePerIP  Mode = "per-ip"
	ModePerHit Mode = "per-hit"
)

// ClientKey is the normalized peer IP of a client, as text.
type ClientKey string

// Errors reported by the client modes.
var (
	// ErrModeNotAllowed means the operation does not exist in the
	// configured mode.
	ErrModeNotAllowed = errors.New("rotate: not available in this mode")
	// ErrNotReady means the exit exists but holds no pin right now.
	ErrNotReady = errors.New("rotate: exit is not ready")
	// ErrUnknownClient means the client address carries no identity.
	ErrUnknownClient = errors.New("rotate: client address is unknown")
)

// slotSource is the slot sequence of one hit; *Hit and *ClientHit both
// satisfy it, so the proxy's hit paths can serve both modes.
type slotSource interface {
	NextSlot() (*Slot, error)
	Report(slot *Slot, result AttemptResult)
	// Touch records client activity outside hits (relayed datagrams).
	Touch()
	// End closes the hit.
	End()
}

// Touch is a no-op for a per-hit hit: the cursor keeps no client state.
func (h *Hit) Touch() {}

// End is a no-op for a per-hit hit: the per-hit path keeps no hit-end state.
func (h *Hit) End() {}

// owner is the engine-side record of one client, or of the shared exit in
// common mode. Every field except lastActive is guarded by e.mu; lastActive
// is an atomic so a datagram touch takes no engine lock.
type owner struct {
	key        ClientKey
	slot       int // owned slot index; -1 while unassigned
	sel        pool.Selector
	lastActive atomic.Int64 // Unix nanoseconds
	hits       uint64       // one per hit (the first hand-out), mirroring the engine's Hits
	failures   uint64       // one per failed attempt report, not per hit
	rotations  uint64
	used       []string // node keys left or failed on this owner, oldest first
}

func (o *owner) addUsedKey(key string) {
	if key == "" || slices.Contains(o.used, key) {
		return
	}
	o.used = append(o.used, key)
}

func (o *owner) removeUsedKey(key string) {
	for i, k := range o.used {
		if k == key {
			o.used = append(o.used[:i], o.used[i+1:]...)
			return
		}
	}
}

// borrowedSlot remembers a free slot this hit re-pinned for a failover
// candidate, so the hit can pin it back (restore, design §4.4, call 26).
type borrowedSlot struct {
	index   int
	candKey string
	prev    slotNode
}

// attemptRecord is one handed-out slot's bookkeeping: the slot handed to the
// proxy, the node key it carries, and the attempt kind and report state. One
// record per attempt, at most maxAttempts per hit, so the slice is
// preallocated once per hit and never grows.
type attemptRecord struct {
	slot     *Slot
	nodeKey  string
	isCand   bool
	reported bool
}

// ClientHit is one client request/connection rotation sequence in common and
// per-ip modes. The first slot is the client's own exit; later slots are
// failover candidates. The hit carries no context on purpose: request-path
// pins are independent of the caller's cancellation by design.
type ClientHit struct {
	engine      *Engine
	key         ClientKey
	modeErr     error
	ownerPtr    atomic.Pointer[owner]
	records     []attemptRecord // capacity maxAttempts, allocated in StartClientHit
	borrowed    []borrowedSlot
	attempts    int
	deliveredAt int // index into records of the delivered attempt; -1 = none
	retrySame   bool
	ended       bool
}

// Compile-time proof that both hit types satisfy the slotSource contract.
var (
	_ slotSource = (*Hit)(nil)
	_ slotSource = (*ClientHit)(nil)
)

// NormalizeClientAddr extracts the normalized client identity from a peer
// address: the IP without port and zone, IPv4-mapped forms unmapped. It
// reports false for addresses without an IP.
func NormalizeClientAddr(addr net.Addr) (ClientKey, bool) {
	switch a := addr.(type) {
	case *net.TCPAddr:
		return clientKeyFromIP(a.IP)
	case *net.UDPAddr:
		return clientKeyFromIP(a.IP)
	default:
		return "", false
	}
}

func clientKeyFromIP(ip net.IP) (ClientKey, bool) {
	if ip == nil {
		return "", false
	}
	// An IPv4-mapped IPv6 address renders as its IPv4 form; the zone lives
	// on the address type and never reaches this function.
	if v4 := ip.To4(); v4 != nil {
		return ClientKey(v4.String()), true
	}
	return ClientKey(ip.String()), true
}

// StartClientHit begins one client hit in common and per-ip modes. The slot
// is resolved lazily at the hit's first NextSlot. The context is accepted for
// interface symmetry with the proxy's hit paths and deliberately not stored:
// request-path pins are bounded by dialTimeout and independent of the
// caller's cancellation. In per-hit mode the returned hit refuses every slot
// request.
func (e *Engine) StartClientHit(_ context.Context, key ClientKey) *ClientHit {
	h := &ClientHit{
		engine:      e,
		key:         key,
		deliveredAt: -1,
		// The slice is allocated once here: every hit holds at most
		// maxAttempts records, so the measured loop never calls growslice.
		records: make([]attemptRecord, 0, maxAttempts),
	}
	if e.mode == ModePerHit {
		h.modeErr = ErrModeNotAllowed
	}
	return h
}

// Mode returns the configured rotation mode.
func (e *Engine) Mode() Mode { return e.mode }

// ClientIdle returns the configured per-ip idle timeout: the value the
// configuration carried, or the DefaultClientIdle the engine substituted for
// an unset value (validateEngineConfig). It is the engine-side echo the
// supervisor wiring is tested against.
func (e *Engine) ClientIdle() time.Duration { return e.cfg.ClientIdle }

// ownerRecordLocked returns the owner record for the key: the shared record
// in common mode, the per-ip record otherwise.
func (e *Engine) ownerRecordLocked(key ClientKey) *owner {
	if e.mode == ModeCommon {
		return e.shared
	}
	return e.clients[key]
}

// slotNodeAt returns the slot's current node.
func (e *Engine) slotNodeAt(index int) slotNode {
	e.mu.Lock()
	defer e.mu.Unlock()
	if index < 0 || index >= len(e.slots) {
		return slotNode{}
	}
	return e.slots[index].node
}

// handOut records one handed-out slot for this hit, counts the slot's
// hand-out and refreshes the owner's activity.
func (h *ClientHit) handOut(index int, node slotNode, isCandidate bool) (*Slot, error) {
	e := h.engine
	e.mu.Lock()
	def := e.defs[index]
	e.slotEpoch++
	epoch := e.slotEpoch
	// One per slot hand-out, the convention of the per-hit cursor: hits
	// counts the hit once, the slot counts how often it was handed out.
	e.slots[index].hits++
	first := len(h.records) == 0
	if o := h.ownerPtr.Load(); o != nil {
		o.lastActive.Store(e.clock.Now().UnixNano())
		if first {
			// One increment per hit, at the first hand-out: hits counts
			// requests, not slot hand-outs (the engine's Hits convention).
			o.hits++
		}
	}
	e.mu.Unlock()
	slot := &Slot{Index: index, User: def.user, Pass: def.pass, Balancer: def.balancer, Tag: node.tag, epoch: epoch}
	h.records = append(h.records, attemptRecord{slot: slot, nodeKey: node.key, isCand: isCandidate})
	h.attempts++
	if first {
		e.counters.Hits.Add(1)
	}
	return slot, nil
}

// NextSlot returns the slot the client hit currently uses. The first call
// assigns a new client and returns its exit; later calls hand out failover
// candidates after a dead exit (design §4.4).
func (h *ClientHit) NextSlot() (*Slot, error) {
	if h == nil || h.engine == nil {
		return nil, ErrPoolEmpty
	}
	if h.modeErr != nil {
		return nil, h.modeErr
	}
	if h.key == "" && h.engine.mode == ModePerIP {
		// An unidentified connection is refused in per-ip only (design
		// Appendix A call 29); in common the key is ignored.
		return nil, ErrUnknownClient
	}
	if h.attempts >= maxAttempts {
		return nil, ErrPoolEmpty
	}
	if h.retrySame && len(h.records) > 0 {
		// A loopback-core failure is not evidence against the exit: the
		// same slot is handed out again (call 25).
		h.retrySame = false
		last := h.records[len(h.records)-1]
		return h.handOut(last.slot.Index, h.engine.slotNodeAt(last.slot.Index), last.isCand)
	}
	if h.ownerPtr.Load() == nil {
		return h.firstSlot()
	}
	return h.failoverSlot()
}

// firstSlot resolves the hit's owner and hands out its exit, assigning a
// fresh record when the client is new (design §4.3 assignment).
func (h *ClientHit) firstSlot() (*Slot, error) {
	e := h.engine
	e.mu.Lock()
	o := e.ownerRecordLocked(h.key)
	assigned := o != nil && o.slot >= 0
	e.mu.Unlock()

	if assigned {
		h.ownerPtr.Store(o)
		node := e.slotNodeAt(o.slot)
		if node.key == "" {
			e.counters.PoolEmpty.Add(1)
			return nil, ErrPoolEmpty
		}
		return h.handOutOwnerSlot(o, o.slot, node)
	}

	// New client, or a record whose assignment has not completed: the
	// assignment is a request-path move and runs under the move lock.
	e.moveMu.Lock()
	defer e.moveMu.Unlock()
	e.mu.Lock()
	o = e.ownerRecordLocked(h.key)
	needAssign := o == nil || o.slot < 0
	idx := -1
	if !needAssign {
		// The record was assigned while we waited for the move lock.
		idx = o.slot
	}
	e.mu.Unlock()
	if needAssign {
		rec, assignedIdx, err := e.assignClientLocked(h.key, o)
		if err != nil {
			return nil, err
		}
		o = rec
		idx = assignedIdx
	}
	node := e.slotNodeAt(idx)
	if node.key == "" {
		return nil, ErrPoolEmpty
	}
	e.mu.Lock()
	pinned := e.slots[idx].pinned
	gone := e.ownerRecordLocked(h.key) != o
	e.mu.Unlock()
	if gone {
		return nil, ErrPoolEmpty
	}
	if !pinned {
		// The record was assigned meanwhile but still holds no pin: a pin
		// is in flight or a move failed; fail closed without pinning.
		return nil, ErrNotReady
	}
	h.ownerPtr.Store(o)
	return h.handOut(idx, node, false)
}

// handOutOwnerSlot hands out the owner's own slot, waiting for any pin in
// flight on the move lock first; still unpinned afterwards: ErrNotReady.
func (h *ClientHit) handOutOwnerSlot(o *owner, index int, node slotNode) (*Slot, error) {
	e := h.engine
	e.mu.Lock()
	pinned := e.slots[index].pinned
	e.mu.Unlock()
	if pinned {
		return h.handOut(index, node, false)
	}
	e.moveMu.Lock()
	defer e.moveMu.Unlock()
	e.mu.Lock()
	if e.ownerRecordLocked(h.key) != o || o.slot != index {
		// The owner was released or moved while we waited (call 33).
		e.mu.Unlock()
		return nil, ErrPoolEmpty
	}
	node = e.slots[index].node
	if node.key == "" {
		e.mu.Unlock()
		return nil, ErrPoolEmpty
	}
	pinned = e.slots[index].pinned
	e.mu.Unlock()
	if pinned {
		// handOut takes e.mu itself: never call it while e.mu is held.
		return h.handOut(index, node, false)
	}
	return nil, ErrNotReady
}

// failoverSlot hands out the hit's next failover candidate after a dead exit
// (design §4.4). The owner does not move until a candidate delivers.
func (h *ClientHit) failoverSlot() (*Slot, error) {
	e := h.engine
	o := h.ownerPtr.Load()
	e.moveMu.Lock()
	defer e.moveMu.Unlock()
	e.mu.Lock()
	if e.ownerRecordLocked(h.key) != o {
		// The owner was released while the hit ran (call 33).
		e.mu.Unlock()
		return nil, ErrPoolEmpty
	}
	order := e.ownerOrderLocked(o)
	if len(order) == 0 {
		e.counters.PoolEmpty.Add(1)
		e.mu.Unlock()
		return nil, ErrPoolEmpty
	}
	triedKeys := make(map[string]struct{}, len(h.records))
	for _, r := range h.records {
		triedKeys[r.nodeKey] = struct{}{}
	}
	curKey := ""
	if o.slot >= 0 && o.slot < len(e.slots) {
		curKey = e.slots[o.slot].node.key
	}
	cand, _, ok := e.nextCandidateLocked(order, curKey, triedKeys)
	idx, prev, needPin := -1, slotNode{}, false
	if ok {
		idx, prev, needPin = e.pickFailoverSlotLocked(cand, h.triedSlotIndexes())
	}
	e.mu.Unlock()
	if !ok || idx < 0 {
		return nil, ErrPoolEmpty
	}
	node := candidateNode(cand)
	if needPin {
		// A failed candidate pin is fatal for this call (the pinSync rule,
		// plan Task 1): the slot stays as pinSync left it (previous node,
		// unpinned, needsRepin; the worker converges the core), nothing is
		// borrowed or handed out, and the candidate never joins the owner's
		// history — the node did not fail, the core call did.
		if err := e.pinSync(context.Background(), idx, node); err != nil {
			return nil, ErrNotReady
		}
		h.borrowed = append(h.borrowed, borrowedSlot{index: idx, candKey: node.key, prev: prev})
	}
	return h.handOut(idx, node, true)
}

// triedSlotIndexes collects the slots this hit already received.
func (h *ClientHit) triedSlotIndexes() map[int]struct{} {
	out := make(map[int]struct{}, len(h.records))
	for _, r := range h.records {
		out[r.slot.Index] = struct{}{}
	}
	return out
}

// Report records one attempt result. A slot can be reported once: after any
// report for a slot (matched by index and epoch), later reports for that same
// slot are ignored.
func (h *ClientHit) Report(slot *Slot, result AttemptResult) {
	if h == nil || h.engine == nil || slot == nil || h.modeErr != nil {
		return
	}
	idx := -1
	for i, r := range h.records {
		if r.slot.epoch == slot.epoch && r.slot.Index == slot.Index {
			idx = i
			break
		}
	}
	if idx < 0 || h.records[idx].reported {
		return
	}
	h.records[idx].reported = true
	switch result {
	case AttemptDelivered:
		h.deliveredAt = idx
		if h.records[idx].isCand {
			h.promote(idx)
		}
	case AttemptZeroByte, AttemptTimeout:
		h.recordFailure(idx)
	case AttemptConnectFailed:
		// Loopback-core failure: the same slot is retried; nothing changes.
		h.retrySame = true
	}
}

// recordFailure accounts a dead-exit report. A failing candidate joins the
// owner's used list (call 24); the owner's own exit does not move yet.
func (h *ClientHit) recordFailure(idx int) {
	e := h.engine
	e.counters.Retries.Add(1)
	o := h.ownerPtr.Load()
	e.mu.Lock()
	if o != nil {
		o.failures++
		if h.records[idx].isCand {
			o.addUsedKey(h.records[idx].nodeKey)
		}
	}
	e.mu.Unlock()
}

// promote moves the owner onto the candidate that delivered its first byte
// (design §4.4): the vacated slot gets the eviction marker of markDelivered,
// its node joins the owner's used list, and every other borrowed slot is
// pinned back synchronously. The move is refused when the delivered slot was
// taken by another client record meanwhile (final review A F-1): two records
// must never own one slot. A completed move is one journal line.
func (h *ClientHit) promote(delivered int) {
	e := h.engine
	o := h.ownerPtr.Load()
	if o == nil {
		return
	}
	newIdx := h.records[delivered].slot.Index
	newKey := h.records[delivered].nodeKey
	e.moveMu.Lock()
	defer e.moveMu.Unlock()
	e.mu.Lock()
	if e.ownerRecordLocked(h.key) != o {
		// The owner was released while the hit ran: never touch the slot's
		// new owner (call 33). The borrows stay recorded; End() restores
		// them.
		e.mu.Unlock()
		return
	}
	if other := e.ownerOfSlotLocked(newIdx); other != nil && other != o {
		// The delivered slot was taken by another client record while the
		// failover ran — a concurrent rotation or the other client's first
		// assignment picked the slot this hit borrowed as free (final
		// review A F-1): two records must never own one slot, so the
		// promotion is refused. The owner keeps its old slot and exit, the
		// old slot is not evicted, the owned slot's borrow is dropped (the
		// slot is owned now), every other borrowed slot is restored, and
		// the hit counts as a failure for its owner.
		e.mu.Unlock()
		h.restoreBorrowed(newIdx)
		e.mu.Lock()
		o.failures++
		e.mu.Unlock()
		return
	}
	oldIdx := o.slot
	var oldNode slotNode
	if newIdx != oldIdx {
		oldNode = e.slots[oldIdx].node
		o.slot = newIdx
		o.addUsedKey(oldNode.key)
		o.removeUsedKey(newKey)
	}
	e.mu.Unlock()
	if newIdx != oldIdx {
		// promote holds moveMu here (e.mu was released above): the inner
		// variant applies the marker under the move lock without retaking
		// it.
		e.markDeliveredLocked(oldIdx)
		// One journal line per exit change: which owner left which exit for
		// which, and on which attempt of the hit. The line names no slot
		// account and no password.
		e.logf("event=rotation_failover client=%s from_slot=%d from_node=%s to_slot=%d to_node=%s attempts=%d\n",
			ownerLabel(e.mode, h.key), oldIdx, oldNode.tag, newIdx, h.records[delivered].slot.Tag, delivered+1)
	}
	h.restoreBorrowed(newIdx)
}

// restoreBorrowed pins back every slot this hit re-pinned, except keep.
func (h *ClientHit) restoreBorrowed(keep int) {
	for _, b := range h.borrowed {
		if b.index != keep {
			h.restoreSlot(b)
		}
	}
	h.borrowed = nil
}

// restoreSlot pins one borrowed slot back to the node it held before the
// hit's re-pin (call 26). The restore is skipped when the slot is owned,
// evicted, or was reassigned by someone else meanwhile.
func (h *ClientHit) restoreSlot(b borrowedSlot) {
	e := h.engine
	e.mu.Lock()
	if b.index < 0 || b.index >= len(e.slots) || e.ownedByRecordLocked(b.index) || e.slots[b.index].pendingRepin {
		e.mu.Unlock()
		return
	}
	st := e.slots[b.index]
	switch {
	case st.node.key == b.candKey:
		// Our re-pin still stands: pin the slot back to its previous node.
	case st.node.key == b.prev.key && !st.pinned && st.needsRepin && b.prev.key != "":
		// Our pin failed and nothing converged it yet: finish the restore.
	default:
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	if b.prev.key == "" {
		// The slot held nothing before the borrow; it keeps the candidate
		// node as a normal spare.
		return
	}
	// Caller holds the move lock for whole-restore serialization. A restore
	// whose pin the core refused keeps the pin-failure line of pinSync and
	// writes no re-pin line.
	if err := e.pinSync(context.Background(), b.index, b.prev); err == nil {
		e.logf("event=rotation_repinned slot=%d node=%s reason=%s\n", b.index, b.prev.tag, reasonRestore)
	}
}

// Touch refreshes the owner's activity without taking the engine lock.
func (h *ClientHit) Touch() {
	if h == nil || h.engine == nil {
		return
	}
	if o := h.ownerPtr.Load(); o != nil {
		o.lastActive.Store(h.engine.clock.Now().UnixNano())
	}
}

// End closes the hit. Every borrowed slot still recorded is pinned back
// synchronously (call 26): a delivery normally leaves nothing borrowed —
// promote restores the other borrows and drops the promoted slot — but a
// promotion refused because the owner record was released mid-flight leaves
// every borrow recorded, so End() restores them regardless of the delivery
// (final review A F-3 / B M1): a free slot must never stay pinned to a
// candidate indefinitely. The client record is NOT released: it lives for
// client_idle regardless of connections (call 22).
func (h *ClientHit) End() {
	if h == nil || h.engine == nil || h.modeErr != nil || h.ended {
		return
	}
	h.ended = true
	if h.deliveredAt >= 0 && len(h.borrowed) == 0 {
		return // restored at delivery
	}
	e := h.engine
	e.moveMu.Lock()
	defer e.moveMu.Unlock()
	for _, b := range h.borrowed {
		h.restoreSlot(b)
	}
	h.borrowed = nil
}

// RotateOutcome is the result of one successful rotation. The name is fixed
// by the plan's Task 1 interface.
//
//nolint:revive // the plan's Task 1 interface fixes the name RotateOutcome
type RotateOutcome struct {
	Client    ClientKey // empty in common
	Node      string    // internal node tag
	Country   string
	City      string
	Shared    bool // the pool is exhausted: another owner uses the node
	Rotations uint64
	Slot      int // index of the slot that now holds the exit
}

// RotateClient rotates the client's exit (design §4.3). A nil pool selector
// selects the global pool; in common mode the selector is ignored and the
// shared exit rotates for everybody.
func (e *Engine) RotateClient(ctx context.Context, key ClientKey, sel *pool.Selector) (RotateOutcome, error) {
	if e.mode == ModePerHit {
		return RotateOutcome{}, ErrModeNotAllowed
	}
	if key == "" && e.mode == ModePerIP {
		return RotateOutcome{}, ErrUnknownClient
	}
	e.moveMu.Lock()
	defer e.moveMu.Unlock()
	o, created, order, err := e.resolveRotateOwnerLocked(key, sel)
	if err != nil {
		return RotateOutcome{}, err
	}
	if o.slot < 0 {
		// A requester without an exit gets its first exit from the rotate
		// call itself (design §4.7, call 13).
		e.mu.Unlock()
		return e.rotateFirstExitLocked(ctx, key, o, created)
	}
	curKey := e.slots[o.slot].node.key
	cand, shared, ok := e.nextCandidateLocked(order, curKey, nil)
	e.mu.Unlock()
	if !ok {
		return RotateOutcome{}, ErrPoolEmpty
	}
	newNode := candidateNode(cand)
	e.mu.Lock()
	idx, needPin := e.pickMoveSlotLocked(cand)
	oldKey := e.slots[o.slot].node.key
	e.mu.Unlock()
	if idx < 0 {
		// No free slot: common mode with one slot re-pins the owned slot in
		// place (design §4.1, call 14).
		idx = o.slot
		needPin = true
	}
	if needPin {
		if err := e.pinSync(ctx, idx, newNode); err != nil {
			return RotateOutcome{}, ErrNotReady
		}
	}
	e.mu.Lock()
	if e.ownerRecordLocked(key) != o {
		// The idle sweep dropped the client while the pin ran: fail closed.
		e.mu.Unlock()
		return RotateOutcome{}, ErrPoolEmpty
	}
	o.slot = idx
	o.addUsedKey(oldKey)
	o.removeUsedKey(cand.Key)
	o.rotations++
	rotations := o.rotations
	node := e.slots[idx].node
	e.mu.Unlock()
	return newOutcome(e.mode, key, shared, rotations, idx, node), nil
}

// rotateFirstExitLocked serves a rotate request from a requester without an
// exit: the assignment itself is the first exit (design §4.7, call 13). The
// caller holds moveMu and not e.mu.
func (e *Engine) rotateFirstExitLocked(
	ctx context.Context,
	key ClientKey,
	o *owner,
	created bool,
) (RotateOutcome, error) {
	// The first exit of a /rotate is one action with one line, the
	// outcome=rotated line of the endpoint: no assigned line here.
	idx, _, err := e.assignOwnerLocked(ctx, o)
	if err != nil {
		if errors.Is(err, ErrPoolEmpty) && created {
			e.removeUnassignedClientLocked(key, o)
		}
		return RotateOutcome{}, err
	}
	e.mu.Lock()
	o.rotations++
	rotations := o.rotations
	node := e.slots[idx].node
	e.mu.Unlock()
	return newOutcome(e.mode, key, false, rotations, idx, node), nil
}

// newOutcome builds the rotate reply from the owner's post-move state.
func newOutcome(mode Mode, key ClientKey, shared bool, rotations uint64, slot int, node slotNode) RotateOutcome {
	out := RotateOutcome{
		Shared:    shared,
		Node:      node.tag,
		Country:   node.country,
		City:      node.city,
		Rotations: rotations,
		Slot:      slot,
	}
	if mode != ModeCommon {
		out.Client = key
	}
	return out
}

// ownerLabel names the owner of an exit in a journal line: the client's
// address, or "shared" for the one exit of common mode — the owner label of
// the status output.
func ownerLabel(mode Mode, key ClientKey) string {
	if mode == ModeCommon {
		return "shared"
	}
	return string(key)
}

// resolveRotateOwnerLocked resolves or creates the requester's record, sets
// its pool and computes the candidate order. It returns with e.mu held; on
// error e.mu is released. An empty pool removes a record it just created
// (design §4.3). The caller holds moveMu and not e.mu.
func (e *Engine) resolveRotateOwnerLocked(key ClientKey, sel *pool.Selector) (*owner, bool, []pool.Candidate, error) {
	e.mu.Lock()
	o := e.ownerRecordLocked(key)
	created := false
	if o == nil {
		if len(e.clients) >= e.cfg.Slots-1 {
			e.dropLeastRecentlyActiveLocked()
		}
		o = &owner{key: key, slot: -1, sel: e.cfg.Selector}
		o.lastActive.Store(e.clock.Now().UnixNano())
		e.clients[key] = o
		created = true
	}
	if e.mode == ModePerIP {
		// The key's filter stays with the client (design §4.6); nil is the
		// global pool.
		if sel != nil {
			o.sel = *sel
		} else {
			o.sel = e.cfg.Selector
		}
	}
	order := e.ownerOrderLocked(o)
	if len(order) == 0 {
		if created && o.slot < 0 {
			delete(e.clients, key)
		}
		e.counters.PoolEmpty.Add(1)
		e.mu.Unlock()
		return nil, false, nil, ErrPoolEmpty
	}
	return o, created, order, nil
}

// removeUnassignedClientLocked drops a record this engine created and that
// never received a slot (an empty pool removes the new record, design §4.3).
// The caller holds moveMu, not e.mu.
func (e *Engine) removeUnassignedClientLocked(key ClientKey, o *owner) {
	e.mu.Lock()
	if cur, ok := e.clients[key]; ok && cur == o && o.slot < 0 {
		delete(e.clients, key)
	}
	e.mu.Unlock()
}

// assignClientLocked creates the client record when missing and assigns its
// first slot (design §4.3 assignment, call 20). The caller holds moveMu and
// not e.mu.
func (e *Engine) assignClientLocked(key ClientKey, o *owner) (*owner, int, error) {
	e.mu.Lock()
	if o == nil {
		if len(e.clients) >= e.cfg.Slots-1 {
			e.dropLeastRecentlyActiveLocked()
		}
		o = &owner{key: key, slot: -1, sel: e.cfg.Selector}
		o.lastActive.Store(e.clock.Now().UnixNano())
		e.clients[key] = o
	}
	e.mu.Unlock()
	idx, pinned, err := e.assignOwnerLocked(context.Background(), o)
	if err != nil {
		if errors.Is(err, ErrPoolEmpty) {
			e.removeUnassignedClientLocked(key, o)
		}
		return nil, -1, err
	}
	if pinned {
		// One journal line per pin: the request path pinned a slot for this
		// client's first exit. A /rotate that grants a first exit writes its
		// own line instead (rotateFirstExitLocked).
		e.logf("event=rotation_assigned client=%s slot=%d node=%s\n",
			ownerLabel(e.mode, o.key), idx, e.slotNodeAt(idx).tag)
	}
	return o, idx, nil
}

// assignOwnerLocked picks the first free candidate for o and takes a slot
// for it, pinning the slot first when no free slot holds the node (design
// §4.3 assignment, call 20). pinned reports whether the slot had to be
// pinned. The caller holds moveMu and not e.mu. The pin is bounded by
// dialTimeout and independent of the caller's cancellation.
func (e *Engine) assignOwnerLocked(ctx context.Context, o *owner) (int, bool, error) {
	e.mu.Lock()
	order := e.ownerOrderLocked(o)
	if len(order) == 0 {
		e.counters.PoolEmpty.Add(1)
		e.mu.Unlock()
		return -1, false, ErrPoolEmpty
	}
	var cand pool.Candidate
	found := false
	for _, c := range order {
		if e.nodeFreeLocked(c.Key) {
			cand, found = c, true
			break
		}
	}
	if !found {
		e.mu.Unlock()
		return -1, false, ErrPoolEmpty
	}
	idx, needPin := e.pickMoveSlotLocked(cand)
	e.mu.Unlock()
	if idx < 0 {
		// per-ip always keeps one slot free; defensive branch.
		return -1, false, ErrPoolEmpty
	}
	if needPin {
		if err := e.pinSync(ctx, idx, candidateNode(cand)); err != nil {
			return -1, false, ErrNotReady
		}
	}
	e.mu.Lock()
	o.slot = idx
	e.mu.Unlock()
	return idx, needPin, nil
}

// dropLeastRecentlyActiveLocked drops the client whose last activity is the
// oldest (ties: the smallest key) and frees its slot (design §4.5, call 23).
func (e *Engine) dropLeastRecentlyActiveLocked() {
	var victimKey ClientKey
	var victimAt int64
	found := false
	for k, o := range e.clients {
		at := o.lastActive.Load()
		if !found || at < victimAt || (at == victimAt && k < victimKey) {
			victimKey, victimAt, found = k, at, true
		}
	}
	if found {
		delete(e.clients, victimKey)
	}
}

// ownerOrderLocked returns the owner's candidate order: the candidates of the
// owner's own pool in RTT order with the owner's used nodes moved to the end,
// oldest first (design §4.3, §4.6). A pool with no node in the current
// selection is an empty pool: the owner's assignment, rotation and failover
// fail closed, with no fallback to the engine's pool. The caller holds e.mu.
//
// The returned slice is the engine's scratch buffer, valid until the next
// ownerOrderLocked call: every caller consumes the order while holding e.mu
// and never stores it (the order is recomputed on demand instead). The used
// positions are marked once and reused by both passes: no per-call map (the
// rotation profile names the map's hashing as the top cost of the move path)
// and no per-used-key rescan in the append pass.
func (e *Engine) ownerOrderLocked(o *owner) []pool.Candidate {
	cands := e.candidatesLocked(o.sel)
	used := o.used
	if len(used) == 0 {
		return cands
	}
	if cap(e.orderSkip) < len(cands) {
		e.orderSkip = make([]bool, len(cands))
	}
	skip := e.orderSkip[:len(cands)]
	for i := range skip {
		skip[i] = false
	}
	if cap(e.orderPositions) < len(used) {
		e.orderPositions = make([]int, len(used))
	}
	positions := e.orderPositions[:len(used)]
	for j, k := range used {
		i := candidateIndex(cands, k)
		positions[j] = i
		if i >= 0 {
			skip[i] = true
		}
	}
	if cap(e.orderScratch) < len(cands) {
		e.orderScratch = make([]pool.Candidate, 0, len(cands))
	}
	out := e.orderScratch[:0]
	for i, c := range cands {
		if !skip[i] {
			out = append(out, c)
		}
	}
	for _, i := range positions {
		if i >= 0 {
			out = append(out, cands[i])
		}
	}
	return out
}

// nodeFreeLocked reports whether a node is free for the client paths: no
// owner's slot holds it and no evicted slot holds it (call 32). A node held
// by an unowned spare slot is free.
func (e *Engine) nodeFreeLocked(key string) bool {
	if key == "" {
		return false
	}
	for i := range e.slots {
		if e.slots[i].node.key != key {
			continue
		}
		if e.slots[i].pendingRepin {
			return false
		}
		if e.ownedByRecordLocked(i) {
			return false
		}
	}
	return true
}

// ownerCountLocked counts the client records whose slot holds the node.
func (e *Engine) ownerCountLocked(key string) int {
	count := 0
	if e.shared != nil && e.shared.slot >= 0 && e.shared.slot < len(e.slots) &&
		e.slots[e.shared.slot].node.key == key {
		count++
	}
	for _, o := range e.clients {
		if o.slot >= 0 && o.slot < len(e.slots) && e.slots[o.slot].node.key == key {
			count++
		}
	}
	return count
}

// ownedByRecordLocked reports whether any client record owns the slot.
func (e *Engine) ownedByRecordLocked(index int) bool {
	if e.shared != nil && e.shared.slot == index {
		return true
	}
	for _, o := range e.clients {
		if o.slot == index {
			return true
		}
	}
	return false
}

// ownerOfSlotLocked returns the client record that owns the slot, or nil.
// The caller holds e.mu.
func (e *Engine) ownerOfSlotLocked(index int) *owner {
	if e.shared != nil && e.shared.slot == index {
		return e.shared
	}
	for _, o := range e.clients {
		if o.slot == index {
			return o
		}
	}
	return nil
}

// nextCandidateLocked walks the owner's order after the current node for the
// first free candidate, wrapping around; when none is free it applies the
// sharing rule (design §4.3). exclude lists node keys the sequence may not
// pick (already tried in this hit). The caller holds e.mu.
func (e *Engine) nextCandidateLocked(
	order []pool.Candidate,
	curKey string,
	exclude map[string]struct{},
) (pool.Candidate, bool, bool) {
	pos := -1
	for i, c := range order {
		if c.Key == curKey {
			pos = i
			break
		}
	}
	n := len(order)
	for k := range n {
		i := pos + 1 + k
		if pos < 0 {
			i = k
		}
		i %= n
		if pos >= 0 && i == pos {
			continue
		}
		c := order[i]
		if _, skip := exclude[c.Key]; skip {
			continue
		}
		if e.nodeFreeLocked(c.Key) {
			return c, false, true
		}
	}
	cand, ok := e.sharingCandidateLocked(order, pos, exclude)
	return cand, true, ok
}

// sharingCandidateLocked applies the design §4.3 sharing rule: the node with
// the fewest owners, then the lowest RTT, never the owner's own current node
// while another exists. The caller holds e.mu.
func (e *Engine) sharingCandidateLocked(
	order []pool.Candidate,
	pos int,
	exclude map[string]struct{},
) (pool.Candidate, bool) {
	best := -1
	for i, c := range order {
		if pos >= 0 && i == pos {
			continue
		}
		if _, skip := exclude[c.Key]; skip {
			continue
		}
		if best < 0 || e.ownerCountLocked(c.Key) < e.ownerCountLocked(order[best].Key) {
			best = i
		}
	}
	if best >= 0 {
		return order[best], true
	}
	return pool.Candidate{}, false
}

// pickMoveSlotLocked chooses the slot for an assignment or rotation move:
// the lowest-index free slot already pinned to the candidate, else the
// lowest-index free slot (pinned first). The caller holds e.mu.
func (e *Engine) pickMoveSlotLocked(cand pool.Candidate) (int, bool) {
	for i := range e.slots {
		if e.ownedByRecordLocked(i) {
			continue
		}
		if e.slots[i].node.key == cand.Key && e.slots[i].pinned {
			return i, false
		}
	}
	for i := range e.slots {
		if !e.ownedByRecordLocked(i) {
			return i, true
		}
	}
	return -1, false
}

// pickFailoverSlotLocked chooses the slot for a failover candidate: the
// lowest-index free slot already pinned to it, else the lowest-index free
// slot this hit has not tried, else the lowest-index free slot (pinned first
// whenever it is not pinned to the node). The caller holds e.mu.
func (e *Engine) pickFailoverSlotLocked(cand pool.Candidate, triedIdx map[int]struct{}) (int, slotNode, bool) {
	free := make([]int, 0, len(e.slots))
	for i := range e.slots {
		if !e.ownedByRecordLocked(i) {
			free = append(free, i)
		}
	}
	for _, i := range free {
		if e.slots[i].node.key == cand.Key && e.slots[i].pinned {
			return i, e.slots[i].node, false
		}
	}
	for _, i := range free {
		if _, ok := triedIdx[i]; !ok {
			return i, e.slots[i].node, true
		}
	}
	if len(free) > 0 {
		i := free[0]
		return i, e.slots[i].node, true
	}
	return -1, slotNode{}, false
}

// pinSync re-pins a slot to a node synchronously: under e.mu the slot takes
// the node unpinned, the core call runs outside e.mu bounded by dialTimeout
// and independent of the caller's cancellation; success pins it. On failure
// the slot returns to its previous node with needsRepin set (the worker
// converges the core to the engine's view) and ErrNotReady is returned. The
// caller holds moveMu and not e.mu.
func (e *Engine) pinSync(ctx context.Context, index int, node slotNode) error {
	e.mu.Lock()
	if index < 0 || index >= len(e.slots) {
		e.mu.Unlock()
		return ErrNotReady
	}
	st := e.slots[index]
	prev := st.node
	prevPending := st.pendingRepin
	st.node = node
	st.pinned = false
	st.needsRepin = false
	st.pendingRepin = false
	e.slots[index] = st
	e.mu.Unlock()

	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dialTimeout)
	defer cancel()
	err := e.core.OverrideBalancerTarget(pctx, e.defs[index].balancer, node.tag)

	e.mu.Lock()
	defer e.mu.Unlock()
	st = e.slots[index]
	if st.node.key != node.key {
		// The slot moved on meanwhile; the caller's move is moot.
		return ErrNotReady
	}
	if err != nil {
		st.node = prev
		st.pinned = false
		st.needsRepin = true
		st.pendingRepin = prevPending
		e.slots[index] = st
		e.counters.PinFailures.Add(1)
		e.logf("event=rotation_pin_sync_failed slot=%d tag=%s err=%v\n", index, node.tag, err)
		return ErrNotReady
	}
	st.pinned = true
	st.needsRepin = false
	st.pendingRepin = false
	e.slots[index] = st
	e.counters.PinsApplied.Add(1)
	return nil
}

// sweepIdleClients drops per-ip clients idle for ClientIdle (design §4.5);
// their slots become free. It runs on the engine's timer tick (call 16), so
// a client is released between client_idle and client_idle + repin_interval
// (call 30). It changes neither pin nor node state: no move lock.
func (e *Engine) sweepIdleClients() {
	if e.mode != ModePerIP || e.cfg.ClientIdle <= 0 {
		return
	}
	limit := int64(e.cfg.ClientIdle)
	now := e.clock.Now().UnixNano()
	e.mu.Lock()
	for key, o := range e.clients {
		if now-o.lastActive.Load() >= limit {
			delete(e.clients, key)
		}
	}
	e.mu.Unlock()
}

// ClientStatus is the status view of one per-ip client (design §6).
type ClientStatus struct {
	Client     string    `json:"client"`
	Node       string    `json:"node"`
	Country    string    `json:"country"`
	City       string    `json:"city"`
	Pool       string    `json:"pool"` // "<service>" or "<service>/<CC,CC>"
	Hits       uint64    `json:"hits"`
	Failures   uint64    `json:"failures"`
	Rotations  uint64    `json:"rotations"`
	LastActive time.Time `json:"last_active"`
}

// LiveClients returns the per-ip client table sorted by client address; it
// is empty in every other mode.
func (e *Engine) LiveClients() []ClientStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.mode != ModePerIP {
		return nil
	}
	out := make([]ClientStatus, 0, len(e.clients))
	for key, o := range e.clients {
		st := ClientStatus{
			Client:     string(key),
			Pool:       renderSelector(o.sel),
			Hits:       o.hits,
			Failures:   o.failures,
			Rotations:  o.rotations,
			LastActive: time.Unix(0, o.lastActive.Load()),
		}
		if o.slot >= 0 && o.slot < len(e.slots) {
			st.Node = e.slots[o.slot].node.tag
			st.Country = e.slots[o.slot].node.country
			st.City = e.slots[o.slot].node.city
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Client < out[j].Client })
	return out
}

// renderSelector renders a pool selector as "<service>" or
// "<service>/<CC,CC>".
func renderSelector(sel pool.Selector) string {
	if len(sel.Countries) == 0 {
		return string(sel.Service)
	}
	return string(sel.Service) + "/" + strings.Join(sel.Countries, ",")
}
