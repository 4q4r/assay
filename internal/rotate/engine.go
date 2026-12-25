package rotate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"assay/internal/model"
	"assay/internal/pool"
)

// ErrPoolEmpty means the selector/live-tag intersection matched zero nodes.
var ErrPoolEmpty = errors.New("rotate: rotation pool is empty")

// Clock is the time seam: first-byte deadline and re-pin limiting.
type Clock interface {
	Now() time.Time
	NewTimer(after time.Duration) Timer
}

// Timer is the minimum timer surface the engine needs.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// EngineConfig is the engine constructor input.
type EngineConfig struct {
	Slots            int
	Mode             Mode
	BalancerPrefix   string
	Selector         pool.Selector
	SecretFile       string
	FirstByteTimeout time.Duration
	RepinInterval    time.Duration
	// ClientIdle releases a per-ip client after this idle time; an unset
	// value becomes DefaultClientIdle (per-ip only).
	ClientIdle time.Duration
}

// EngineDeps are injected seams.
type EngineDeps struct {
	Core   CoreAPI
	Clock  Clock
	LogOut io.Writer
}

type slotDef struct {
	user     string
	pass     string
	balancer string
}

type slotNode struct {
	key     string
	tag     string
	country string
	city    string
}

type slotRuntime struct {
	node         slotNode
	pinned       bool
	needsRepin   bool
	pendingRepin bool
	// evictedByWave reports that pendingRepin was set by a publication —
	// the owner's pool lost the node — and not by a dead exit. It names the
	// reason of the worker's re-pin and means something only while
	// pendingRepin is set.
	evictedByWave bool
	suspect       bool
	hits          uint64
	failures      uint64
	repins        uint64
	lastFailure   time.Time
	lastRepin     time.Time
}

// Slot is one rotation slot's identity and current pin.
type Slot struct {
	Index    int
	User     string
	Pass     string
	Balancer string
	Tag      string
	epoch    uint64
}

// LiveSlot is the status view of one slot.
type LiveSlot struct {
	Index       int       `json:"index"`
	Tag         string    `json:"tag"`
	Country     string    `json:"country"`
	City        string    `json:"city"`
	Pinned      bool      `json:"pinned"`
	Owner       string    `json:"owner"`
	Hits        uint64    `json:"hits"`
	Failures    uint64    `json:"failures"`
	Repins      uint64    `json:"repins"`
	LastFailure time.Time `json:"last_failure"`
}

// AttemptResult is the outcome of one upstream attempt.
type AttemptResult uint8

const (
	// AttemptDelivered means the upstream produced its first byte on this slot.
	AttemptDelivered AttemptResult = iota
	// AttemptZeroByte means the upstream closed before its first byte.
	AttemptZeroByte
	// AttemptTimeout means no upstream byte arrived within FirstByteTimeout.
	AttemptTimeout
	// AttemptConnectFailed means the loopback dial or handshake failed.
	AttemptConnectFailed
)

// Hit is one client request/connection rotation sequence.
type Hit struct {
	engine      *Engine
	key         string
	slots       []*Slot
	zeroByte    []int
	deliveredAt int
}

type repinRequest struct {
	index int
	key   string
}

// Engine owns the rotation ring and per-slot pin state.
type Engine struct {
	cfg   EngineConfig
	core  CoreAPI
	clock Clock
	logs  io.Writer

	// moveMu serializes every change of a slot's node or pin state:
	// publication, the worker's re-pins and the request-path moves (call
	// 27), so one balancer override is in flight at a time. Lock order is
	// moveMu before mu, never the reverse.
	moveMu sync.Mutex

	mu          sync.Mutex
	snapshot    atomic.Pointer[Snapshot]
	defs        []slotDef
	slots       []slotRuntime
	slotEpoch   uint64
	cursor      int
	cursorByK   map[string]int
	cursorOrder []string
	generation  uint64
	pinnedGen   uint64
	counters    counterTotals

	mode    Mode
	clients map[ClientKey]*owner // per-ip client records
	shared  *owner               // common-mode shared record

	// ownerOrderLocked's reused buffers: the candidate order is rebuilt on
	// every call without allocation. Guarded by e.mu (every caller holds
	// it); the returned order is consumed before the next call and never
	// stored.
	orderScratch   []pool.Candidate
	orderSkip      []bool
	orderPositions []int

	// pools carries the per-owner pool machinery: the retained wave inputs,
	// the per-selector candidate cache and the previous per-pool tag lists
	// behind Reconcile's short-circuit. Guarded by mu.
	pools poolState

	repinCh   chan repinRequest
	hookMu    sync.RWMutex
	repinHook func(slotIndex int)
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// NewTimer returns the Timer seam.
func (realClock) NewTimer(after time.Duration) Timer { //nolint:ireturn,nolintlint // Clock seam
	return realTimer{timer: time.NewTimer(after)}
}

type realTimer struct{ timer *time.Timer }

func (t realTimer) C() <-chan time.Time { return t.timer.C }
func (t realTimer) Stop() bool          { return t.timer.Stop() }

func validateEngineConfig(cfg *EngineConfig) error {
	switch cfg.Mode {
	case ModeCommon, ModePerIP, ModePerHit:
	default:
		return fmt.Errorf("rotate: EngineConfig.Mode must be one of common, per-ip or per-hit, got %q", cfg.Mode)
	}
	if cfg.Mode == ModePerIP && cfg.Slots < 2 {
		return fmt.Errorf("rotate: per-ip mode requires at least 2 Slots (one slot stays free), got %d", cfg.Slots)
	}
	if cfg.Slots < 1 || cfg.Slots > 64 {
		return fmt.Errorf("rotate: Slots = %d is outside 1..64", cfg.Slots)
	}
	if cfg.SecretFile == "" {
		return errors.New("rotate: EngineConfig.SecretFile is required")
	}
	if !filepath.IsAbs(cfg.SecretFile) {
		return fmt.Errorf("rotate: EngineConfig.SecretFile %q must be an absolute path", cfg.SecretFile)
	}
	if cfg.BalancerPrefix == "" {
		cfg.BalancerPrefix = "rot_"
	}
	if cfg.FirstByteTimeout <= 0 {
		cfg.FirstByteTimeout = DefaultFirstByteTimeout
	}
	if cfg.RepinInterval <= 0 {
		cfg.RepinInterval = DefaultRepinInterval
	}
	if cfg.Mode == ModePerIP && cfg.ClientIdle <= 0 {
		cfg.ClientIdle = DefaultClientIdle
	}
	return nil
}

// New validates inputs, loads/creates slot credentials and creates an engine.
func New(cfg EngineConfig, deps EngineDeps) (*Engine, error) {
	if deps.Core == nil {
		return nil, errors.New("rotate: EngineDeps.Core is required")
	}
	if err := validateEngineConfig(&cfg); err != nil {
		return nil, err
	}
	clock := deps.Clock
	if clock == nil {
		clock = realClock{}
	}
	logs := deps.LogOut
	if logs == nil {
		logs = os.Stderr
	}
	secret, err := loadOrCreateSlotSecret(cfg.SecretFile)
	if err != nil {
		return nil, err
	}
	defs := make([]slotDef, cfg.Slots)
	for i := range defs {
		defs[i] = slotDef{user: slotUser(i), pass: deriveSlotPassword(secret, i), balancer: slotBalancer(cfg.BalancerPrefix, i)} //nolint:lll // compact table
	}
	engine := &Engine{
		cfg:       cfg,
		core:      deps.Core,
		clock:     clock,
		logs:      logs,
		defs:      defs,
		slots:     make([]slotRuntime, cfg.Slots),
		cursorByK: make(map[string]int),
		mode:      cfg.Mode,
		clients:   make(map[ClientKey]*owner),
		repinCh:   make(chan repinRequest, cfg.Slots*4),
	}
	if cfg.Mode == ModeCommon {
		// The shared exit owns the first slot (design §4.1, call 14).
		shared := &owner{slot: 0, sel: cfg.Selector}
		shared.lastActive.Store(clock.Now().UnixNano())
		engine.shared = shared
	}
	return engine, nil
}

func (e *Engine) logf(format string, args ...any) {
	if e.logs == nil {
		return
	}
	_, _ = fmt.Fprintf(e.logs, format, args...)
}

// SetSlotRepinnedHook is a test hook called after a repin succeeds.
func (e *Engine) SetSlotRepinnedHook(fn func(slotIndex int)) {
	e.hookMu.Lock()
	e.repinHook = fn
	e.hookMu.Unlock()
}

func (e *Engine) callRepinHook(index int) {
	e.hookMu.RLock()
	fn := e.repinHook
	e.hookMu.RUnlock()
	if fn != nil {
		fn(index)
	}
}

// Update rebuilds the ring from a selection and live core tags.
func (e *Engine) Update(sel *model.Selection, geo map[string]*model.GeoRecord, liveTags []string) {
	candidates := pool.Match(sel, geo, e.cfg.Selector)
	e.publish(intersectByTag(candidates, liveTags), sel, geo, liveTags)
}

// The reasons of a re-pin journal line (event=rotation_repinned).
const (
	// reasonDeadExit: the slot was evicted because its exit died in a hit.
	reasonDeadExit = "dead-exit"
	// reasonSelection: a selection wave changed the slot's binding, or
	// removed the node of an owned slot that the worker then re-pinned.
	reasonSelection = "selection"
	// reasonReapply: the worker re-applied the slot's current node; no exit
	// changed.
	reasonReapply = "reapply"
	// reasonRestore: a failover had borrowed the slot for a candidate that
	// did not become the exit; the slot was pinned back to the node it held
	// before.
	reasonRestore = "restore"
)

// publish applies one wave's candidate list to the ring. The wave's inputs
// (selection rows, geo map, live tags) are retained as private copies under
// the engine mutex and the per-selector candidate cache is dropped with them.
// A nil selection keeps the rows of the last Update. Every pin the
// publication applies to a slot whose node or tag changed in it is one journal
// line.
func (e *Engine) publish(
	candidates []pool.Candidate,
	sel *model.Selection,
	geo map[string]*model.GeoRecord,
	liveTags []string,
) {
	e.moveMu.Lock()
	defer e.moveMu.Unlock()

	e.mu.Lock()
	e.pools.retainLocked(sel, geo, liveTags)

	e.generation++
	e.pinnedGen = 0
	// The snapshot is stored before the keep loop: the per-slot judging below
	// reads the current wave's engine list through candidatesLocked, and the
	// whole section is under the engine mutex, so no reader sees the
	// intermediate state.
	e.snapshot.Store(&Snapshot{Generation: e.generation, Candidates: candidates})

	used := make(map[string]struct{}, len(candidates))
	kept := make([]slotRuntime, len(e.slots))
	for i, slot := range e.slots {
		if slot.node.key == "" {
			continue
		}
		// Every slot is judged against the candidate list of its own pool:
		// the owner's pool for an owned slot, the engine's pool for a free
		// slot (design §4.6).
		poolCands := e.candidatesLocked(e.slotPoolLocked(i))
		if idx := candidateIndex(poolCands, slot.node.key); idx >= 0 {
			cand := poolCands[idx]
			oldTag := slot.node.tag
			// Evicted and still waiting for a node no slot uses (design
			// §4.4): a candidate set that adds no node is no cure. The slot
			// stays unpinned on its old binding and is skipped by rotation;
			// the re-pin worker moves it to an unused node when one appears.
			// The old node stays in the used set, so no other slot picks it
			// up either. Keep eviction marker semantics; never raise pinned.
			switch {
			case slot.pendingRepin:
				// Keep eviction marker: unpinned, waiting for an unused node.
				// The node row stays on the old binding until the worker
				// re-pins to an unused node.
			case oldTag != cand.Tag:
				// Same node, different tag: the slot's binding is stale for the
				// core override. Overwrite the row and drop the pin so
				// applyPins re-applies the new tag. Never raise pinned without
				// a core call (R3).
				slot.node = candidateNode(cand)
				slot.pinned = false
				slot.needsRepin = true
				slot.pendingRepin = false
				slot.evictedByWave = false
			default:
				// Same node, same tag: refresh metadata but preserve current
				// pin state. Do not raise pinned without a core call (R3).
				slot.node = candidateNode(cand)
			}
			kept[i] = slot
			used[slot.node.key] = struct{}{}
			continue
		}
		if e.ownedByRecordLocked(i) {
			// An owned slot whose node left its own pool keeps the node with
			// the eviction marker (design §4.6): it is re-pinned inside its
			// owner's pool by the worker, never inside the engine's pool.
			// Its node stays in the used set, so no free slot picks it up
			// meanwhile (call 32).
			//
			// The wave evicted the slot. An owned slot is evicted by a wave
			// only: a dead exit evicts the owner's former slot, which is
			// free by then, so the slot is never waiting for another reason.
			slot.evictedByWave = true
			slot.pinned = false
			slot.needsRepin = true
			slot.pendingRepin = true
			kept[i] = slot
			used[slot.node.key] = struct{}{}
			continue
		}
		kept[i] = slotRuntime{}
	}
	for i := range kept {
		if kept[i].node.key != "" || len(used) >= len(candidates) {
			continue
		}
		cand, ok := nextUnusedCandidate(candidates, used)
		if !ok {
			break
		}
		kept[i] = slotRuntime{node: candidateNode(cand), pinned: false, needsRepin: true}
		used[cand.Key] = struct{}{}
	}
	repinned := selectionRepins(e.slots, kept)
	e.slots = kept
	if e.pinsAllAppliedLocked() {
		// m7: a publication that left every slot already pinned needs no pin
		// work and must stay applied for this generation.
		e.pinnedGen = e.generation
	}
	e.mu.Unlock()

	e.applyPins(context.Background())
	e.logAppliedRepins(repinned)
}

// selectionRepins returns the slots a publication binds to a node or tag they
// did not hold before it: exactly the slots whose pin applyPins will apply —
// not pinned yet and not waiting for the worker's eviction re-pin. The caller
// holds e.mu, with the previous bindings still in previous and the wave's
// result in kept.
func selectionRepins(previous, kept []slotRuntime) []int {
	var repinned []int
	for i := range kept {
		before, after := previous[i].node, kept[i].node
		if after.key != "" && !kept[i].pinned && !kept[i].pendingRepin &&
			(after.key != before.key || after.tag != before.tag) {
			repinned = append(repinned, i)
		}
	}
	return repinned
}

// logAppliedRepins writes the journal line of every slot of repinned whose
// pin the publication that just ran applied; a slot whose pin failed has its
// pin-failure line instead. The caller holds the move lock.
func (e *Engine) logAppliedRepins(repinned []int) {
	if len(repinned) == 0 {
		return
	}
	type appliedPin struct {
		index int
		tag   string
	}
	applied := make([]appliedPin, 0, len(repinned))
	e.mu.Lock()
	for _, index := range repinned {
		if slot := e.slots[index]; slot.pinned {
			applied = append(applied, appliedPin{index: index, tag: slot.node.tag})
		}
	}
	e.mu.Unlock()
	for _, pin := range applied {
		e.logf("event=rotation_repinned slot=%d node=%s reason=%s\n", pin.index, pin.tag, reasonSelection)
	}
}

func candidateNode(c pool.Candidate) slotNode {
	return slotNode{key: c.Key, tag: c.Tag, country: c.Selected.Country, city: c.Selected.City}
}

func candidateIndex(candidates []pool.Candidate, key string) int {
	for i, candidate := range candidates {
		if candidate.Key == key {
			return i
		}
	}
	return -1
}

func nextUnusedCandidate(candidates []pool.Candidate, used map[string]struct{}) (pool.Candidate, bool) {
	for _, candidate := range candidates {
		if _, ok := used[candidate.Key]; ok {
			continue
		}
		return candidate, true
	}
	return pool.Candidate{}, false
}

func (e *Engine) applyPins(ctx context.Context) {
	e.mu.Lock()
	type pin struct {
		index    int
		balancer string
		tag      string
	}
	var pins []pin
	for i, slot := range e.slots {
		// A slot evicted and waiting for a node no slot uses holds no pin:
		// re-applying it would resurrect the dead tag (design §4.4).
		if slot.node.key == "" || slot.pinned || slot.pendingRepin {
			continue
		}
		pins = append(pins, pin{index: i, balancer: e.defs[i].balancer, tag: slot.node.tag})
	}
	gen := e.generation
	e.mu.Unlock()

	for _, p := range pins {
		err := e.core.OverrideBalancerTarget(ctx, p.balancer, p.tag)
		e.mu.Lock()
		if err != nil {
			e.slots[p.index].pinned = false
			e.slots[p.index].needsRepin = true
			e.counters.PinFailures.Add(1)
			e.logf("event=rotation_pin_failed slot=%d tag=%s err=%v\n", p.index, p.tag, err)
		} else {
			e.slots[p.index].pinned = true
			e.slots[p.index].needsRepin = false
			e.slots[p.index].pendingRepin = false
			e.counters.PinsApplied.Add(1)
		}
		e.mu.Unlock()
	}
	e.mu.Lock()
	if e.pinsAllAppliedLocked() {
		e.pinnedGen = gen
	}
	e.mu.Unlock()
}

func (e *Engine) pinsAllAppliedLocked() bool {
	for _, slot := range e.slots {
		if slot.node.key == "" || slot.pendingRepin {
			// No pin to hold: the slot is unassigned, or evicted and
			// waiting for a node no slot uses (design §4.4). It must not
			// block readiness — rotation keeps serving on the other slots.
			continue
		}
		if !slot.pinned {
			return false
		}
	}
	return true
}

// ReapplyPins re-execs every pinned slot.
func (e *Engine) ReapplyPins(ctx context.Context) error {
	e.moveMu.Lock()
	defer e.moveMu.Unlock()

	e.mu.Lock()
	type pin struct {
		index    int
		balancer string
		tag      string
	}
	var pins []pin
	for i, slot := range e.slots {
		// Re-apply only slots that hold a pin. A slot evicted and waiting
		// for a node no slot uses is unpinned on purpose: re-applying its
		// dead tag would hand it back to rotation (design §4.4).
		if slot.node.key == "" || slot.pendingRepin {
			continue
		}
		pins = append(pins, pin{index: i, balancer: e.defs[i].balancer, tag: slot.node.tag})
	}
	gen := e.generation
	e.mu.Unlock()

	var firstErr error
	for _, p := range pins {
		err := e.core.OverrideBalancerTarget(ctx, p.balancer, p.tag)
		e.mu.Lock()
		if err != nil {
			e.slots[p.index].pinned = false
			e.slots[p.index].needsRepin = true
			e.counters.PinFailures.Add(1)
			if firstErr == nil {
				firstErr = err
			}
		} else {
			e.slots[p.index].pinned = true
			e.slots[p.index].needsRepin = false
			e.slots[p.index].pendingRepin = false
			e.counters.PinsApplied.Add(1)
		}
		e.mu.Unlock()
	}
	e.mu.Lock()
	if e.pinsAllAppliedLocked() {
		e.pinnedGen = gen
	}
	e.mu.Unlock()
	return firstErr
}

// PinsApplied reports whether the current generation is fully pinned.
func (e *Engine) PinsApplied() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.pinnedGen == e.generation && e.generation > 0
}

// Run owns the repin worker.
func (e *Engine) Run(ctx context.Context) {
	ticker := e.clock.NewTimer(e.cfg.RepinInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-e.repinCh:
			e.tryRepin(ctx, req)
		case <-ticker.C():
			e.sweepIdleClients()
			e.tryRepinDue(ctx)
			ticker = e.clock.NewTimer(e.cfg.RepinInterval)
		}
	}
}

func (e *Engine) tryRepin(ctx context.Context, req repinRequest) {
	e.moveMu.Lock()
	defer e.moveMu.Unlock()

	e.mu.Lock()
	if req.index < 0 || req.index >= len(e.slots) {
		e.mu.Unlock()
		return
	}
	slot := e.slots[req.index]
	if slot.node.key == "" || slot.node.key != req.key || (!slot.needsRepin && slot.pinned) {
		e.mu.Unlock()
		return
	}
	if !slot.lastRepin.IsZero() && e.clock.Now().Sub(slot.lastRepin) < e.cfg.RepinInterval {
		e.mu.Unlock()
		return
	}
	balancer := e.defs[req.index].balancer
	tag := slot.node.tag
	key := slot.node.key
	// The reason of the re-pin, read before the success below clears the
	// eviction marker: a dead exit, a wave, or neither.
	reason := reasonReapply
	if slot.pendingRepin {
		reason = evictionReason(slot)
		// Eviction (design §4.4): re-pin to a node no slot uses yet. The
		// slot's own old node counts as used, so this path never re-applies
		// the dead tag. The candidate list is the pool of the slot's owner,
		// or the engine's pool for a free slot (design §4.6): an owned
		// evicted slot is re-pinned inside its own pool, never inside the
		// engine's pool.
		used := make(map[string]struct{}, len(e.slots))
		for _, other := range e.slots {
			if other.node.key != "" {
				used[other.node.key] = struct{}{}
			}
		}
		candidate, ok := nextUnusedCandidate(e.candidatesLocked(e.slotPoolLocked(req.index)), used)
		if !ok {
			// No unused node exists: leave the slot unpinned and skipped by
			// rotation until a later Update/Reconcile brings one. The
			// eviction marker stays so a retry reassigns again instead of
			// re-applying the dead tag.
			slot.lastRepin = e.clock.Now()
			e.slots[req.index] = slot
			e.mu.Unlock()
			return
		}
		slot.node = candidateNode(candidate)
		tag = slot.node.tag
		key = slot.node.key
		e.slots[req.index] = slot
	}
	e.mu.Unlock()

	err := e.core.OverrideBalancerTarget(ctx, balancer, tag)
	e.mu.Lock()
	defer e.mu.Unlock()
	slot = e.slots[req.index]
	if slot.node.key != key {
		return
	}
	slot.lastRepin = e.clock.Now()
	if err != nil {
		slot.needsRepin = true
		slot.pinned = false
		e.counters.PinFailures.Add(1)
		e.slots[req.index] = slot
		return
	}
	slot.pinned = true
	slot.needsRepin = false
	slot.suspect = false
	slot.pendingRepin = false
	slot.repins++
	e.counters.PinsApplied.Add(1)
	e.counters.Repins.Add(1)
	e.slots[req.index] = slot
	e.logf("event=rotation_repinned slot=%d node=%s reason=%s\n", req.index, slot.node.tag, reason)
	e.callRepinHook(req.index)
}

func (e *Engine) tryRepinDue(ctx context.Context) {
	e.mu.Lock()
	var reqs []repinRequest
	for i, slot := range e.slots {
		if slot.node.key != "" && !slot.pinned && slot.needsRepin {
			reqs = append(reqs, repinRequest{index: i, key: slot.node.key})
		}
	}
	e.mu.Unlock()
	for _, req := range reqs {
		e.tryRepin(ctx, req)
	}
}

// evictionReason names why the worker re-pins an evicted slot: a wave removed
// its node from its owner's pool, or a dead exit evicted it.
func evictionReason(slot slotRuntime) string {
	if slot.evictedByWave {
		return reasonSelection
	}
	return reasonDeadExit
}

// StartHit starts one rotation hit for a destination key.
func (e *Engine) StartHit(key string) *Hit {
	return &Hit{engine: e, key: normalizeRotationKey(key), deliveredAt: -1}
}

// RotationKey normalizes a destination as a rotation key (host lower-cased,
// one trailing dot trimmed, plus ":" + port).
func RotationKey(host, port string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host + ":" + port
}

func rotationKey(host, port string) string { return RotationKey(host, port) }

func normalizeRotationKey(key string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(key))
	if err != nil {
		return strings.ToLower(strings.TrimSpace(key))
	}
	return RotationKey(host, port)
}

// NextSlot returns the key's next pinned slot.
func (h *Hit) NextSlot() (*Slot, error) {
	if h == nil || h.engine == nil {
		return nil, ErrPoolEmpty
	}
	e := h.engine
	e.mu.Lock()
	pinned := e.pinnedSlotIndexesLocked()
	if len(pinned) == 0 {
		e.mu.Unlock()
		e.counters.PoolEmpty.Add(1)
		return nil, ErrPoolEmpty
	}
	pos, ok := e.cursorByK[h.key]
	if !ok {
		pos = e.cursor % len(pinned)
		e.cursor = (e.cursor + 1) % len(pinned)
	}
	slotIndex := -1
	selectedPos := pos
	for offset := range pinned {
		candidatePos := (pos + offset) % len(pinned)
		candidate := pinned[candidatePos]
		if hitUsesSlot(h.slots, candidate) {
			continue
		}
		slotIndex = candidate
		selectedPos = candidatePos
		break
	}
	if slotIndex < 0 {
		e.mu.Unlock()
		// Every pinned slot is already used by this hit: fewer pinned slots
		// than maxAttempts. The pool itself is not empty, so this is not a
		// pool-empty event.
		return nil, ErrPoolEmpty
	}
	_, seen := e.cursorByK[h.key]
	e.cursorByK[h.key] = (selectedPos + 1) % len(pinned)
	if !seen {
		e.cursorOrder = append(e.cursorOrder, h.key)
	}
	e.trimCursorMapLocked()
	e.slots[slotIndex].hits++
	e.slotEpoch++
	epoch := e.slotEpoch
	def := e.defs[slotIndex]
	node := e.slots[slotIndex].node
	first := len(h.slots) == 0
	e.mu.Unlock()
	slot := &Slot{Index: slotIndex, User: def.user, Pass: def.pass, Balancer: def.balancer, Tag: node.tag, epoch: epoch}
	h.slots = append(h.slots, slot)
	h.zeroByte = append(h.zeroByte, -1)
	if first {
		e.counters.Hits.Add(1)
	}
	return slot, nil
}

func hitUsesSlot(slots []*Slot, index int) bool {
	for _, slot := range slots {
		if slot != nil && slot.Index == index {
			return true
		}
	}
	return false
}

func (e *Engine) pinnedSlotIndexesLocked() []int {
	indexes := make([]int, 0, len(e.slots))
	for i, slot := range e.slots {
		if slot.node.key != "" && slot.pinned {
			indexes = append(indexes, i)
		}
	}
	return indexes
}

func (e *Engine) trimCursorMapLocked() {
	if len(e.cursorByK) <= cursorMapLimit {
		return
	}
	// deterministic trim: evict oldest keys (insertion order).
	for len(e.cursorByK) > cursorMapLimit && len(e.cursorOrder) > 0 {
		oldest := e.cursorOrder[0]
		e.cursorOrder = e.cursorOrder[1:]
		delete(e.cursorByK, oldest)
	}
	for len(e.cursorByK) > cursorMapLimit {
		for k := range e.cursorByK {
			delete(e.cursorByK, k)
			break
		}
	}
}

// Report records one attempt result. A slot can be reported once.
func (h *Hit) Report(slot *Slot, result AttemptResult) {
	if h == nil || h.engine == nil || slot == nil {
		return
	}
	for i, used := range h.slots {
		if used == nil || used.epoch != slot.epoch || used.Index != slot.Index {
			continue
		}
		if h.deliveredAt == i {
			return
		}
		switch result {
		case AttemptDelivered:
			h.deliveredAt = i
			for _, idx := range h.zeroByte {
				if idx >= 0 {
					h.engine.markDelivered(idx)
				}
			}
			return
		case AttemptZeroByte, AttemptTimeout:
			h.zeroByte[i] = slot.Index
			h.engine.counters.Retries.Add(1)
			return
		case AttemptConnectFailed:
			// local connect-stage failure: no slot eviction.
			return
		}
		return
	}
}

// markDelivered marks one slot for re-pin on behalf of a delivered per-hit
// sequence. The move lock wraps the body (call 27): a worker re-pin that is
// in flight for the same slot must not clear the eviction marker, and the
// marker must not land inside a re-pin's core-call window (final review B
// m1) — the marker either waits for the move lock or applies after the
// re-pin has completed, so the final state always carries the marker.
func (e *Engine) markDelivered(slotIndex int) {
	e.moveMu.Lock()
	e.markDeliveredLocked(slotIndex)
	e.moveMu.Unlock()
}

// markDeliveredLocked is markDelivered's body for callers that already hold
// moveMu (the move lock — not e.mu: the body takes e.mu itself, and the
// repinCh send below stays outside e.mu). The caller holds moveMu.
func (e *Engine) markDeliveredLocked(slotIndex int) {
	e.mu.Lock()
	if slotIndex < 0 || slotIndex >= len(e.slots) {
		e.mu.Unlock()
		return
	}
	st := e.slots[slotIndex]
	if st.node.key == "" {
		e.mu.Unlock()
		return
	}
	// A slot is marked for re-pin only when a later slot in the same hit
	// delivered a byte. The caller passes suspect slots from that hit.
	st.needsRepin = true
	st.pendingRepin = true
	st.pinned = false
	st.evictedByWave = false // the exit failed in a hit: no wave evicted the slot
	st.lastFailure = e.clock.Now()
	st.failures++
	key := st.node.key
	e.slots[slotIndex] = st
	e.mu.Unlock()
	select {
	case e.repinCh <- repinRequest{index: slotIndex, key: key}:
	default:
	}
}

// LiveSlots returns a copy of current slot bindings.
func (e *Engine) LiveSlots() []LiveSlot {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]LiveSlot, 0, len(e.slots))
	for i, slot := range e.slots {
		if slot.node.key == "" {
			continue
		}
		out = append(out, LiveSlot{
			Index:       i,
			Tag:         slot.node.tag,
			Country:     slot.node.country,
			City:        slot.node.city,
			Pinned:      slot.pinned,
			Owner:       e.slotOwnerLocked(i),
			Hits:        slot.hits,
			Failures:    slot.failures,
			Repins:      slot.repins,
			LastFailure: slot.lastFailure,
		})
	}
	return out
}

// slotOwnerLocked renders the slot's owner: the client address, "shared" in
// common mode, or "" for a free slot.
func (e *Engine) slotOwnerLocked(index int) string {
	if e.mode == ModeCommon {
		if e.shared != nil && e.shared.slot == index {
			return "shared"
		}
		return ""
	}
	for key, o := range e.clients {
		if o.slot == index {
			return string(key)
		}
	}
	return ""
}

// Counters returns a snapshot for control/status.
func (e *Engine) Counters() Counters { return e.counters.Snapshot() }

// FirstByteTimeout returns the configured first-byte deadline.
func (e *Engine) FirstByteTimeout() time.Duration { return e.cfg.FirstByteTimeout }
