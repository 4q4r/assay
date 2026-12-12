package rotate

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"assay/internal/model"
	"assay/internal/pool"
)

// Sizing mirrors the configuration bounds (§11.2). The engine is not the
// config validator: MaxConns stays a listener concern and is checked here only
// defensively (R19).
const (
	rotateMaxSlots              = 64
	rotateMaxConns              = 4096
	rotateDefaultBalancerPrefix = "rot_"
)

// The two typed exhaustion states (R21). Both are errors.Is-able and neither
// ever falls back to direct, a shared balancer, or another pool.
var (
	// ErrPoolEmpty means the selector/live-tag intersection matched zero nodes.
	ErrPoolEmpty = errors.New("rotate: rotation pool is empty")
	// ErrExhausted means candidates exist but none is available, or no slot
	// became free within AcquireTimeout.
	ErrExhausted = errors.New("rotate: rotation pool is exhausted")
	// ErrStaleSlot means the Slot argument no longer owns its index (it was
	// released or superseded by a later acquisition); nothing is touched.
	ErrStaleSlot = errors.New("rotate: stale rotation slot")
)

// Clock is the time seam: jitter and acquire waits are deterministic in tests
// (§18.4).
type Clock interface {
	Now() time.Time
	NewTimer(after time.Duration) Timer
}

// Timer is the minimum timer surface the acquire wait needs.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
}

// Random is the jitter source Task 7's return policies consume.
type Random interface {
	Float64() float64
}

// EngineConfig is the engine's constructor input. Selector and SecretFile are
// required inputs the plan's struct omitted (R19); MaxConns is validated
// defensively only.
type EngineConfig struct {
	Slots          int
	MaxConns       int
	AcquireTimeout time.Duration
	BalancerPrefix string
	Selector       pool.Selector
	SecretFile     string
}

// EngineDeps are the injected seams. A nil Clock or Random defaults to the
// real implementation; a nil Core is a constructor error.
type EngineDeps struct {
	Core   CoreAPI
	Clock  Clock
	Random Random
}

// slotDef is the immutable per-slot credential/balancer triple.
type slotDef struct {
	user     string
	pass     string
	balancer string
}

// slotBinding ties a slot index to the candidate key it currently holds and
// the acquisition that owns it, so a stale Slot value released after the
// index was reacquired cannot hand the same slot out twice.
type slotBinding struct {
	key   string
	epoch uint64
}

// Engine owns the rotation pool: an immutable snapshot published atomically,
// per-node lifecycle state, the cursor/lap and the operational counters.
type Engine struct {
	cfg    EngineConfig
	core   CoreAPI
	clock  Clock
	random Random

	slots     []slotDef
	free      *slotPool
	establish []sync.Mutex
	bindings  []slotBinding // guarded by mu: what each slot index currently holds

	buildMu    sync.Mutex // serialises snapshot publication
	mu         sync.Mutex // guards states, cursor, cycle, used, bindings, slotEpoch, prevOrder
	snapshot   atomic.Pointer[Snapshot]
	states     []nodeState
	cursor     int
	cycle      uint64
	used       map[string]bool
	prevOrder  []string // previous generation's tag order, seeds order="stable"
	generation uint64
	slotEpoch  uint64
	counters   Counters
}

// New validates the engine's inputs, loads (or creates) the slot secret and
// derives every slot credential. No I/O beyond the secret file.
func New(cfg EngineConfig, deps EngineDeps) (*Engine, error) {
	if deps.Core == nil {
		return nil, errors.New("rotate: EngineDeps.Core is required")
	}
	if cfg.Slots < 1 || cfg.Slots > rotateMaxSlots {
		return nil, fmt.Errorf("rotate: Slots = %d is outside 1..%d", cfg.Slots, rotateMaxSlots)
	}
	if cfg.MaxConns != 0 && (cfg.MaxConns < cfg.Slots || cfg.MaxConns > rotateMaxConns) {
		return nil, fmt.Errorf(
			"rotate: MaxConns = %d is outside slots..%d (listener concern, validated defensively)",
			cfg.MaxConns, rotateMaxConns)
	}
	if cfg.AcquireTimeout < 0 {
		return nil, fmt.Errorf("rotate: AcquireTimeout = %s must be >= 0", cfg.AcquireTimeout)
	}
	if cfg.SecretFile == "" {
		return nil, errors.New("rotate: EngineConfig.SecretFile is required")
	}
	if !filepath.IsAbs(cfg.SecretFile) {
		return nil, fmt.Errorf(
			"rotate: EngineConfig.SecretFile %q must be an absolute path (a relative path would tighten the process CWD)",
			cfg.SecretFile)
	}
	if cfg.BalancerPrefix == "" {
		cfg.BalancerPrefix = rotateDefaultBalancerPrefix
	}

	secret, err := loadOrCreateSlotSecret(cfg.SecretFile)
	if err != nil {
		return nil, err
	}

	clock := deps.Clock
	if clock == nil {
		clock = realClock{}
	}
	random := deps.Random
	if random == nil {
		random = realRandom{}
	}

	slots := make([]slotDef, cfg.Slots)
	for index := range slots {
		slots[index] = slotDef{
			user:     slotUser(index),
			pass:     deriveSlotPassword(secret, index),
			balancer: slotBalancer(cfg.BalancerPrefix, index),
		}
	}

	return &Engine{
		cfg:       cfg,
		core:      deps.Core,
		clock:     clock,
		random:    random,
		slots:     slots,
		free:      newSlotPool(cfg.Slots),
		establish: make([]sync.Mutex, cfg.Slots),
		bindings:  make([]slotBinding, cfg.Slots),
		used:      make(map[string]bool),
	}, nil
}

// Update rebuilds the ordered pool from the selection and geo evidence and
// publishes it as a new generation. geo is keyed by SelectedNode.Key (R7/R9);
// the caller performs the node-record -> GeoIdentityOf join. liveTags follows
// R20: nil means no intersection, a non-nil slice is an exact tag set.
//
// The previous generation's tag order seeds pool.Match, so order="stable"
// keeps nodes in their established sequence across waves instead of
// degenerating to RTT on every update (review M3). A fresh engine has no
// previous order and falls back to RTT.
func (e *Engine) Update(sel *model.Selection, geo map[string]*model.GeoRecord, liveTags []string) {
	e.mu.Lock()
	prevOrder := append([]string(nil), e.prevOrder...)
	e.mu.Unlock()
	candidates := pool.Match(sel, geo, e.cfg.Selector, prevOrder)
	e.publish(intersectByTag(candidates, liveTags), false)
}

// Reconcile intersects the current ring with the live outbound tags (§13.3)
// without rebuilding from the selection. A nil live set is "no intersection"
// (R20); a non-nil empty set empties the pool.
func (e *Engine) Reconcile(liveTags []string) {
	if liveTags == nil {
		return
	}
	snapshot := e.snapshot.Load()
	if snapshot == nil {
		return
	}
	e.publish(intersectByTag(snapshot.Candidates, liveTags), true)
}

// publish aligns the new candidate order with the existing node state by key
// and swaps the snapshot under e.mu. In-use nodes stay in use, cooling nodes
// stay cooling, removed nodes re-enter as available, and the used mark is
// preserved for keys that remain in the ring so a wave cannot recycle a node
// already assigned this lap.
func (e *Engine) publish(candidates []pool.Candidate, reconcileOnly bool) {
	e.buildMu.Lock()
	defer e.buildMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()

	previous := e.snapshot.Load()
	if reconcileOnly && previous != nil && sameCandidateTags(previous.Candidates, candidates) {
		return
	}

	previousStates := make(map[string]nodeState, len(e.states))
	if previous != nil {
		for i, candidate := range previous.Candidates {
			if i < len(e.states) {
				previousStates[candidate.Key] = e.states[i]
			}
		}
	}

	states := make([]nodeState, len(candidates))
	used := make(map[string]bool, len(candidates))
	for i, candidate := range candidates {
		status := nodeAvailable
		switch previousStates[candidate.Key].status {
		case nodeInUse:
			status = nodeInUse
			used[candidate.Key] = true
		case nodeCooling:
			status = nodeCooling
			used[candidate.Key] = true
		case nodeAvailable, nodeRemoved:
			// A removed node re-admitted by a later snapshot starts available
			// (§6.5.1).
		}
		if e.used[candidate.Key] {
			used[candidate.Key] = true
			if status == nodeAvailable {
				status = nodeCooling
			}
		}
		states[i] = nodeState{status: status}
	}

	// A held key is never available, even if it temporarily left and then
	// re-entered the selection between two updates (C2/R29): the binding is
	// the authoritative ownership record, not the previous snapshot state.
	e.enforceBindingsLocked(states, used, candidates)

	order := make([]string, len(candidates))
	for i, candidate := range candidates {
		order[i] = candidate.Tag
	}

	e.generation++
	e.snapshot.Store(&Snapshot{Generation: e.generation, Candidates: candidates})
	e.states = states
	e.used = used
	e.prevOrder = order
	e.cursor = 0
}

// enforceBindingsLocked keeps every held key unavailable even when it left
// and re-entered the selection between two updates (C2/R29). The binding is
// the authoritative ownership record, not the previous snapshot state.
func (e *Engine) enforceBindingsLocked(states []nodeState, used map[string]bool, candidates []pool.Candidate) {
	indexByKey := make(map[string]int, len(candidates))
	for i, candidate := range candidates {
		indexByKey[candidate.Key] = i
	}
	for _, binding := range e.bindings {
		if binding.key == "" {
			continue
		}
		index, ok := indexByKey[binding.key]
		if !ok {
			continue
		}
		states[index].status = nodeInUse
		used[binding.key] = true
	}
}

// Acquire takes a free slot, picks the next available node, marks it used at
// assignment and pinning the slot's balancer to it. The per-slot
// establishment mutex is held across the override RPC (the only rotation lock
// held across I/O) and never across client traffic. sessionID names the
// owning client connection (§7.1); Task 5 keys ownership by slot index, so
// the value is carried at the seam for the proxy and live status.
func (e *Engine) Acquire(ctx context.Context, sessionID string) (*Slot, error) {
	_ = sessionID
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	waitStart := e.clock.Now()
	index, waited, err := e.free.acquire(ctx, e.clock, e.cfg.AcquireTimeout)
	if waited {
		e.counters.Waits.Add(1)
		if elapsed := e.clock.Now().Sub(waitStart); elapsed > 0 {
			//nolint:gosec // elapsed > 0 above guarantees a non-negative conversion.
			e.counters.WaitMillis.Add(uint64(elapsed.Milliseconds()))
		}
	}
	if err != nil {
		if errors.Is(err, errNoFreeSlot) {
			e.counters.Exhausted.Add(1)
			return nil, fmt.Errorf("%w: no free slot within %s", ErrExhausted, e.cfg.AcquireTimeout)
		}
		return nil, err
	}

	e.establish[index].Lock()
	defer e.establish[index].Unlock()

	e.mu.Lock()
	snapshot := e.snapshot.Load()
	if snapshot == nil || len(snapshot.Candidates) == 0 {
		e.mu.Unlock()
		e.free.give(index)
		e.counters.PoolEmpty.Add(1)
		return nil, fmt.Errorf("%w: selector matched zero nodes", ErrPoolEmpty)
	}
	candidate, ok := e.pickLocked()
	if !ok {
		available, inUse, cooling := e.ringCountsLocked(snapshot)
		e.mu.Unlock()
		e.free.give(index)
		e.counters.Exhausted.Add(1)
		return nil, fmt.Errorf("%w: available=%d in_use=%d cooling=%d",
			ErrExhausted, available, inUse, cooling)
	}
	key := candidate.Key
	e.slotEpoch++
	epoch := e.slotEpoch
	e.bindings[index] = slotBinding{key: key, epoch: epoch}
	e.mu.Unlock()

	definition := e.slots[index]
	if err := e.core.OverrideBalancerTarget(ctx, definition.balancer, candidate.Tag); err != nil {
		e.mu.Lock()
		if ctx.Err() != nil {
			// R30: a cancelled/deadline context is a client-lifecycle event,
			// not evidence against the node. Park it for the next lap instead
			// of evicting a healthy exit.
			e.markCoolingLocked(key)
		} else {
			e.markRemovedLocked(key)
		}
		e.bindings[index] = slotBinding{}
		e.mu.Unlock()
		e.free.give(index)
		e.counters.OverrideFailures.Add(1)
		return nil, fmt.Errorf("rotate: slot %d override %s -> %s: %w",
			index, definition.balancer, candidate.Tag, err)
	}

	e.counters.Overrides.Add(1)
	e.counters.Acquires.Add(1)
	return &Slot{
		Index:       index,
		User:        definition.user,
		Pass:        definition.pass,
		OutboundTag: candidate.Tag,
		AcquiredAt:  e.clock.Now(),
		epoch:       epoch,
	}, nil
}

// Release returns the slot to the pool and parks its node until the next lap
// (the built-in cycle policy; Task 7 replaces the policy decision without
// changing this seam). A nil slot, a stale slot from a previous acquisition,
// or a second release of the same slot is a no-op, so a slot index is never
// pushed back twice.
func (e *Engine) Release(slot *Slot) {
	if slot == nil || slot.Index < 0 || slot.Index >= len(e.slots) {
		return
	}
	e.mu.Lock()
	binding := e.bindings[slot.Index]
	if binding.epoch == 0 || binding.epoch != slot.epoch {
		e.mu.Unlock()
		return
	}
	e.bindings[slot.Index] = slotBinding{}
	e.markCoolingLocked(binding.key)
	e.mu.Unlock()
	e.free.give(slot.Index)
	e.counters.Releases.Add(1)
}

// Rotate moves one live slot to the next unused node without releasing the slot
// itself (R33; design §4.3, §9.3): only the balancer override changes, the slot
// index and its inbound credentials survive. The old node is parked by the
// built-in cycle policy (cooling); a trigger-specific return policy is Task 7's
// seam and the trigger name is carried for it.
//
// On any failure the binding is cleared, the slot index is returned to the free
// pool here, and the supplied Slot becomes dead: a later Release is an
// epoch-mismatch no-op, never a double free.
func (e *Engine) Rotate(ctx context.Context, slot *Slot, trigger string) (*Slot, error) {
	_ = trigger // Task 7 resolves the trigger's return override here.
	if slot == nil || slot.Index < 0 || slot.Index >= len(e.slots) {
		return nil, fmt.Errorf("%w: invalid slot", ErrStaleSlot)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	e.establish[slot.Index].Lock()
	defer e.establish[slot.Index].Unlock()

	e.mu.Lock()
	binding := e.bindings[slot.Index]
	if binding.epoch == 0 || binding.epoch != slot.epoch {
		e.mu.Unlock()
		return nil, fmt.Errorf("%w: slot %d owns a different acquisition", ErrStaleSlot, slot.Index)
	}
	oldKey := binding.key

	// The old node stays bound (in_use + used) while the next candidate is
	// picked, so the rotation can never re-pick the exit it is leaving.
	candidate, ok := e.pickLocked()
	if !ok {
		snapshot := e.snapshot.Load()
		var available, inUse, cooling int
		if snapshot != nil {
			available, inUse, cooling = e.ringCountsLocked(snapshot)
		}
		e.bindings[slot.Index] = slotBinding{}
		e.markCoolingLocked(oldKey)
		e.mu.Unlock()
		e.free.give(slot.Index)
		e.counters.Exhausted.Add(1)
		return nil, fmt.Errorf("%w: rotate slot %d: available=%d in_use=%d cooling=%d",
			ErrExhausted, slot.Index, available, inUse, cooling)
	}

	e.slotEpoch++
	epoch := e.slotEpoch
	e.bindings[slot.Index] = slotBinding{key: candidate.Key, epoch: epoch}
	e.mu.Unlock()

	definition := e.slots[slot.Index]
	if err := e.core.OverrideBalancerTarget(ctx, definition.balancer, candidate.Tag); err != nil {
		e.mu.Lock()
		if ctx.Err() != nil {
			e.markCoolingLocked(candidate.Key)
		} else {
			e.markRemovedLocked(candidate.Key)
		}
		e.bindings[slot.Index] = slotBinding{}
		e.markCoolingLocked(oldKey)
		e.mu.Unlock()
		e.free.give(slot.Index)
		e.counters.OverrideFailures.Add(1)
		return nil, fmt.Errorf("rotate: slot %d rotate %s -> %s: %w",
			slot.Index, definition.balancer, candidate.Tag, err)
	}

	// Built-in cycle: the exit we just left is parked for the next lap.
	e.mu.Lock()
	e.markCoolingLocked(oldKey)
	e.mu.Unlock()
	e.counters.Overrides.Add(1)
	return &Slot{
		Index:       slot.Index,
		User:        definition.user,
		Pass:        definition.pass,
		OutboundTag: candidate.Tag,
		AcquiredAt:  e.clock.Now(),
		epoch:       epoch,
	}, nil
}

// realClock is the production Clock.
type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// NewTimer returns the Timer seam: the Clock contract (§18.4) fixes the
// interface return so Task 7's fake clocks can drive the same seam.
//
//nolint:ireturn // the Clock interface requires returning the Timer seam type.
func (realClock) NewTimer(after time.Duration) Timer { return realTimer{timer: time.NewTimer(after)} }

type realTimer struct {
	timer *time.Timer
}

func (t realTimer) C() <-chan time.Time { return t.timer.C }

func (t realTimer) Stop() bool { return t.timer.Stop() }

// realRandom is the production Random (math/rand/v2, §6.5.3).
type realRandom struct{}

func (realRandom) Float64() float64 { return rand.Float64() }
