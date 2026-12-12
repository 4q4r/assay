package rotate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"assay/internal/config"
	"assay/internal/mimicry"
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
// defensively only. The policy knobs are the Task 7 extension: named return
// policies, trigger overrides, the reserved probe budget, the exhaustion
// budget and the persistence directory.
type EngineConfig struct {
	Slots            int
	MaxConns         int
	AcquireTimeout   time.Duration
	ExhaustionWait   time.Duration
	BalancerPrefix   string
	Selector         pool.Selector
	SecretFile       string
	ProbeMaxParallel int
	StateFileDir     string
	PoolReturn       string
	TriggerReturns   map[string]string
	ReturnPolicies   []config.ReturnPolicyConfig
	// MimicryEnabled mirrors [rotate.mimicry].enabled: internal requests must
	// use the shim's replay/profile ClientHello instead of Go's default (§15.7).
	MimicryEnabled bool
}

// EngineDeps are the injected seams. A nil Clock or Random defaults to the
// real implementation; a nil Core is a constructor error. ProbeDial connects
// a probe/extract request to the rotation inbound (the wiring task supplies
// it); Mimicry is the §15.7 internal-request ClientHello source and is
// required whenever EngineConfig.MimicryEnabled is set; LogOut receives the
// §6.5.8 key=value event lines.
type EngineDeps struct {
	Core      CoreAPI
	Clock     Clock
	Random    Random
	ProbeDial func(ctx context.Context, slot *Slot) (net.Conn, error)
	Mimicry   mimicry.Shim
	LogOut    io.Writer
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
	indexByKey map[string]int
	cursor     int
	cycle      uint64
	used       map[string]bool
	prevOrder  []string // previous generation's tag order, seeds order="stable"
	generation uint64
	slotEpoch  uint64
	counters   Counters

	// rotationEpoch is the process-wide control-plane rotation marker (§12.2).
	// It is bumped only by the control surface; sessions compare their own
	// seen value against it at their next boundary.
	rotationEpoch atomic.Uint64

	planner   *ReturnPlanner
	scheduler *scheduler
	stateFile *StateFile
	gates     map[gateKey]time.Time
	persisted map[string]stateNode
	planSeq   uint64

	probeSem      chan struct{}
	probeJobs     chan probeJob
	reservedFree  *slotPool
	probeInFlight atomic.Int64

	dialProbe func(ctx context.Context, slot *Slot) (net.Conn, error)
	probeDo   func(ctx context.Context, slot *Slot, request ProbeRequest) (ProbeResult, error)
	mimicry   mimicry.Shim
	logOut    io.Writer
}

// validateEngineInputs checks the constructor seams and the config before any
// state is built.
func validateEngineInputs(cfg *EngineConfig, deps EngineDeps) error {
	if deps.Core == nil {
		return errors.New("rotate: EngineDeps.Core is required")
	}
	if err := validateEngineConfig(cfg); err != nil {
		return err
	}
	return validateMimicrySeam(*cfg, deps)
}

// validateMimicrySeam rejects an enabled mimicry configuration without the
// shim: §15.7 requires internal requests to be shaped, and a missing seam would
// silently fall back to Go's default ClientHello.
func validateMimicrySeam(cfg EngineConfig, deps EngineDeps) error {
	if cfg.MimicryEnabled && deps.Mimicry == nil {
		return fmt.Errorf(
			"rotate: %s=true requires EngineDeps.Mimicry for probe/extract requests", mimicry.KeyEnabled)
	}
	return nil
}

// validateEngineConfig checks the constructor inputs and fills the default
// balancer prefix. The config layer owns the user-facing validation; this is
// the defensive seam for programmatic callers.
func validateEngineConfig(cfg *EngineConfig) error {
	if cfg.Slots < 1 || cfg.Slots > rotateMaxSlots {
		return fmt.Errorf("rotate: Slots = %d is outside 1..%d", cfg.Slots, rotateMaxSlots)
	}
	if cfg.MaxConns != 0 && (cfg.MaxConns < cfg.Slots || cfg.MaxConns > rotateMaxConns) {
		return fmt.Errorf(
			"rotate: MaxConns = %d is outside slots..%d (listener concern, validated defensively)",
			cfg.MaxConns, rotateMaxConns)
	}
	if cfg.AcquireTimeout < 0 {
		return fmt.Errorf("rotate: AcquireTimeout = %s must be >= 0", cfg.AcquireTimeout)
	}
	if cfg.ExhaustionWait < 0 {
		return fmt.Errorf("rotate: ExhaustionWait = %s must be >= 0", cfg.ExhaustionWait)
	}
	if cfg.ProbeMaxParallel < 0 || cfg.ProbeMaxParallel > cfg.Slots {
		return fmt.Errorf(
			"rotate: ProbeMaxParallel = %d is outside 0..%d", cfg.ProbeMaxParallel, cfg.Slots)
	}
	if cfg.SecretFile == "" {
		return errors.New("rotate: EngineConfig.SecretFile is required")
	}
	if !filepath.IsAbs(cfg.SecretFile) {
		return fmt.Errorf(
			"rotate: EngineConfig.SecretFile %q must be an absolute path (a relative path would tighten the process CWD)",
			cfg.SecretFile)
	}
	if cfg.BalancerPrefix == "" {
		cfg.BalancerPrefix = rotateDefaultBalancerPrefix
	}
	return nil
}

// validateInternalCapacity enforces the probe/extract budget when any policy
// needs internal requests (§5.3): P >= 1 and at least one client slot left.
func validateInternalCapacity(planner *ReturnPlanner, cfg EngineConfig) (bool, error) {
	internal := planner.HasInternal()
	if internal && cfg.ProbeMaxParallel < 1 {
		return false, errors.New(
			"rotate: ProbeMaxParallel must be >= 1 when probe or extract policies are configured")
	}
	if internal && cfg.ProbeMaxParallel >= cfg.Slots {
		return false, fmt.Errorf(
			"rotate: ProbeMaxParallel = %d leaves no client slot (Slots = %d)",
			cfg.ProbeMaxParallel, cfg.Slots)
	}
	return internal, nil
}

// newEngineSlots derives every slot identity from the persisted secret.
func newEngineSlots(cfg EngineConfig, secret []byte) []slotDef {
	slots := make([]slotDef, cfg.Slots)
	for index := range slots {
		slots[index] = slotDef{
			user:     slotUser(index),
			pass:     deriveSlotPassword(secret, index),
			balancer: slotBalancer(cfg.BalancerPrefix, index),
		}
	}
	return slots
}

// New validates the engine's inputs, loads (or creates) the slot secret and
// derives every slot credential. No I/O beyond the secret file.
func New(cfg EngineConfig, deps EngineDeps) (*Engine, error) {
	if err := validateEngineInputs(&cfg, deps); err != nil {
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

	planner, err := BuildPlan(cfg.ReturnPolicies, cfg.PoolReturn, cfg.TriggerReturns, random)
	if err != nil {
		return nil, err
	}
	internal, err := validateInternalCapacity(planner, cfg)
	if err != nil {
		return nil, err
	}

	secret, err := loadOrCreateSlotSecret(cfg.SecretFile)
	if err != nil {
		return nil, err
	}

	slots := newEngineSlots(cfg, secret)

	logOut := deps.LogOut
	if logOut == nil {
		logOut = os.Stderr
	}
	clientSlots := cfg.Slots
	if internal {
		clientSlots -= cfg.ProbeMaxParallel
	}
	engine := &Engine{
		cfg:        cfg,
		core:       deps.Core,
		clock:      clock,
		random:     random,
		slots:      slots,
		free:       newSlotPool(clientSlots),
		establish:  make([]sync.Mutex, cfg.Slots),
		bindings:   make([]slotBinding, cfg.Slots),
		used:       make(map[string]bool),
		indexByKey: make(map[string]int),
		planner:    planner,
		gates:      make(map[gateKey]time.Time),
		persisted:  make(map[string]stateNode),
		dialProbe:  deps.ProbeDial,
		mimicry:    deps.Mimicry,
		logOut:     logOut,
	}
	engine.scheduler = newScheduler(engine)
	engine.probeDo = engine.doProbe
	if internal {
		engine.probeSem = make(chan struct{}, cfg.ProbeMaxParallel)
		engine.probeJobs = make(chan probeJob, cfg.ProbeMaxParallel*probeQueueFactor)
		engine.reservedFree = newReservedSlotPool(
			cfg.Slots-cfg.ProbeMaxParallel, cfg.ProbeMaxParallel)
	}
	if cfg.StateFileDir != "" {
		path := filepath.Join(cfg.StateFileDir, stateFileName)
		disk, loadErr := Load(path)
		if loadErr != nil {
			engine.logf("event=statefile_unreadable path=%q error=%q; starting empty", path, loadErr)
			disk = stateDisk{Version: stateFileVersion}
		}
		for _, node := range disk.Nodes {
			engine.persisted[node.Key] = node
		}
		for _, gate := range disk.Gates {
			engine.gates[gateKey{Scope: gate.Scope, Gate: gate.Gate}] = gate.DueAt
		}
		engine.stateFile = newStateFile(path, clock, engine.buildStateDisk)
	}
	return engine, nil
}

// newReservedSlotPool prefills the reserved probe/extract slot indices.
func newReservedSlotPool(start, count int) *slotPool {
	pool := &slotPool{free: make(chan int, count)}
	for offset := range count {
		pool.free <- start + offset
	}
	return pool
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

	now := e.clock.Now()
	states, indexByKey, used, schedule := e.nextStatesLocked(candidates, previous, now)
	// Entries for keys absent from this generation are dropped: the state
	// file is operational memory, not a config source.
	clear(e.persisted)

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
	e.indexByKey = indexByKey
	e.used = used
	e.prevOrder = order
	e.cursor = 0
	e.updateCoolingGaugeLocked()
	for _, entry := range schedule {
		e.enqueueLocked(entry)
	}
}

// previousStatesLocked maps the keys of the previous snapshot to their state.
func (e *Engine) previousStatesLocked(previous *Snapshot) map[string]nodeState {
	previousStates := make(map[string]nodeState, len(e.states))
	if previous == nil {
		return previousStates
	}
	for i, candidate := range previous.Candidates {
		if i < len(e.states) {
			previousStates[candidate.Key] = e.states[i]
		}
	}
	return previousStates
}

// nextStatesLocked builds the next generation's states, preserving in-use and
// cooling nodes by key and restoring persisted deadlines for available ones.
func (e *Engine) nextStatesLocked(
	candidates []pool.Candidate, previous *Snapshot, now time.Time,
) ([]nodeState, map[string]int, map[string]bool, []schedulerEntry) {
	previousStates := e.previousStatesLocked(previous)
	states := make([]nodeState, len(candidates))
	indexByKey := make(map[string]int, len(candidates))
	used := make(map[string]bool, len(candidates))
	var schedule []schedulerEntry
	for i, candidate := range candidates {
		indexByKey[candidate.Key] = i
		state := e.nextStateLocked(candidate.Key, previousStates[candidate.Key], used)
		if state.status == nodeAvailable {
			if restored, ok := e.restorePersistedLocked(candidate.Key, now); ok {
				state = restored
				schedule = append(schedule, schedulerEntry{
					due: state.plan.Due, key: candidate.Key, gen: state.planGen,
				})
			}
		}
		states[i] = state
	}
	return states, indexByKey, used, schedule
}

// nextStateLocked carries one node's lifecycle into the next generation.
func (e *Engine) nextStateLocked(
	candidateKey string, previousState nodeState, used map[string]bool,
) nodeState {
	status := nodeAvailable
	switch previousState.status {
	case nodeInUse:
		status = nodeInUse
		used[candidateKey] = true
	case nodeCooling:
		status = nodeCooling
		used[candidateKey] = true
	case nodeAvailable, nodeRemoved:
		// A removed node re-admitted by a later snapshot starts available
		// (§6.5.1).
	}
	if e.used[candidateKey] {
		used[candidateKey] = true
		if status == nodeAvailable {
			status = nodeCooling
		}
	}
	state := nodeState{status: status}
	if previousState.status == nodeInUse || previousState.status == nodeCooling {
		state.plan = previousState.plan
		state.attempt = previousState.attempt
		state.planGen = previousState.planGen
		// R55: the cooling start survives a snapshot publish so a later
		// node_returned measures the real cooling duration.
		state.coolingAt = previousState.coolingAt
	}
	return state
}

// restorePersistedLocked resumes a persisted fixed/extract deadline for a key
// that is entering the ring as available. Past deadlines clamp to now and a
// future one clamps to now+policy.max; a policy that no longer exists or is
// not deadline-bearing drops the entry.
func (e *Engine) restorePersistedLocked(key string, now time.Time) (nodeState, bool) {
	pending, ok := e.persisted[key]
	if !ok {
		return nodeState{}, false
	}
	policy := e.planner.ByName(pending.Policy)
	if policy == nil || (policy.Kind != PolicyFixed && policy.Kind != PolicyExtract) {
		e.logf("event=statefile_drop node=%q policy=%q reason=unknown_policy", key, pending.Policy)
		return nodeState{}, false
	}
	due := pending.DueAt
	if due.Before(now) {
		due = now
	}
	if policy.Max > 0 {
		upper := now.Add(policy.Max)
		if due.After(upper) {
			due = upper
		}
	}
	e.planSeq++
	return nodeState{
		status:  nodeCooling,
		plan:    ReturnPlan{Policy: policy, Action: ReturnCool, Due: due},
		planGen: e.planSeq,
		// R55: a deadline restored from the state file measures cooling from
		// the restart (the earliest instant this process observed it cooling);
		// the pre-restart duration is unknowable and deliberately not guessed.
		coolingAt: now,
	}, true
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
			e.logPoolExhausted()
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
	candidate, ok, waitErr := e.pickWithWaitLocked(ctx)
	if waitErr != nil {
		e.mu.Unlock()
		e.free.give(index)
		return nil, waitErr
	}
	if !ok {
		available, inUse, cooling := e.ringCountsLocked(snapshot)
		e.logPoolExhaustedLocked()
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

// pickWithWaitLocked picks an available node and, on exhaustion, waits once
// for the earliest return inside the exhaustion budget. The caller holds e.mu;
// the helper re-acquires it before returning.
func (e *Engine) pickWithWaitLocked(ctx context.Context) (pool.Candidate, bool, error) {
	candidate, ok := e.pickLocked()
	if ok || e.cfg.ExhaustionWait <= 0 {
		return candidate, ok, nil
	}
	until := e.nextReturnLocked(e.clock.Now(), e.exhaustionBudget())
	if until.IsZero() {
		return candidate, false, nil
	}
	e.mu.Unlock()
	waitErr := e.waitUntil(ctx, until)
	e.mu.Lock()
	if waitErr != nil {
		return pool.Candidate{}, false, waitErr
	}
	e.refreshCoolingLocked(e.clock.Now())
	candidate, ok = e.pickLocked()
	return candidate, ok, nil
}

// logPoolExhaustedLocked emits the §6.5.8 exhaustion line with the current
// ring counts and the earliest cooling deadline inside the exhaustion budget.
// The caller holds e.mu.
func (e *Engine) logPoolExhaustedLocked() {
	var available, inUse, cooling int
	if snapshot := e.snapshot.Load(); snapshot != nil {
		available, inUse, cooling = e.ringCountsLocked(snapshot)
	}
	e.logf("event=pool_exhausted available=%d in_use=%d cooling=%d next_return=%s",
		available, inUse, cooling,
		formatInstant(e.nextReturnLocked(e.clock.Now(), e.exhaustionBudget())))
}

// logPoolExhausted emits the exhaustion line on a path that holds no engine
// lock.
func (e *Engine) logPoolExhausted() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.logPoolExhaustedLocked()
}

// Release returns the slot to the pool and applies the return policy to its
// node: a clean close uses the pool policy, and with no configured policy the
// built-in cycle parks the node until the next lap. A nil slot, a stale slot
// from a previous acquisition, or a second release of the same slot is a
// no-op, so a slot index is never pushed back twice.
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
	e.applyPlanLocked(binding.key, e.planForRelease("", nil))
	e.mu.Unlock()
	e.free.give(slot.Index)
	e.counters.Releases.Add(1)
}

// RequestRotation bumps the process-wide rotation epoch and returns the new
// value (§12.2). The control surface calls it; sessions observe the change at
// their next request/stream boundary. It never contacts a session.
func (e *Engine) RequestRotation() uint64 { return e.rotationEpoch.Add(1) }

// RotationEpoch reads the current rotation epoch.
func (e *Engine) RotationEpoch() uint64 { return e.rotationEpoch.Load() }

// LiveSlot is one live slot binding as reported by status --live: the slot
// index, the node tag the balancer points at, and the candidate key.
type LiveSlot struct {
	Index int    `json:"index"`
	Tag   string `json:"tag"`
	Key   string `json:"key"`
}

// LiveSlots returns a copy of the current slot bindings under e.mu. Read-only:
// it neither mutates the engine nor retains its slices.
func (e *Engine) LiveSlots() []LiveSlot {
	e.mu.Lock()
	defer e.mu.Unlock()
	snapshot := e.snapshot.Load()
	slots := make([]LiveSlot, 0, len(e.bindings))
	for index := range e.bindings {
		binding := e.bindings[index]
		if binding.epoch == 0 || binding.key == "" {
			continue
		}
		tag := ""
		if snapshot != nil {
			for _, candidate := range snapshot.Candidates {
				if candidate.Key == binding.key {
					tag = candidate.Tag
					break
				}
			}
		}
		slots = append(slots, LiveSlot{Index: index, Tag: tag, Key: binding.key})
	}
	return slots
}

// PoolCounts summarises the pool by lifecycle state under e.mu: available,
// in_use, cooling and removed. A fresh engine (no snapshot) reports zeros.
//
//nolint:nonamedreturns // the brief's pinned four-count signature names each state at the call site.
func (e *Engine) PoolCounts() (available, inUse, cooling, removed int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	snapshot := e.snapshot.Load()
	if snapshot == nil {
		return 0, 0, 0, 0
	}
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
			removed++
		}
	}
	return available, inUse, cooling, removed
}

// GateInfo is one active provider-level gate with its deadline.
type GateInfo struct {
	Scope string    `json:"scope"`
	Gate  string    `json:"gate"`
	DueAt time.Time `json:"due_at"`
}

// Gates returns a sorted copy of the active gates under e.mu.
func (e *Engine) Gates() []GateInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	gates := make([]GateInfo, 0, len(e.gates))
	for key, due := range e.gates {
		gates = append(gates, GateInfo{Scope: key.Scope, Gate: key.Gate, DueAt: due})
	}
	sort.Slice(gates, func(i, j int) bool {
		if gates[i].Scope != gates[j].Scope {
			return gates[i].Scope < gates[j].Scope
		}
		return gates[i].Gate < gates[j].Gate
	})
	return gates
}

// NextReturn reports the earliest cooling deadline inside the exhaustion
// budget, or zero when no bounded wait can help. It reuses the acquire wait's
// own scan under e.mu.
func (e *Engine) NextReturn() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.nextReturnLocked(e.clock.Now(), e.exhaustionBudget())
}

// Rotate moves one live slot to the next unused node without releasing the slot
// itself (R33; design §4.3, §9.3): only the balancer override changes, the slot
// index and its inbound credentials survive. The old node is returned by the
// trigger's override policy, else the pool policy, else the built-in cycle.
//
// On any failure the binding is cleared, the slot index is returned to the free
// pool here, and the supplied Slot becomes dead: a later Release is an
// epoch-mismatch no-op, never a double free.
func (e *Engine) Rotate(ctx context.Context, slot *Slot, trigger string) (*Slot, error) {
	return e.RotateWithFacts(ctx, slot, trigger, nil)
}

// RotateWithFacts is Rotate with the response that fired the trigger, so an
// extract policy with from="trigger" can read its return instant. The facts
// are only consumed by the old node's return plan.
func (e *Engine) RotateWithFacts(
	ctx context.Context, slot *Slot, trigger string, facts *Facts,
) (*Slot, error) {
	return e.RotateEstablished(ctx, slot, trigger, facts, nil)
}

// RotateEstablished is RotateWithFacts with the replacement upstream tunnel
// opened inside the per-slot establishment lock (design §9.7): the override is
// balancer-global, so publishing it and completing the new CONNECT handshake
// are one critical section. Two rotations of one slot therefore open their
// tunnels deterministically, never against each other's exit.
//
// open runs while e.establish[slot.Index] is held, after the old binding is
// gone, the new binding is published and the new override is applied. It
// receives the new *Slot and must complete the upstream tunnel handshake
// (CONNECT sent and 200 received) before returning. The lock never covers
// client-visible work: response writes and the client TLS leg happen outside
// it. open must not call back into Rotate, RotateWithFacts, RotateEstablished,
// Acquire or Release for the same slot: e.establish is not reentrant.
//
// The failure contract matches RotateWithFacts. A failed pick returns the slot
// to the free pool, cools the old node, counts an exhaustion and returns the
// error. A failed open is a rotation failure for the new binding: the new node
// is cooled, the binding is cleared, the slot returns to the free pool, the
// override-failure counter moves and the error is returned. On any error the
// supplied Slot is dead and the returned *Slot is nil.
func (e *Engine) RotateEstablished(
	ctx context.Context, slot *Slot, trigger string, facts *Facts, open func(*Slot) error,
) (*Slot, error) {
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
		e.logPoolExhaustedLocked()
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

	// The exit we just left is returned by the trigger's policy (or the pool
	// policy, or the built-in cycle).
	e.mu.Lock()
	e.applyPlanLocked(oldKey, e.planForRelease(trigger, facts))
	e.mu.Unlock()
	e.counters.Overrides.Add(1)

	established := &Slot{
		Index:       slot.Index,
		User:        definition.user,
		Pass:        definition.pass,
		OutboundTag: candidate.Tag,
		AcquiredAt:  e.clock.Now(),
		epoch:       epoch,
	}
	if open == nil {
		return established, nil
	}
	if err := open(established); err != nil {
		// The tunnel belongs to the new binding, so a failed establishment is
		// a rotation failure for that node, not the node just left.
		e.mu.Lock()
		e.bindings[slot.Index] = slotBinding{}
		e.markCoolingLocked(candidate.Key)
		e.mu.Unlock()
		e.free.give(slot.Index)
		e.counters.OverrideFailures.Add(1)
		return nil, fmt.Errorf("rotate: slot %d establish %s -> %s: %w",
			slot.Index, definition.balancer, candidate.Tag, err)
	}
	return established, nil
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
