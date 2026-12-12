package rotate

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// engineFakeCore is the CoreAPI seam for unit tests: it records the
// (balancer, target) pairs the engine applies and can inject failures or hold
// the first calls open to expose pick ordering.
type engineFakeCore struct {
	mu       sync.Mutex
	calls    int
	mappings []string
	err      error
	live     []string
	listErr  error
	before   func(ctx context.Context) error
}

func (f *engineFakeCore) OverrideBalancerTarget(ctx context.Context, balancer, target string) error {
	if f.before != nil {
		if err := f.before(ctx); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return f.err
	}
	f.mappings = append(f.mappings, balancer+"|"+target)
	return nil
}

func (f *engineFakeCore) ListOutbounds(_ context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.live...), f.listErr
}

func (f *engineFakeCore) recorded() (int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, append([]string(nil), f.mappings...)
}

func engineNode(tag, key string, rtt float64) model.SelectedNode {
	return model.SelectedNode{Tag: tag, Key: key, RTTMs: rtt}
}

func engineSelection(nodes ...model.SelectedNode) *model.Selection {
	return &model.Selection{Nodes: nodes}
}

func engineSecretPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "rotate", "slot.secret")
}

func engineNew(t *testing.T, core CoreAPI, slots int, timeout time.Duration) *Engine {
	t.Helper()
	engine, err := New(EngineConfig{
		Slots:          slots,
		MaxConns:       slots * 4,
		AcquireTimeout: timeout,
		BalancerPrefix: "rot_",
		SecretFile:     engineSecretPath(t),
	}, EngineDeps{Core: core})
	require.NoError(t, err)
	return engine
}

func engineAcquire(t *testing.T, engine *Engine, sessionID string) *Slot {
	t.Helper()
	slot, err := engine.Acquire(context.Background(), sessionID)
	require.NoError(t, err)
	require.NotNil(t, slot)
	return slot
}

// TestEngineAcquireMarksUsedAtAssignment drives two concurrent acquires whose
// overrides are both held open: the picks have already happened when both
// overrides are in flight, so a node marked used only after the RPC would be
// handed to both slots. The two slot targets must differ.
func TestEngineAcquireMarksUsedAtAssignment(t *testing.T) {
	entered := make(chan string, 2)
	release := make(chan struct{})
	core := &engineFakeCore{before: func(ctx context.Context) error {
		select {
		case entered <- "call":
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}
	engine := engineNew(t, core, 2, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "engine-key-a", 10),
		engineNode("pool-test-02", "engine-key-b", 20),
	), nil, nil)

	type result struct {
		slot *Slot
		err  error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Go(func() {
			slot, err := engine.Acquire(context.Background(), fmt.Sprintf("engine-session-%d", i))
			results <- result{slot: slot, err: err}
		})
	}

	for range 2 {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("both overrides never became in-flight; the picker is serialized on I/O")
		}
	}
	close(release)
	wg.Wait()
	close(results)

	seen := map[string]bool{}
	for res := range results {
		require.NoError(t, res.err)
		require.NotNil(t, res.slot)
		seen[res.slot.OutboundTag] = true
	}
	assert.Len(t, seen, 2, "two concurrent acquires never pick the same node")
	_, mappings := core.recorded()
	assert.Len(t, mappings, 2)
}

// TestEngineNoReuseUntilLap pins §6.3: a released node is available again
// only when the cursor wraps, never before every never-used candidate has
// been assigned once.
func TestEngineNoReuseUntilLap(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "engine-key-a", 10),
		engineNode("pool-test-02", "engine-key-b", 20),
	), nil, nil)

	first := engineAcquire(t, engine, "engine-session-0")
	assert.Equal(t, "pool-test-01", first.OutboundTag)
	engine.Release(first)

	second := engineAcquire(t, engine, "engine-session-1")
	assert.Equal(t, "pool-test-02", second.OutboundTag,
		"a used node is never picked again before the lap ends")
	engine.Release(second)

	third := engineAcquire(t, engine, "engine-session-2")
	assert.Equal(t, "pool-test-01", third.OutboundTag,
		"the wrapped lap makes the first node eligible again")
	assert.Equal(t, uint64(1), engine.counters.Cycles.Load(), "one wrap = one cycle start")
}

// TestEngineCursorWrap pins the wrap mechanics on a single-node pool: every
// second acquire is a fresh lap and every acquire re-applies the override (a
// restarted core has lost it).
func TestEngineCursorWrap(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(engineNode("pool-test-01", "engine-key-a", 10)), nil, nil)

	for lap := range 2 {
		slot := engineAcquire(t, engine, fmt.Sprintf("engine-session-%d", lap))
		assert.Equal(t, "pool-test-01", slot.OutboundTag)
		engine.Release(slot)
	}

	calls, mappings := core.recorded()
	assert.Equal(t, 2, calls, "every acquire re-applies the override")
	assert.Equal(t, []string{"rot_0|pool-test-01", "rot_0|pool-test-01"}, mappings)
	assert.Equal(t, uint64(1), engine.counters.Cycles.Load(),
		"the second lap wraps once; a release alone never increments the cycle")
}

// TestEngineExhaustionNoFallback pins R21: an empty selector intersection is
// ErrPoolEmpty, an in-use pool is ErrExhausted, and neither path applies an
// override — there is no direct, shared-balancer, or other fallback.
func TestEngineExhaustionNoFallback(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 2, 40*time.Millisecond)
	engine.Update(engineSelection(engineNode("pool-test-01", "engine-key-a", 10)), nil, nil)

	held := engineAcquire(t, engine, "engine-session-0")
	_, err := engine.Acquire(context.Background(), "engine-session-1")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrExhausted, "a candidate exists but none is available")
	calls, _ := core.recorded()
	assert.Equal(t, 1, calls, "the failed acquire applied no fallback override")

	engine.Release(held)
	engine.Update(engineSelection(), nil, nil)
	_, err = engine.Acquire(context.Background(), "engine-session-2")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPoolEmpty, "a selector matching zero nodes is a distinct state")
	calls, _ = core.recorded()
	assert.Equal(t, 1, calls, "an empty pool applies no override")
}

// TestEngineReapplyOverrideAfterCoreRestart pins §13.4: overrides are lost
// with the core, so the next acquire must re-apply the mapping even when the
// node and slot are unchanged.
func TestEngineReapplyOverrideAfterCoreRestart(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(engineNode("pool-test-01", "engine-key-a", 10)), nil, nil)

	first := engineAcquire(t, engine, "engine-session-0")
	engine.Release(first)
	second := engineAcquire(t, engine, "engine-session-1")

	assert.Equal(t, first.User, second.User)
	assert.Equal(t, first.Pass, second.Pass)
	assert.Equal(t, first.OutboundTag, second.OutboundTag)
	_, mappings := core.recorded()
	assert.Equal(t, []string{"rot_0|pool-test-01", "rot_0|pool-test-01"}, mappings,
		"each acquire re-applies the override after a restart")
}

// TestEngineStaleReleaseNoDoubleFree pins the Release ownership guard: once a
// slot index is reacquired, releasing the previous Slot value must not return
// that index to the free pool a second time (which would hand one slot to two
// sessions and eventually deadlock the channel).
func TestEngineStaleReleaseNoDoubleFree(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, 30*time.Millisecond)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "engine-key-a", 10),
		engineNode("pool-test-02", "engine-key-b", 20),
	), nil, nil)

	first := engineAcquire(t, engine, "engine-session-0")
	engine.Release(first)

	second := engineAcquire(t, engine, "engine-session-1")
	require.Equal(t, first.Index, second.Index, "the next session reuses the freed index")
	engine.Release(first) // stale: this Slot value no longer owns the index

	_, err := engine.Acquire(context.Background(), "engine-session-2")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrExhausted, "the live holder still owns the only slot")

	engine.Release(second)
	final := engineAcquire(t, engine, "engine-session-3")
	assert.Equal(t, second.Index, final.Index)
}

// TestEngineRemovedOutbound pins the failure path: when the core rejects the
// override (the outbound vanished), acquire fails loudly, the node leaves the
// ring, and no panic or fallback follows.
func TestEngineRemovedOutbound(t *testing.T) {
	core := &engineFakeCore{err: errors.New("rpc error: outbound pool-test-01 not found")}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(engineNode("pool-test-01", "engine-key-a", 10)), nil, nil)

	var slot *Slot
	var err error
	require.NotPanics(t, func() {
		slot, err = engine.Acquire(context.Background(), "engine-session-0")
	})
	require.Error(t, err)
	assert.Nil(t, slot)
	assert.Contains(t, err.Error(), "not found", "the core's error is surfaced")
	assert.Contains(t, err.Error(), "pool-test-01", "the removed target is named")

	_, err = engine.Acquire(context.Background(), "engine-session-1")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrExhausted, "the removed node is skipped, not retried")
	calls, _ := core.recorded()
	assert.Equal(t, 1, calls, "the removed node is not offered again")
}

// TestEngineFailedWrapRecoversAfterRelease pins C1: a failed acquire already
// consumed the lap wrap, so a node released afterwards must still become
// eligible through a second wrap. The old guard keyed on an empty used set and
// cursor 0 would refuse that second wrap and livelock until an update.
func TestEngineFailedWrapRecoversAfterRelease(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 3, 40*time.Millisecond)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "engine-key-a", 10),
		engineNode("pool-test-02", "engine-key-b", 20),
	), nil, nil)

	first := engineAcquire(t, engine, "engine-session-0")
	second := engineAcquire(t, engine, "engine-session-1")
	_, err := engine.Acquire(context.Background(), "engine-session-2")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrExhausted, "both nodes are in use before any release")
	assert.Equal(t, uint64(1), engine.counters.Cycles.Load(),
		"the failed acquire wrapped once and found only in-use nodes")

	engine.Release(first)
	recovered := engineAcquire(t, engine, "engine-session-3")
	assert.Equal(t, "pool-test-01", recovered.OutboundTag,
		"the released node must be re-enabled by a second wrap")
	assert.Equal(t, uint64(2), engine.counters.Cycles.Load(),
		"the recovery wraps again instead of trusting the empty used set")

	engine.Release(recovered)
	engine.Release(second)
}

// TestEngineHeldKeyNeverReassigned pins C2/R29: the binding is the ownership
// record. A held key that temporarily leaves and re-enters the selection must
// stay in_use; otherwise the ring would hand one exit to two sessions.
func TestEngineHeldKeyNeverReassigned(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 4, 40*time.Millisecond)
	nodeA := engineNode("pool-test-a", "engine-key-a", 10)
	nodeB := engineNode("pool-test-b", "engine-key-b", 20)
	engine.Update(engineSelection(nodeA, nodeB), nil, nil)

	heldA := engineAcquire(t, engine, "engine-session-0")
	require.Equal(t, "pool-test-a", heldA.OutboundTag)

	engine.Update(engineSelection(nodeB), nil, nil)
	heldB := engineAcquire(t, engine, "engine-session-1")
	require.Equal(t, "pool-test-b", heldB.OutboundTag)

	engine.Update(engineSelection(nodeA, nodeB), nil, nil)
	_, err := engine.Acquire(context.Background(), "engine-session-2")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrExhausted,
		"the held key re-entered the ring but must stay unavailable")

	engine.Release(heldA)
	reacquiredA := engineAcquire(t, engine, "engine-session-3")
	require.Equal(t, "pool-test-a", reacquiredA.OutboundTag,
		"after the release the key is available again through a wrap")

	_, err = engine.Acquire(context.Background(), "engine-session-4")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrExhausted,
		"B stayed held across both updates and is still unavailable")

	engine.Release(reacquiredA)
	engine.Release(heldB)
}

// TestEngineCancelledOverrideCoolsNode pins I1/R30: a context cancelled while
// the override RPC is in flight is a client-lifecycle event, so the node is
// parked cooling for the next lap, not evicted as if it had failed.
func TestEngineCancelledOverrideCoolsNode(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, 40*time.Millisecond)
	engine.Update(engineSelection(engineNode("pool-test-01", "engine-key-a", 10)), nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	core.before = func(callCtx context.Context) error {
		cancel()
		return callCtx.Err()
	}

	slot, err := engine.Acquire(ctx, "engine-session-0")
	require.Error(t, err)
	assert.Nil(t, slot)
	require.ErrorIs(t, err, context.Canceled, "the cancellation is preserved in the wrapped error")
	assert.Equal(t, uint64(1), engine.counters.OverrideFailures.Load())
	assert.Equal(t, uint64(0), engine.counters.Overrides.Load())

	core.before = nil
	recovered := engineAcquire(t, engine, "engine-session-1")
	assert.Equal(t, "pool-test-01", recovered.OutboundTag,
		"a cancelled acquire must not evict a healthy node")
	assert.Equal(t, uint64(1), engine.counters.Overrides.Load())
	engine.Release(recovered)
}

// TestEngineRejectsRelativeSecretFile pins F2: a relative SecretFile makes
// filepath.Dir resolve to "." and the mode tightening would chmod the process
// CWD. The constructor rejects it before touching the filesystem.
func TestEngineRejectsRelativeSecretFile(t *testing.T) {
	core := &engineFakeCore{}
	_, err := New(EngineConfig{
		Slots:      1,
		MaxConns:   4,
		SecretFile: "slot.secret",
	}, EngineDeps{Core: core})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "absolute")
}

// TestEngineGeoJoinUnlockService is the M3 end-to-end join: the caller turns
// SelectedNode.Key into the node record, then into GeoIdentityOf, then into
// the geo record the selector consumes. If any link uses the wrong key space,
// the unlock service family matches zero and this acquire fails.
func TestEngineGeoJoinUnlockService(t *testing.T) {
	node := model.Node{Scheme: "vless", Host: "198.51.100.7", Port: 443}
	identity := model.GeoIdentityOf(node.Scheme, node.Host, node.Port)
	selected := engineNode("pool-test-01", identity, 10)

	nodesByKey := map[string]model.Node{identity: node}
	geoRecords := map[string]*model.GeoRecord{
		identity: {
			Scheme:    node.Scheme,
			Host:      node.Host,
			Port:      node.Port,
			GeoSource: "self-report",
			MediaUnlocks: model.MediaUnlockStatus{
				ChatGPT: model.UnlockYes,
			},
		},
	}
	// The R9 join: SelectedNode.Key -> node record -> GeoIdentityOf -> record,
	// stored back under SelectedNode.Key for pool.Match.
	geoByKey := make(map[string]*model.GeoRecord, len(nodesByKey))
	for _, selectedNode := range []model.SelectedNode{selected} {
		if recordNode, ok := nodesByKey[selectedNode.Key]; ok {
			geoByKey[selectedNode.Key] = geoRecords[model.GeoIdentityOf(
				recordNode.Scheme, recordNode.Host, recordNode.Port)]
		}
	}

	core := &engineFakeCore{}
	engine, err := New(EngineConfig{
		Slots:          1,
		MaxConns:       4,
		AcquireTimeout: time.Second,
		BalancerPrefix: "rot_",
		Selector:       pool.Selector{Service: pool.ServiceChatGPT},
		SecretFile:     filepath.Join(t.TempDir(), "rotate", "slot.secret"),
	}, EngineDeps{Core: core})
	require.NoError(t, err)

	engine.Update(engineSelection(selected), geoByKey, nil)
	slot := engineAcquire(t, engine, "engine-session-0")
	assert.Equal(t, "pool-test-01", slot.OutboundTag)
}

// TestRotateStaleSlotNoop pins the R33 stale-epoch contract: an argument from a
// previous acquisition touches nothing.
func TestRotateStaleSlotNoop(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "key-a", 10),
		engineNode("pool-test-02", "key-b", 20),
	), nil, nil)

	slot := engineAcquire(t, engine, "session")
	callsBefore, _ := core.recorded()
	freeBefore := len(engine.free.free)

	stale := *slot
	stale.epoch++
	rotated, err := engine.Rotate(context.Background(), &stale, "")
	require.ErrorIs(t, err, ErrStaleSlot)
	assert.Nil(t, rotated)
	callsAfter, _ := core.recorded()
	assert.Equal(t, callsBefore, callsAfter, "a stale rotate touches no override")
	assert.Len(t, engine.free.free, freeBefore, "a stale rotate frees nothing")
	assert.Equal(t, slot.epoch, engine.bindings[slot.Index].epoch)
}

// TestRotateExhaustedKeepsBindingConsistent pins the R33 pick-failure
// contract: the binding is cleared, the old node cooled, the index returned
// exactly once and the returned slot is dead.
func TestRotateExhaustedKeepsBindingConsistent(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 2, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "key-a", 10),
		engineNode("pool-test-02", "key-b", 20),
	), nil, nil)

	first := engineAcquire(t, engine, "session-1")
	_ = engineAcquire(t, engine, "session-2")

	_, err := engine.Rotate(context.Background(), first, "captcha")
	require.ErrorIs(t, err, ErrExhausted)
	assert.Equal(t, uint64(0), engine.bindings[first.Index].epoch, "the binding is cleared")
	assert.Len(t, engine.free.free, 1, "the slot index is back in the free pool")

	engine.Release(first)
	assert.Len(t, engine.free.free, 1, "a dead slot never double-frees its index")

	oldIndex := -1
	snapshot := engine.snapshot.Load()
	require.NotNil(t, snapshot)
	for i, candidate := range snapshot.Candidates {
		if candidate.Tag == first.OutboundTag {
			oldIndex = i
		}
	}
	require.NotEqual(t, -1, oldIndex)
	assert.Equal(t, nodeCooling, engine.states[oldIndex].status)
	assert.Equal(t, uint64(1), engine.counters.Exhausted.Load())

	reacquired, err := engine.Acquire(context.Background(), "session-3")
	require.NoError(t, err)
	require.NotNil(t, reacquired)
	assert.Equal(t, first.Index, reacquired.Index, "the freed index is reusable")
}

// TestRotateOverrideFailureReleasesSlot pins the R33 override-failure
// contract: genuine failure removes the new candidate, cools the old one,
// clears the binding and returns the index exactly once.
func TestRotateOverrideFailureReleasesSlot(t *testing.T) {
	var calls int
	var mu sync.Mutex
	core := &engineFakeCore{before: func(context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 2 {
			return errors.New("control api down")
		}
		return nil
	}}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "key-a", 10),
		engineNode("pool-test-02", "key-b", 20),
	), nil, nil)

	slot := engineAcquire(t, engine, "session")
	oldTag := slot.OutboundTag

	rotated, err := engine.Rotate(context.Background(), slot, "captcha")
	require.Error(t, err)
	assert.Nil(t, rotated)
	assert.Equal(t, uint64(0), engine.bindings[slot.Index].epoch)
	assert.Len(t, engine.free.free, 1, "the slot index is back in the free pool")
	assert.Equal(t, uint64(1), engine.counters.OverrideFailures.Load())

	snapshot := engine.snapshot.Load()
	require.NotNil(t, snapshot)
	oldIndex, newIndex := -1, -1
	for i, candidate := range snapshot.Candidates {
		switch candidate.Tag {
		case oldTag:
			oldIndex = i
		default:
			newIndex = i
		}
	}
	require.NotEqual(t, -1, oldIndex)
	require.NotEqual(t, -1, newIndex)
	assert.Equal(t, nodeCooling, engine.states[oldIndex].status)
	assert.Equal(t, nodeRemoved, engine.states[newIndex].status,
		"a genuine override failure evicts the candidate (I1/R30)")

	engine.Release(slot)
	assert.Len(t, engine.free.free, 1, "a dead slot never double-frees its index")

	reacquired, err := engine.Acquire(context.Background(), "session-2")
	require.NoError(t, err)
	require.NotNil(t, reacquired)
	assert.Equal(t, slot.Index, reacquired.Index)
}

// TestRotationEpochMonotonic pins the control-plane marker: every request
// bumps the epoch by one and the read never rewinds it.
func TestRotationEpochMonotonic(t *testing.T) {
	engine := engineNew(t, &engineFakeCore{}, 1, time.Second)
	require.Zero(t, engine.RotationEpoch())
	assert.Equal(t, uint64(1), engine.RequestRotation())
	assert.Equal(t, uint64(1), engine.RotationEpoch())
	assert.Equal(t, uint64(2), engine.RequestRotation())
	assert.Equal(t, uint64(2), engine.RotationEpoch())
}

// TestLiveSlotsCopyUnderLock pins the read-only accessor: the report carries
// index/tag/key and mutating the returned slice cannot touch the engine.
func TestLiveSlotsCopyUnderLock(t *testing.T) {
	engine := engineNew(t, &engineFakeCore{}, 2, time.Second)
	engine.Update(engineSelection(testNodes(3)...), nil, nil)
	slot := engineAcquire(t, engine, "session-live")

	slots := engine.LiveSlots()
	require.Len(t, slots, 1)
	assert.Equal(t, slot.Index, slots[0].Index)
	assert.Equal(t, slot.OutboundTag, slots[0].Tag)
	assert.NotEmpty(t, slots[0].Key)

	slots[0].Tag = "mutated"
	slots[0].Key = "mutated"
	again := engine.LiveSlots()
	require.Len(t, again, 1)
	assert.Equal(t, slot.OutboundTag, again[0].Tag)
	assert.NotEqual(t, "mutated", again[0].Key)

	engine.Release(slot)
	assert.Empty(t, engine.LiveSlots())
}

// TestPoolCountsAndGatesSnapshot drives a controlled pool through in_use,
// cooling and removed and checks the status counts, the gate snapshot and the
// next cooling deadline; every returned slice is a copy.
func TestPoolCountsAndGatesSnapshot(t *testing.T) {
	engine := engineNew(t, &engineFakeCore{}, 2, time.Second)
	engine.cfg.ExhaustionWait = time.Hour
	engine.cfg.AcquireTimeout = 0
	engine.Update(engineSelection(testNodes(4)...), nil, nil)

	available, inUse, cooling, removed := engine.PoolCounts()
	require.Equal(t, 4, available)
	require.Equal(t, 0, inUse)
	require.Equal(t, 0, cooling)
	require.Equal(t, 0, removed)

	first := engineAcquire(t, engine, "session-a")
	second := engineAcquire(t, engine, "session-b")
	available, inUse, cooling, removed = engine.PoolCounts()
	require.Equal(t, 2, available)
	require.Equal(t, 2, inUse)
	require.Zero(t, cooling)
	require.Zero(t, removed)

	engine.Release(first)
	due := time.Now().Add(30 * time.Minute)
	engine.mu.Lock()
	engine.markRemovedLocked(engine.bindings[second.Index].key)
	engine.gates[gateKey{Scope: "provider", Gate: "api.example"}] = due
	// The released node is already cooling; give it a persisted fixed
	// deadline so NextReturn has a bounded wait to report.
	for index, candidate := range engine.snapshot.Load().Candidates {
		if candidate.Tag == first.OutboundTag {
			engine.states[index].plan = ReturnPlan{Due: due, Policy: &Policy{Kind: PolicyFixed}}
		}
	}
	engine.mu.Unlock()

	available, inUse, cooling, removed = engine.PoolCounts()
	assert.Equal(t, 2, available)
	assert.Zero(t, inUse)
	assert.Equal(t, 1, cooling)
	assert.Equal(t, 1, removed)

	gates := engine.Gates()
	require.Len(t, gates, 1)
	assert.Equal(t, "provider", gates[0].Scope)
	assert.Equal(t, "api.example", gates[0].Gate)
	assert.True(t, gates[0].DueAt.Equal(due))
	gates[0].Scope = "mutated"
	require.Equal(t, "provider", engine.Gates()[0].Scope)
	assert.True(t, engine.NextReturn().Equal(due))

	engine.Update(engineSelection(), nil, []string{})
	available, inUse, cooling, removed = engine.PoolCounts()
	assert.Zero(t, available+inUse+cooling+removed, "a fresh snapshot zeroes the counts")
	assert.True(t, engine.NextReturn().IsZero())
}

// TestPoolCountsGatesEmptySnapshot pins the fresh-engine shapes: zeros and
// empty (non-nil) slices without a published snapshot.
func TestPoolCountsGatesEmptySnapshot(t *testing.T) {
	engine := engineNew(t, &engineFakeCore{}, 1, time.Second)
	available, inUse, cooling, removed := engine.PoolCounts()
	assert.Zero(t, available+inUse+cooling+removed)
	assert.NotNil(t, engine.LiveSlots())
	assert.NotNil(t, engine.Gates())
	assert.True(t, engine.NextReturn().IsZero())
}
