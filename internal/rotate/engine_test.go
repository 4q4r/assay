package rotate

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
	ch  chan time.Time
}

func newFakeClock() *fakeClock      { return &fakeClock{now: time.Unix(0, 0), ch: make(chan time.Time, 16)} }
func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) NewTimer(_ time.Duration) Timer { //nolint:ireturn // test seam
	return fakeTimer{ch: c.ch}
}

// Advance moves the clock forward by d.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// Tick fires every timer waiting on the clock's shared channel once.
func (c *fakeClock) Tick() { c.ch <- c.Now() }

type fakeTimer struct{ ch chan time.Time }

func (t fakeTimer) C() <-chan time.Time { return t.ch }
func (t fakeTimer) Stop() bool          { return true }

type fakeCore struct {
	mu      sync.Mutex
	calls   []string
	fail    map[string]error
	live    []string
	listErr error
}

func (c *fakeCore) OverrideBalancerTarget(_ context.Context, balancer, target string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, balancer+"->"+target)
	if c.fail != nil {
		if err, ok := c.fail[balancer+"->"+target]; ok {
			return err
		}
		if err, ok := c.fail[balancer]; ok {
			return err
		}
	}
	return nil
}

func (c *fakeCore) ListOutbounds(context.Context) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.live...), c.listErr
}

func (c *fakeCore) Calls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

func testEngine(t *testing.T, core CoreAPI, slots int) *Engine {
	t.Helper()
	e, err := New(EngineConfig{Slots: slots, Mode: ModePerHit, BalancerPrefix: "rot_", Selector: pool.Selector{Service: pool.ServiceAll}, SecretFile: t.TempDir() + "/slot-secret", FirstByteTimeout: 5 * time.Second, RepinInterval: 10 * time.Second}, EngineDeps{Core: core, Clock: newFakeClock(), LogOut: io.Discard})
	require.NoError(t, err)
	return e
}

func sel(tags ...string) *model.Selection {
	nodes := make([]model.SelectedNode, 0, len(tags))
	for i, tag := range tags {
		nodes = append(nodes, model.SelectedNode{Tag: tag, Key: tag + "-key", RTTMs: float64((i + 1) * 10)})
	}
	return &model.Selection{Nodes: nodes}
}

func live(tags ...string) []string { return append([]string(nil), tags...) }

func TestPerKeyRotationOrder(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 3)
	e.Update(sel("n1", "n2", "n3"), nil, live("n1", "n2", "n3"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	seenA := make([]int, 0, 4)
	for range 4 {
		h := e.StartHit("example.com:443")
		s, err := h.NextSlot()
		require.NoError(t, err)
		seenA = append(seenA, s.Index)
		h.Report(s, AttemptDelivered)
	}
	assert.Equal(t, []int{0, 1, 2, 0}, seenA)

	// Key B interleaved keeps its own order.
	hB := e.StartHit("other.com:443")
	sB, err := hB.NextSlot()
	require.NoError(t, err)
	hB.Report(sB, AttemptDelivered)
	// B starts at global position (which advanced after A's first unseen start)
	assert.Contains(t, []int{0, 1, 2}, sB.Index)

	hA := e.StartHit("example.com:443")
	sA, err := hA.NextSlot()
	require.NoError(t, err)
	hA.Report(sA, AttemptDelivered)
	assert.Equal(t, 1, sA.Index, "A should continue its own cursor")
}

func TestNewKeyStartsAtGlobalPosition(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 3)
	e.Update(sel("n1", "n2", "n3"), nil, live("n1", "n2", "n3"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	h1 := e.StartHit("a.com:443")
	s1, err := h1.NextSlot()
	require.NoError(t, err)
	h1.Report(s1, AttemptDelivered)
	h2 := e.StartHit("b.com:443")
	s2, err := h2.NextSlot()
	require.NoError(t, err)
	h2.Report(s2, AttemptDelivered)
	assert.NotEqual(t, s1.Index, s2.Index)
}

func TestNoTwoSlotsShareNode(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 3)
	e.Update(sel("n1", "n2", "n3", "n4"), nil, live("n1", "n2", "n3", "n4"))
	require.NoError(t, e.ReapplyPins(context.Background()))
	slots := e.LiveSlots()
	seen := map[string]bool{}
	for _, s := range slots {
		assert.False(t, seen[s.Tag], "duplicate tag %s", s.Tag)
		seen[s.Tag] = true
	}
	assert.Len(t, seen, 3)
}

func TestNewSlotsLowestRTTFirst(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	e.Update(&model.Selection{Nodes: []model.SelectedNode{{Tag: "slow", Key: "slow", RTTMs: 200}, {Tag: "fast", Key: "fast", RTTMs: 10}, {Tag: "mid", Key: "mid", RTTMs: 50}}}, nil, live("slow", "fast", "mid"))
	require.NoError(t, e.ReapplyPins(context.Background()))
	slots := e.LiveSlots()
	tags := []string{slots[0].Tag, slots[1].Tag}
	assert.ElementsMatch(t, []string{"fast", "mid"}, tags)
}

func TestSelectionChangeKeepsStableSlots(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	e.Update(sel("n1", "n2", "n3"), nil, live("n1", "n2", "n3"))
	require.NoError(t, e.ReapplyPins(context.Background()))
	before := e.LiveSlots()
	e.Update(sel("n2", "n3", "n4"), nil, live("n2", "n3", "n4"))
	require.NoError(t, e.ReapplyPins(context.Background()))
	after := e.LiveSlots()
	// n2/n3 should remain pinned.
	kept := map[string]bool{}
	for _, s := range before {
		kept[s.Tag] = true
	}
	still := 0
	for _, s := range after {
		if kept[s.Tag] {
			still++
		}
	}
	assert.GreaterOrEqual(t, still, 1)
}

func TestFewerNodesThanSlots(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 8)
	e.Update(sel("n1", "n2", "n3"), nil, live("n1", "n2", "n3"))
	require.NoError(t, e.ReapplyPins(context.Background()))
	got := map[int]bool{}
	for range 10 {
		h := e.StartHit("x.com:443")
		s, err := h.NextSlot()
		require.NoError(t, err)
		got[s.Index] = true
		h.Report(s, AttemptDelivered)
	}
	assert.LessOrEqual(t, len(got), 3)
}

func TestEmptyPoolFailsClosed(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	h := e.StartHit("x.com:443")
	_, err := h.NextSlot()
	assert.ErrorIs(t, err, ErrPoolEmpty)
}

func TestNoOverrideExecPerHit(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 3)
	e.Update(sel("n1", "n2", "n3"), nil, live("n1", "n2", "n3"))
	require.NoError(t, e.ReapplyPins(context.Background()))
	before := len(core.Calls())
	for range 100 {
		h := e.StartHit("x.com:443")
		s, err := h.NextSlot()
		require.NoError(t, err)
		h.Report(s, AttemptDelivered)
	}
	assert.Len(t, core.Calls(), before)
}

func TestRepinRateLimited(t *testing.T) {
	core := &fakeCore{}
	clock := newFakeClock()
	e, err := New(EngineConfig{Slots: 2, Mode: ModePerHit, BalancerPrefix: "rot_", Selector: pool.Selector{Service: pool.ServiceAll}, SecretFile: t.TempDir() + "/slot-secret", RepinInterval: 10 * time.Second, FirstByteTimeout: 5 * time.Second}, EngineDeps{Core: core, Clock: clock, LogOut: io.Discard})
	require.NoError(t, err)
	e.Update(sel("n1", "n2"), nil, live("n1", "n2"))
	require.NoError(t, e.ReapplyPins(context.Background()))
	before := len(core.Calls())
	// First hit: slot 0 fails, slot 1 succeeds -> slot 0 marked for repin.
	h := e.StartHit("x.com:443")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	s1, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s0, AttemptZeroByte)
	h.Report(s1, AttemptDelivered)
	// Give any async repin a chance (there is none without Run), then count.
	time.Sleep(20 * time.Millisecond)
	after := len(core.Calls())
	// Repin should be rate-limited/deferred; at most 1 extra call may happen.
	assert.LessOrEqual(t, after-before, 1)
	_ = clock
}

// TestEvictionRepinsToUnusedNode pins design §4.4's node-death rule: a slot
// evicted within one hit is re-pinned to the lowest-RTT candidate no slot uses
// (here the third candidate n3), never to its own dead tag, and hits land on
// the new node afterwards.
func TestEvictionRepinsToUnusedNode(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	e.Update(sel("n1", "n2", "n3"), nil, live("n1", "n2", "n3"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	hook := make(chan int, 4)
	e.SetSlotRepinnedHook(func(index int) { hook <- index })

	// One hit: slot 0 closes with zero bytes, slot 1 delivers a byte, so slot
	// 0 is evicted for re-pin.
	h := e.StartHit("x.example:443")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s0.Index)
	s1, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 1, s1.Index)
	h.Report(s0, AttemptZeroByte)
	h.Report(s1, AttemptDelivered)

	e.mu.Lock()
	pending := e.slots[0].pendingRepin
	queued := len(e.repinCh)
	e.mu.Unlock()
	require.True(t, pending, "the eviction must set the pendingRepin marker")
	require.Equal(t, 1, queued, "the eviction must enqueue exactly one re-pin request")

	// The re-pin worker runs the eviction branch: reassign to the unused
	// candidate and override the balancer to the NEW tag.
	e.tryRepin(context.Background(), repinRequest{index: 0, key: "n1-key"})

	calls := core.Calls()
	require.NotEmpty(t, calls)
	assert.Contains(t, calls, "rot_0->n3", "the re-pin must execute the override for the unused node")
	assert.Equal(t, "rot_0->n3", calls[len(calls)-1], "the eviction re-pin must target the unused node, not the dead tag")

	slots := e.LiveSlots()
	require.Len(t, slots, 2)
	byIndex := map[int]LiveSlot{}
	for _, s := range slots {
		byIndex[s.Index] = s
	}
	assert.Equal(t, "n3", byIndex[0].Tag)
	assert.True(t, byIndex[0].Pinned, "the re-pinned slot returns to rotation")

	// The same destination's next hit lands on the re-pinned slot, i.e. on
	// the new node.
	h2 := e.StartHit("x.example:443")
	s, err := h2.NextSlot()
	require.NoError(t, err)
	assert.Equal(t, 0, s.Index)
	assert.Equal(t, "n3", s.Tag)

	select {
	case got := <-hook:
		assert.Equal(t, 0, got)
	default:
		t.Fatal("the eviction re-pin must fire SetSlotRepinnedHook")
	}
}

// TestEvictionWithoutUnusedNodeLeavesSlotUnpinned pins the other half of
// design §4.4: when every candidate is already used by a slot, the evicted
// slot stays unpinned, is skipped by rotation, and no override is executed
// for it until a later Update/Reconcile brings a node.
func TestEvictionWithoutUnusedNodeLeavesSlotUnpinned(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	e.Update(sel("n1", "n2"), nil, live("n1", "n2"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	h := e.StartHit("x.example:443")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	s1, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s0, AttemptZeroByte)
	h.Report(s1, AttemptDelivered)

	before := len(core.Calls())
	e.tryRepin(context.Background(), repinRequest{index: 0, key: "n1-key"})
	assert.Len(t, core.Calls(), before, "no unused node exists: no override may be executed")

	e.mu.Lock()
	pinned := e.slots[0].pinned
	needsRepin := e.slots[0].needsRepin
	pending := e.slots[0].pendingRepin
	e.mu.Unlock()
	assert.False(t, pinned, "the slot stays unpinned")
	assert.True(t, needsRepin, "the slot keeps its re-pin need")
	assert.True(t, pending, "the eviction marker stays so a retry reassigns instead of re-applying the dead tag")

	// The unpinned slot is skipped by rotation: every hit lands on slot 1.
	for range 3 {
		hh := e.StartHit("y.example:443")
		s, err := hh.NextSlot()
		require.NoError(t, err)
		assert.Equal(t, 1, s.Index)
		assert.Equal(t, "n2", s.Tag)
		hh.Report(s, AttemptDelivered)
	}
}

// TestUpdateRepinsEvictedSlotWhenNewNodeAppears pins the recovery path: a
// slot left unpinned by the no-unused-candidate rule is pinned to the node a
// later Update brings and returns to rotation.
func TestUpdateRepinsEvictedSlotWhenNewNodeAppears(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	e.Update(sel("n1", "n2"), nil, live("n1", "n2"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	h := e.StartHit("x.example:443")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	s1, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s0, AttemptZeroByte)
	h.Report(s1, AttemptDelivered)
	e.tryRepin(context.Background(), repinRequest{index: 0, key: "n1-key"})

	// The dead nodes leave the selection; a new node arrives. The next
	// Update pins the evicted slot to it and returns it to rotation.
	e.Update(sel("n9"), nil, live("n9"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	slots := e.LiveSlots()
	require.Len(t, slots, 1)
	assert.Equal(t, 0, slots[0].Index)
	assert.Equal(t, "n9", slots[0].Tag)
	assert.True(t, slots[0].Pinned)

	h2 := e.StartHit("x.example:443")
	s, err := h2.NextSlot()
	require.NoError(t, err)
	assert.Equal(t, 0, s.Index)
	assert.Equal(t, "n9", s.Tag)
}

// TestNextSlotExhaustionDoesNotCountPoolEmpty pins the pool_empty counter
// semantics: a hit that has merely used every pinned slot is not a pool-empty
// event; only a truly empty ring is.
func TestNextSlotExhaustionDoesNotCountPoolEmpty(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 1)
	e.Update(sel("n1"), nil, live("n1"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	h := e.StartHit("x.example:443")
	s, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s, AttemptZeroByte)
	_, err = h.NextSlot()
	require.ErrorIs(t, err, ErrPoolEmpty)
	assert.EqualValues(t, 0, e.Counters().PoolEmpty, "an exhausted pinned set is not a pool-empty event")
}

// TestReapplyPinsKeepsEvictedSlotWaiting pins the review's P1 path: after an
// eviction with no unused node, a generation-change ReapplyPins must not
// re-apply the dead tag nor hand the slot back to rotation — a slot waiting
// for a node no slot uses holds no pin to re-apply (design §4.4).
func TestReapplyPinsKeepsEvictedSlotWaiting(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	e.Update(sel("n1", "n2"), nil, live("n1", "n2"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	// Evict slot 0; with no unused candidate it waits unpinned.
	h := e.StartHit("x.example:443")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	s1, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s0, AttemptZeroByte)
	h.Report(s1, AttemptDelivered)
	e.tryRepin(context.Background(), repinRequest{index: 0, key: "n1-key"})
	e.mu.Lock()
	require.False(t, e.slots[0].pinned)
	require.True(t, e.slots[0].pendingRepin)
	e.mu.Unlock()

	// A routing replace re-applies only slots that hold a pin.
	before := len(core.Calls())
	require.NoError(t, e.ReapplyPins(context.Background()))
	calls := core.Calls()[before:]
	assert.NotContains(t, calls, "rot_0->n1", "no override may target the dead tag of a waiting slot")
	assert.Contains(t, calls, "rot_1->n2", "the pinned slot is still re-applied")

	e.mu.Lock()
	pinned := e.slots[0].pinned
	pending := e.slots[0].pendingRepin
	e.mu.Unlock()
	assert.False(t, pinned, "the waiting slot stays unpinned across ReapplyPins")
	assert.True(t, pending, "the slot keeps waiting for a node no slot uses")

	// Rotation never hands the waiting slot out.
	for range 3 {
		hh := e.StartHit("y.example:443")
		s, err := hh.NextSlot()
		require.NoError(t, err)
		assert.Equal(t, 1, s.Index)
		assert.Equal(t, "n2", s.Tag)
		hh.Report(s, AttemptDelivered)
	}
}

// TestUpdateSameSetKeepsEvictedSlotWaiting pins the review's P2 path: an
// Update whose candidate set still contains the dead node must not re-mark
// the waiting slot pinned on it — the slot stays unpinned and skipped by
// rotation until a node no slot uses appears (design §4.4).
func TestUpdateSameSetKeepsEvictedSlotWaiting(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	e.Update(sel("n1", "n2"), nil, live("n1", "n2"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	// Evict slot 0; with no unused candidate it waits unpinned.
	h := e.StartHit("x.example:443")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	s1, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s0, AttemptZeroByte)
	h.Report(s1, AttemptDelivered)
	e.tryRepin(context.Background(), repinRequest{index: 0, key: "n1-key"})
	e.mu.Lock()
	require.False(t, e.slots[0].pinned)
	require.True(t, e.slots[0].pendingRepin)
	e.mu.Unlock()

	// The same candidate set arrives again: the dead node must not return.
	before := len(core.Calls())
	e.Update(sel("n1", "n2"), nil, live("n1", "n2"))
	delta := core.Calls()[before:]
	assert.NotContains(t, delta, "rot_0->n1", "no override may target the dead tag during publish")

	e.mu.Lock()
	pinned := e.slots[0].pinned
	pending := e.slots[0].pendingRepin
	e.mu.Unlock()
	assert.False(t, pinned, "the same-candidate publish must not re-pin the waiting slot")
	assert.True(t, pending, "the slot keeps waiting for a node no slot uses")

	// Rotation never hands the waiting slot out.
	for range 3 {
		hh := e.StartHit("z.example:443")
		s, err := hh.NextSlot()
		require.NoError(t, err)
		assert.Equal(t, 1, s.Index)
		assert.Equal(t, "n2", s.Tag)
		hh.Report(s, AttemptDelivered)
	}
}

func TestRotationKeyNormalization(t *testing.T) {
	assert.Equal(t, "example.com:443", RotationKey("Example.COM.", "443"))
	assert.Equal(t, RotationKey("example.com", "443"), RotationKey("EXAMPLE.COM.", "443"))
	h := (&Hit{key: normalizeRotationKey("Example.COM.:443")})
	assert.Equal(t, "example.com:443", h.key)
}

func TestValidateEngineConfigAcceptsAbsoluteSecretPath(t *testing.T) {
	abs := t.TempDir() + "/slot-secret"
	cfg := EngineConfig{Slots: 1, Mode: ModePerHit, SecretFile: abs}
	err := validateEngineConfig(&cfg)
	require.NoError(t, err)
}

func TestValidateEngineConfigRejectsRelativeSecretPath(t *testing.T) {
	cfg := EngineConfig{Slots: 1, Mode: ModePerHit, SecretFile: "relative/slot-secret"}
	err := validateEngineConfig(&cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must be an absolute path")
}

func TestValidateEngineConfigAcceptsWindowsAbsoluteSecretPath(t *testing.T) {
	cfg := EngineConfig{Slots: 1, Mode: ModePerHit, SecretFile: `C:\Users\runneradmin\.assay\slot-secret`}
	err := validateEngineConfig(&cfg)
	if filepath.IsAbs(cfg.SecretFile) {
		require.NoError(t, err)
		return
	}
	// On platforms where this form is not absolute, require the existing rejection.
	require.Error(t, err)
}

func TestNextSlotDoesNotReuseSlotWithinHit(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 3)
	e.Update(sel("n1", "n2", "n3"), nil, live("n1", "n2", "n3"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	h := e.StartHit("example.com:443")
	seen := map[int]bool{}
	for range 3 {
		s, err := h.NextSlot()
		require.NoError(t, err)
		assert.False(t, seen[s.Index], "slot %d reused within one hit", s.Index)
		seen[s.Index] = true
		h.Report(s, AttemptZeroByte)
	}
	_, err := h.NextSlot()
	assert.ErrorIs(t, err, ErrPoolEmpty)
}

func TestNextSlotDistinctWithinHitSmallPools(t *testing.T) {
	for _, slots := range []int{1, 2} {
		t.Run(fmt.Sprintf("slots=%d", slots), func(t *testing.T) {
			core := &fakeCore{}
			e := testEngine(t, core, slots)
			nodes := make([]string, 0, slots)
			for i := range slots {
				nodes = append(nodes, fmt.Sprintf("n%d", i+1))
			}
			e.Update(sel(nodes...), nil, live(nodes...))
			require.NoError(t, e.ReapplyPins(context.Background()))

			h := e.StartHit("small.example:443")
			seen := map[int]bool{}
			for range slots {
				s, err := h.NextSlot()
				require.NoError(t, err)
				assert.False(t, seen[s.Index])
				seen[s.Index] = true
				h.Report(s, AttemptZeroByte)
			}
			_, err := h.NextSlot()
			assert.ErrorIs(t, err, ErrPoolEmpty)
		})
	}
}

func TestNextSlotPoolExhaustionKeepsCursorForNextHit(t *testing.T) {
	core := &fakeCore{}
	e := testEngine(t, core, 2)
	e.Update(sel("n1", "n2"), nil, live("n1", "n2"))
	require.NoError(t, e.ReapplyPins(context.Background()))

	h1 := e.StartHit("same.example:443")
	s1, err := h1.NextSlot()
	require.NoError(t, err)
	h1.Report(s1, AttemptZeroByte)
	s2, err := h1.NextSlot()
	require.NoError(t, err)
	h1.Report(s2, AttemptZeroByte)
	_, err = h1.NextSlot()
	require.ErrorIs(t, err, ErrPoolEmpty)

	h2 := e.StartHit("same.example:443")
	next, err := h2.NextSlot()
	require.NoError(t, err)
	h2.Report(next, AttemptDelivered)
	assert.Equal(t, s1.Index, next.Index, "next hit should continue per-key cursor, not reset after pool exhaustion")
}
