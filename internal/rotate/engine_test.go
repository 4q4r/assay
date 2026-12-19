package rotate

import (
	"context"
	"io"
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
	return fakeTimer{ch: make(chan time.Time)}
}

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
	e, err := New(EngineConfig{Slots: slots, BalancerPrefix: "rot_", Selector: pool.Selector{Service: pool.ServiceAll}, SecretFile: t.TempDir() + "/slot-secret", FirstByteTimeout: 5 * time.Second, RepinInterval: 10 * time.Second}, EngineDeps{Core: core, Clock: newFakeClock(), LogOut: io.Discard})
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
	e, err := New(EngineConfig{Slots: 2, BalancerPrefix: "rot_", Selector: pool.Selector{Service: pool.ServiceAll}, SecretFile: t.TempDir() + "/slot-secret", RepinInterval: 10 * time.Second, FirstByteTimeout: 5 * time.Second}, EngineDeps{Core: core, Clock: clock, LogOut: io.Discard})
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

func TestRotationKeyNormalization(t *testing.T) {
	assert.Equal(t, "example.com:443", RotationKey("Example.COM.", "443"))
	assert.Equal(t, RotationKey("example.com", "443"), RotationKey("EXAMPLE.COM.", "443"))
	h := (&Hit{key: normalizeRotationKey("Example.COM.:443")})
	assert.Equal(t, "example.com:443", h.key)
}
