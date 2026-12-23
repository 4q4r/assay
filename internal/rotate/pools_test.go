package rotate

import (
	"context"
	"io"
	"testing"
	"time"

	"assay/internal/model"
	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ccNode is one selection row carrying its country: the country filter reads
// the row (pool.matchesCountry), so no geo records are needed for the pools.
// clean marks the row clean for the clean service family; QualifiesClean
// accepts a nil geo record.
type ccNode struct {
	tag     string
	country string
	rtt     float64
	clean   bool
}

// selCC builds an RTT-described selection whose nodes carry countries.
func selCC(nodes ...ccNode) *model.Selection {
	out := make([]model.SelectedNode, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, model.SelectedNode{
			Tag: n.tag, Key: n.tag + "-key", Country: n.country, RTTMs: n.rtt, IsClean: n.clean,
		})
	}
	return &model.Selection{Nodes: out}
}

// deAll is the DE country filter over every service family.
func deAll() pool.Selector { return pool.Selector{Service: pool.ServiceAll, Countries: []string{"DE"}} }

// setOwnerPool puts the pool selector on the record of owner X directly. The
// rotation-key path sets it too; this setup pins the publication and eviction
// semantics without depending on the key path. Every pools test filters X.
func setOwnerPool(t *testing.T, e *Engine, sel pool.Selector) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	o, ok := e.clients["X"]
	require.True(t, ok, "owner X must exist")
	o.sel = sel
}

// liveSlotsByIndex indexes LiveSlots by slot index.
func liveSlotsByIndex(slots []LiveSlot) map[int]LiveSlot {
	out := make(map[int]LiveSlot, len(slots))
	for _, s := range slots {
		out[s.Index] = s
	}
	return out
}

// TestSelectorKeyDistinguishesPools pins the cache-key contract: two
// different selectors never share a key, the same selector always yields the
// same key, and the countries enter the key in their configured order.
func TestSelectorKeyDistinguishesPools(t *testing.T) {
	all := pool.Selector{Service: pool.ServiceAll}
	allDE := pool.Selector{Service: pool.ServiceAll, Countries: []string{"DE"}}
	cleanDE := pool.Selector{Service: pool.ServiceClean, Countries: []string{"DE"}}
	cleanDENL := pool.Selector{Service: pool.ServiceClean, Countries: []string{"DE", "NL"}}
	cleanNLDE := pool.Selector{Service: pool.ServiceClean, Countries: []string{"NL", "DE"}}

	distinct := map[string]pool.Selector{
		selectorKey(all):       all,
		selectorKey(allDE):     allDE,
		selectorKey(cleanDE):   cleanDE,
		selectorKey(cleanDENL): cleanDENL,
		selectorKey(cleanNLDE): cleanNLDE,
	}
	assert.Len(t, distinct, 5, "two different selectors never share a key")

	assert.Equal(t, selectorKey(cleanDE), selectorKey(pool.Selector{Service: pool.ServiceClean, Countries: []string{"DE"}}),
		"the same selector always yields the same key")
}

// TestRotateKeyFilterScopesCandidates pins the rotation-key pool scope: a
// client rotated with a DE key lands on a DE node and keeps rotating inside
// DE while lower-RTT non-DE nodes are free.
func TestRotateKeyFilterScopesCandidates(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "c", "d"))
	require.Len(t, core.Calls(), 4)

	start(t, e, "X") // slot 0 (a)

	deKey := deAll()
	out, err := e.RotateClient(context.Background(), "X", &deKey)
	require.NoError(t, err)
	assert.Equal(t, "c", out.Node, "the DE key rotates to the DE candidate, not the lower-RTT free FR node")
	assert.False(t, out.Shared)

	out, err = e.RotateClient(context.Background(), "X", &deKey)
	require.NoError(t, err)
	assert.Equal(t, "a", out.Node, "the rotation stays inside DE while lower-RTT non-DE nodes are free")
}

// TestPoolCandidateCacheDroppedOnUpdate pins the cache-drop rule: a wave that
// adds a DE node lets the filtered client's next rotation reach it, which is
// only possible when the Update dropped the per-selector candidate cache.
func TestPoolCandidateCacheDroppedOnUpdate(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "d"))
	require.Len(t, core.Calls(), 3)

	start(t, e, "X") // slot 0 (a)

	// The DE pool holds only X's own node: the rotation fails closed and
	// leaves the DE pool on the record (design §4.6).
	deKey := deAll()
	_, err := e.RotateClient(context.Background(), "X", &deKey)
	require.ErrorIs(t, err, ErrPoolEmpty)

	// The wave adds the DE node c.
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "c", "d"))

	// The filtered client's next rotation reaches the node the wave added.
	out, err := e.RotateClient(context.Background(), "X", &deKey)
	require.NoError(t, err)
	assert.Equal(t, "c", out.Node, "the rotation reaches the node the wave added")
}

// TestRotateKeyPoolWithoutNodesFailsClosed pins the fail-closed rule for an
// empty key pool: the default fixture has no clean node and no country, so the
// clean/DE,NL pool is empty, the rotation returns ErrPoolEmpty and nothing is
// taken from the engine's pool. The pool is recorded on the record by the call
// exactly as a successful one records it (design §4.6: the pool stays with the
// client).
func TestRotateKeyPoolWithoutNodesFailsClosed(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP) // default fixture: no clean node, no countries

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	keySel := pool.Selector{Service: "clean", Countries: []string{"DE", "NL"}}
	_, err := e.RotateClient(context.Background(), "Y", &keySel)
	require.ErrorIs(t, err, ErrPoolEmpty, "an empty pool fails closed")

	clients := map[string]ClientStatus{}
	for _, c := range e.LiveClients() {
		clients[c.Client] = c
	}
	assert.Equal(t, "b", clients["Y"].Node, "the failed rotation keeps the client's exit")
	assert.Equal(t, "clean/DE,NL", clients["Y"].Pool, "the pool is recorded by the failed call too")

	slots := liveSlotsByIndex(e.LiveSlots())
	assert.Equal(t, "Y", slots[1].Owner, "Y keeps its slot")
	assert.Equal(t, "b", slots[1].Tag)
}

// TestPerIPWaveChangeKeepsClientExitAndRepinsInsideItsPool pins the wave
// rules of design §4.6 for owned slots.
func TestPerIPWaveChangeKeepsClientExitAndRepinsInsideItsPool(t *testing.T) {
	t.Run("a wave that drops the exit re-pins the owned slot inside its pool", func(t *testing.T) {
		core := &fakeCore{}
		e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
		e.Update(selCC(
			ccNode{tag: "a", country: "DE", rtt: 10},
			ccNode{tag: "b", country: "FR", rtt: 20},
			ccNode{tag: "c", country: "DE", rtt: 30},
			ccNode{tag: "d", country: "FR", rtt: 40},
		), nil, live("a", "b", "c", "d"))
		require.Len(t, core.Calls(), 4)

		start(t, e, "X") // slot 0 (a)
		setOwnerPool(t, e, deAll())

		// The wave drops a and offers the DE node e. The owned slot is
		// judged against X's DE pool, never against the engine's pool.
		e.Update(selCC(
			ccNode{tag: "b", country: "FR", rtt: 20},
			ccNode{tag: "c", country: "DE", rtt: 30},
			ccNode{tag: "d", country: "FR", rtt: 40},
			ccNode{tag: "e", country: "DE", rtt: 15},
		), nil, live("b", "c", "d", "e"))

		slots := liveSlotsByIndex(e.LiveSlots())
		require.Contains(t, slots, 0)
		assert.Equal(t, "X", slots[0].Owner, "the owned slot keeps its owner")
		assert.Equal(t, "a", slots[0].Tag, "the owned slot keeps its node")
		assert.False(t, slots[0].Pinned, "the owned slot is unpinned")
		e.mu.Lock()
		require.True(t, e.slots[0].needsRepin, "the owned slot carries the eviction marker")
		require.True(t, e.slots[0].pendingRepin, "the owned slot carries the eviction marker")
		e.mu.Unlock()
		require.Len(t, core.Calls(), 4, "publication must not pin the evicted owned slot")

		// The worker's re-pin stays inside X's DE pool: e (RTT 15) is the
		// first unused DE candidate; the FR nodes b and d are never handed
		// to the slot.
		e.tryRepin(context.Background(), repinRequest{index: 0, key: "a-key"})

		calls := core.Calls()
		require.Len(t, calls, 5)
		assert.Equal(t, "rot_0->e", calls[len(calls)-1])
		assert.NotContains(t, calls, "rot_0->b")
		assert.NotContains(t, calls, "rot_0->d", "the worker never gives the owned slot a node of another pool")

		slots = liveSlotsByIndex(e.LiveSlots())
		assert.Equal(t, "X", slots[0].Owner)
		assert.Equal(t, "e", slots[0].Tag, "the owned slot is re-pinned inside its DE pool")
		assert.True(t, slots[0].Pinned, "the re-pinned slot returns to rotation")
	})

	t.Run("with no node left in its pool the owned slot waits unpinned", func(t *testing.T) {
		core := &fakeCore{}
		e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
		e.Update(selCC(
			ccNode{tag: "a", country: "DE", rtt: 10},
			ccNode{tag: "b", country: "FR", rtt: 20},
			ccNode{tag: "c", country: "DE", rtt: 30},
			ccNode{tag: "d", country: "FR", rtt: 40},
		), nil, live("a", "b", "c", "d"))

		start(t, e, "X") // slot 0 (a)
		setOwnerPool(t, e, deAll())

		// The wave drops every DE node (a and c): the DE pool is empty.
		e.Update(selCC(
			ccNode{tag: "b", country: "FR", rtt: 20},
			ccNode{tag: "d", country: "FR", rtt: 40},
		), nil, live("b", "d"))

		slots := liveSlotsByIndex(e.LiveSlots())
		require.Contains(t, slots, 0)
		assert.Equal(t, "X", slots[0].Owner, "the owned slot keeps its owner")
		assert.Equal(t, "a", slots[0].Tag, "the slot waits on its old binding")
		assert.False(t, slots[0].Pinned)
		e.mu.Lock()
		require.True(t, e.slots[0].needsRepin)
		require.True(t, e.slots[0].pendingRepin, "the eviction marker stays")
		e.mu.Unlock()

		// The worker finds no candidate in the owner's pool: the slot keeps
		// waiting unpinned and the worker never gives it a node of another
		// pool.
		before := len(core.Calls())
		e.tryRepin(context.Background(), repinRequest{index: 0, key: "a-key"})

		calls := core.Calls()
		assert.Len(t, calls, before, "no candidate in the owner's pool: no override may be executed")
		assert.NotContains(t, calls, "rot_0->b")
		assert.NotContains(t, calls, "rot_0->d", "the worker never gives the owned slot a node of another pool")

		slots = liveSlotsByIndex(e.LiveSlots())
		assert.Equal(t, "a", slots[0].Tag, "the slot stays on its old binding")
		assert.False(t, slots[0].Pinned, "the slot stays unpinned")
		e.mu.Lock()
		require.True(t, e.slots[0].pendingRepin, "the slot keeps waiting")
		e.mu.Unlock()
	})
}

// TestPerIPGenerationChangeKeepsClients pins the keep rule of design §4.6: a
// selection change keeps a client's exit when its node is still in the
// client's pool, and a live-tag cut that keeps the clients' nodes keeps their
// slots with their counters.
func TestPerIPGenerationChangeKeepsClients(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "c", "d"))

	start(t, e, "X") // slot 0 (a)
	setOwnerPool(t, e, deAll())
	start(t, e, "Y") // slot 1 (b)
	require.Len(t, core.Calls(), 4)

	// The same nodes again, reordered: both clients keep their slots and
	// their counters, and publication execs no override.
	e.Update(selCC(
		ccNode{tag: "c", country: "DE", rtt: 5},
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "c", "d"))
	require.Len(t, core.Calls(), 4, "a generation change that keeps every node execs no override")

	slots := liveSlotsByIndex(e.LiveSlots())
	assert.Equal(t, "a", slots[0].Tag)
	assert.Equal(t, "X", slots[0].Owner)
	assert.True(t, slots[0].Pinned)
	assert.Equal(t, "b", slots[1].Tag)
	assert.Equal(t, "Y", slots[1].Owner)
	assert.True(t, slots[1].Pinned)

	clients := map[string]ClientStatus{}
	for _, c := range e.LiveClients() {
		clients[c.Client] = c
	}
	assert.EqualValues(t, 1, clients["X"].Hits, "counters survive the generation change")
	assert.EqualValues(t, 1, clients["Y"].Hits)
	assert.Equal(t, "a", clients["X"].Node)
	assert.Equal(t, "b", clients["Y"].Node)

	// A live-tag cut that keeps the clients' nodes: same slots, same pins.
	e.Update(selCC(
		ccNode{tag: "c", country: "DE", rtt: 5},
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b"))
	require.Len(t, core.Calls(), 4, "the cut touches no pin of a kept slot")

	slots = liveSlotsByIndex(e.LiveSlots())
	require.Len(t, slots, 2)
	assert.Equal(t, "a", slots[0].Tag)
	assert.Equal(t, "X", slots[0].Owner)
	assert.True(t, slots[0].Pinned)
	assert.Equal(t, "b", slots[1].Tag)
	assert.Equal(t, "Y", slots[1].Owner)
	assert.True(t, slots[1].Pinned)

	// The same cut again republishes (m6 removed reconcile short-circuit) but
	// must not touch already-pinned kept slots.
	e.mu.Lock()
	generation := e.generation
	e.mu.Unlock()
	e.Update(selCC(
		ccNode{tag: "c", country: "DE", rtt: 5},
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b"))
	e.mu.Lock()
	assert.Equal(t, generation+1, e.generation, "Update republishes even when the live-tag cut is unchanged")
	e.mu.Unlock()
	require.Len(t, core.Calls(), 4, "unchanged republish re-pins nothing")
}

// TestEvictedOwnedSlotRepinsInsideOwnerPool pins the worker's re-pin scope:
// the re-pin of an owned evicted slot stays inside the owner's pool even when
// the engine's pool holds a lower-RTT unused node.
func TestEvictedOwnedSlotRepinsInsideOwnerPool(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 3, ModePerIP, newFakeClock())
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "d"))
	require.Len(t, core.Calls(), 3)

	start(t, e, "X") // slot 0 (a)
	setOwnerPool(t, e, deAll())

	// The wave drops a; the engine pool gains the lower-RTT FR node f and
	// the DE node c, which no slot holds.
	e.Update(selCC(
		ccNode{tag: "f", country: "FR", rtt: 5},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("f", "b", "c", "d"))

	e.mu.Lock()
	require.True(t, e.slots[0].pendingRepin, "the wave evicted the owned slot")
	e.mu.Unlock()

	// The worker re-pins the owned evicted slot: c is the only DE candidate
	// and no slot uses it; the lower-RTT FR node f belongs to the engine's
	// pool and must never reach X's slot.
	e.tryRepin(context.Background(), repinRequest{index: 0, key: "a-key"})

	calls := core.Calls()
	require.Len(t, calls, 4)
	assert.Equal(t, "rot_0->c", calls[len(calls)-1])
	assert.NotContains(t, calls, "rot_0->f", "the owned slot is never re-pinned inside the engine's pool")

	slots := liveSlotsByIndex(e.LiveSlots())
	assert.Equal(t, "X", slots[0].Owner)
	assert.Equal(t, "c", slots[0].Tag, "the re-pin stays inside the owner's pool")
	assert.True(t, slots[0].Pinned)
}

// TestPoolWaveKeepsUnfilteredClientsOnTheEnginePool pins the scope split: a
// client without a key filter is served from the engine's pool while a
// filtered client sits in the same ring.
func TestPoolWaveKeepsUnfilteredClientsOnTheEnginePool(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "c", "d"))

	start(t, e, "X") // slot 0 (a)
	setOwnerPool(t, e, deAll())
	start(t, e, "Y") // slot 1 (b)

	// Y has no key filter: its rotation walks the engine's pool and may take
	// the DE node c that sits inside X's filtered pool.
	out, err := e.RotateClient(context.Background(), "Y", nil)
	require.NoError(t, err)
	assert.Equal(t, "c", out.Node, "the unfiltered client is served from the engine's pool")
	assert.False(t, out.Shared)

	slots := liveSlotsByIndex(e.LiveSlots())
	assert.Equal(t, "a", slots[0].Tag, "the filtered client keeps its exit")
	assert.Equal(t, "X", slots[0].Owner)
	assert.Equal(t, "c", slots[2].Tag)
	assert.Equal(t, "Y", slots[2].Owner)

	clients := map[string]ClientStatus{}
	for _, c := range e.LiveClients() {
		clients[c.Client] = c
	}
	assert.Equal(t, "all/DE", clients["X"].Pool, "the filtered client carries its pool")
	assert.Equal(t, "all", clients["Y"].Pool, "the unfiltered client carries the global pool")
}

// TestPerIPWaveEvictsOwnedSlotWhenNodeLeavesOwnerPool pins the per-slot pool
// scoping of publication (design §4.6): a wave that keeps the owner's node in
// the selection while it leaves the owner's pool evicts the owned slot. The
// node stays a member of the engine's pool here, so only a judgment against
// the owner's own pool can produce the eviction marker; a slot judged against
// the engine's pool would be kept pinned.
func TestPerIPWaveEvictsOwnedSlotWhenNodeLeavesOwnerPool(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10, clean: true},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "c", "d"))
	require.Len(t, core.Calls(), 4)

	start(t, e, "X") // slot 0 (a)
	// X's pool is the clean family: a is its only member (a is clean and no
	// other node is).
	setOwnerPool(t, e, pool.Selector{Service: pool.ServiceClean})

	// The wave keeps every node in the selection (the engine's pool keeps a)
	// but marks a not clean: a leaves X's clean pool.
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "c", "d"))

	slots := liveSlotsByIndex(e.LiveSlots())
	require.Contains(t, slots, 0)
	assert.Equal(t, "X", slots[0].Owner, "the owned slot keeps its owner")
	assert.Equal(t, "a", slots[0].Tag, "the owned slot keeps its node")
	assert.False(t, slots[0].Pinned, "the owned slot is unpinned: its node left the owner's pool")
	e.mu.Lock()
	require.True(t, e.slots[0].needsRepin, "the owned slot carries the eviction marker")
	require.True(t, e.slots[0].pendingRepin, "the owned slot carries the eviction marker")
	e.mu.Unlock()
	require.Len(t, core.Calls(), 4, "publication must not pin the evicted owned slot")

	// The worker finds no candidate in X's clean pool: the slot keeps
	// waiting unpinned on its old binding and the engine's pool is never
	// consulted for it.
	before := len(core.Calls())
	e.tryRepin(context.Background(), repinRequest{index: 0, key: "a-key"})

	calls := core.Calls()
	assert.Len(t, calls, before, "no candidate in the owner's pool: no override may be executed")
	assert.NotContains(t, calls, "rot_0->b")
	assert.NotContains(t, calls, "rot_0->d", "the worker never gives the owned slot a node of another pool")

	slots = liveSlotsByIndex(e.LiveSlots())
	assert.Equal(t, "a", slots[0].Tag, "the slot stays on its old binding")
	assert.False(t, slots[0].Pinned, "the slot stays unpinned")
	e.mu.Lock()
	require.True(t, e.slots[0].pendingRepin, "the slot keeps waiting")
	e.mu.Unlock()
}

// TestReconcilePublishesOnFilteredPoolChange pins filtered-pool-only live-tag
// changes: a live-tag cut that changes a filtered pool while the engine pool's
// tag list is unchanged must publish. The engine selector itself is filtered
// here, so the owner's pool holds a node outside the engine's list and only
// the pool's tag list moves.
func TestReconcilePublishesOnFilteredPoolChange(t *testing.T) {
	core := &fakeCore{}
	e, err := New(EngineConfig{
		Slots:            4,
		Mode:             ModePerIP,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceClean},
		SecretFile:       t.TempDir() + "/slot-secret",
		FirstByteTimeout: 5 * time.Second,
		RepinInterval:    10 * time.Second,
	}, EngineDeps{Core: core, Clock: newFakeClock(), LogOut: io.Discard})
	require.NoError(t, err)

	// The engine's clean pool holds a only; b is not clean. X's pool all/NL
	// holds b, which is outside the engine's list.
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10, clean: true},
		ccNode{tag: "b", country: "NL", rtt: 20},
	), nil, live("a", "b"))
	require.Len(t, core.Calls(), 1)

	start(t, e, "X") // slot 0 (a)
	nlAll := pool.Selector{Service: pool.ServiceAll, Countries: []string{"NL"}}
	out, err := e.RotateClient(context.Background(), "X", &nlAll)
	require.NoError(t, err)
	assert.Equal(t, "b", out.Node, "the NL key moves the client to the node outside the engine's list")

	slots := liveSlotsByIndex(e.LiveSlots())
	require.Equal(t, "X", slots[1].Owner)
	require.Equal(t, "b", slots[1].Tag)
	require.True(t, slots[1].Pinned)

	// The identical wave again: an Update never short-circuits, so it
	// publishes and stores the all/NL pool's tag list [b].
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10, clean: true},
		ccNode{tag: "b", country: "NL", rtt: 20},
	), nil, live("a", "b"))
	require.Len(t, core.Calls(), 2, "the identical wave re-pins nothing")

	e.mu.Lock()
	generation := e.generation
	e.mu.Unlock()

	// The cut drops b from the live tags: the all/NL pool's tag list changes
	// [b] -> [] while the engine's list [a] stays the same. Publication must
	// run.
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10, clean: true},
		ccNode{tag: "b", country: "NL", rtt: 20},
	), nil, live("a"))

	e.mu.Lock()
	assert.Equal(t, generation+1, e.generation, "a filtered-pool-only tag change publishes")
	e.mu.Unlock()

	slots = liveSlotsByIndex(e.LiveSlots())
	require.Equal(t, "X", slots[1].Owner)
	assert.Equal(t, "b", slots[1].Tag, "the owned slot keeps its node")
	assert.False(t, slots[1].Pinned, "the owned slot is unpinned: its node left the pool's live tags")
	e.mu.Lock()
	require.True(t, e.slots[1].needsRepin, "the owned slot carries the eviction marker")
	require.True(t, e.slots[1].pendingRepin, "the owned slot carries the eviction marker")
	e.mu.Unlock()
}

// TestReconcileEvictsOwnedSlotOnFilteredPoolLiveCut pins the live-tag cut of
// filtered pools (design §4.6, R20 semantics): a live-tag cut that removes a
// node of the owner's filtered pool from the live tags while it stays in the
// selection evicts the owned slot on that node, and the owner's rotation
// never hands the dead node out.
func TestReconcileEvictsOwnedSlotOnFilteredPoolLiveCut(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("a", "b", "c", "d"))
	require.Len(t, core.Calls(), 4)

	start(t, e, "X") // slot 0 (a)
	setOwnerPool(t, e, deAll())

	// The cut drops a from the live tags; the selection keeps a, so only the
	// live-tag cut can remove a from X's DE pool.
	e.Update(selCC(
		ccNode{tag: "a", country: "DE", rtt: 10},
		ccNode{tag: "b", country: "FR", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30},
		ccNode{tag: "d", country: "FR", rtt: 40},
	), nil, live("b", "c", "d"))

	slots := liveSlotsByIndex(e.LiveSlots())
	require.Contains(t, slots, 0)
	assert.Equal(t, "X", slots[0].Owner, "the owned slot keeps its owner")
	assert.Equal(t, "a", slots[0].Tag, "the owned slot keeps its node")
	assert.False(t, slots[0].Pinned, "the owned slot is unpinned: the live cut removed its node from the pool")
	e.mu.Lock()
	require.True(t, e.slots[0].needsRepin, "the owned slot carries the eviction marker")
	require.True(t, e.slots[0].pendingRepin, "the owned slot carries the eviction marker")
	e.mu.Unlock()
	require.Len(t, core.Calls(), 4, "publication must not pin the evicted owned slot")

	// The owner's rotation is scoped to the DE pool cut to the live tags:
	// only the live DE node c remains, and the dead node a is never handed
	// out again.
	de := deAll()
	out, err := e.RotateClient(context.Background(), "X", &de)
	require.NoError(t, err)
	assert.Equal(t, "c", out.Node, "the rotation is scoped to the pool cut to the live tags: the dead node is never handed out")

	slots = liveSlotsByIndex(e.LiveSlots())
	assert.Equal(t, "X", slots[2].Owner)
	assert.Equal(t, "c", slots[2].Tag, "the rotation lands on the live DE node")
	assert.True(t, slots[2].Pinned)
}
