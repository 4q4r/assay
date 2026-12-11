package rotate

import (
	"context"
	"testing"
	"time"

	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEngineSnapshotGenerationAndStatePreservation pins §13.3: a new snapshot
// is a new generation, node state is preserved by key, and the used mark
// survives a wave so a freshly rebuilt ring does not immediately recycle a
// node that was already assigned this lap.
func TestEngineSnapshotGenerationAndStatePreservation(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	selection := engineSelection(
		engineNode("pool-test-01", "engine-key-a", 10),
		engineNode("pool-test-02", "engine-key-b", 20),
	)
	engine.Update(selection, nil, nil)
	assert.Equal(t, uint64(1), engine.snapshot.Load().Generation)

	first := engineAcquire(t, engine, "engine-session-0")
	require.Equal(t, "pool-test-01", first.OutboundTag)
	engine.Release(first)

	engine.Update(selection, nil, nil)
	assert.Equal(t, uint64(2), engine.snapshot.Load().Generation,
		"every publish is a new generation")
	second := engineAcquire(t, engine, "engine-session-1")
	assert.Equal(t, "pool-test-02", second.OutboundTag,
		"the used mark survived the snapshot rebuild")
}

// TestEngineReconcileLiveTagIntersection pins R20 for Reconcile: nil means no
// intersection (daemon start before the core is queried), a non-nil set is an
// exact tag intersection, and a non-nil empty set yields an empty pool.
func TestEngineReconcileLiveTagIntersection(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-01", "engine-key-a", 10),
		engineNode("pool-test-02", "engine-key-b", 20),
		engineNode("pool-test-03", "engine-key-c", 30),
	), nil, nil)
	generation := engine.snapshot.Load().Generation

	engine.Reconcile(nil)
	assert.Equal(t, generation, engine.snapshot.Load().Generation,
		"nil liveTags leaves the ring untouched")
	assert.Len(t, engine.snapshot.Load().Candidates, 3)

	engine.Reconcile([]string{"pool-test-01", "pool-test-03"})
	assert.Len(t, engine.snapshot.Load().Candidates, 2,
		"a non-nil live set is an exact intersection")
	slot := engineAcquire(t, engine, "engine-session-0")
	assert.Equal(t, "pool-test-01", slot.OutboundTag)
	engine.Release(slot)

	engine.Reconcile([]string{})
	assert.Empty(t, engine.snapshot.Load().Candidates,
		"a non-nil empty live set yields an empty pool")
	_, err := engine.Acquire(context.Background(), "engine-session-1")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPoolEmpty)
}

// TestEngineUpdateLiveTagIntersection pins R20 for Update, including the
// recovery path: the next Update rebuilds from the full selection.
func TestEngineUpdateLiveTagIntersection(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	selection := engineSelection(
		engineNode("pool-test-01", "engine-key-a", 10),
		engineNode("pool-test-02", "engine-key-b", 20),
	)

	engine.Update(selection, nil, nil)
	assert.Len(t, engine.snapshot.Load().Candidates, 2, "nil liveTags admits every candidate")

	engine.Update(selection, nil, []string{})
	assert.Empty(t, engine.snapshot.Load().Candidates)

	engine.Update(selection, nil, []string{"pool-test-02"})
	require.Len(t, engine.snapshot.Load().Candidates, 1)
	slot := engineAcquire(t, engine, "engine-session-0")
	assert.Equal(t, "pool-test-02", slot.OutboundTag)

	engine.Update(selection, nil, nil)
	assert.Len(t, engine.snapshot.Load().Candidates, 2,
		"a later update rebuilds from the selection, not from the narrowed snapshot")
}

// TestEngineStableOrderFreshGeneration pins the fresh-engine fallback of M3:
// the stable order needs a previous generation to inherit. With none (a new
// engine), RTT decides, so a recycled tag cannot inherit an old rank.
func TestEngineStableOrderFreshGeneration(t *testing.T) {
	core := &engineFakeCore{}
	engine, err := New(EngineConfig{
		Slots:          1,
		MaxConns:       4,
		AcquireTimeout: time.Second,
		BalancerPrefix: "rot_",
		Selector:       pool.Selector{Order: "stable"},
		SecretFile:     engineSecretPath(t),
	}, EngineDeps{Core: core})
	require.NoError(t, err)

	engine.Update(engineSelection(
		engineNode("pool-test-slow", "engine-key-slow", 80),
		engineNode("pool-test-fast", "engine-key-fast", 10),
	), nil, nil)
	slot := engineAcquire(t, engine, "engine-session-0")
	assert.Equal(t, "pool-test-fast", slot.OutboundTag,
		"no previous cycle order exists in a fresh generation: RTT decides")
}

// TestEngineStableOrderSecondGeneration pins M3: order="stable" seeds
// pool.Match with the previous generation's tag order, so a later Update does
// not silently fall back to RTT and reshuffle an established sequence.
func TestEngineStableOrderSecondGeneration(t *testing.T) {
	core := &engineFakeCore{}
	engine, err := New(EngineConfig{
		Slots:          1,
		MaxConns:       4,
		AcquireTimeout: time.Second,
		BalancerPrefix: "rot_",
		Selector:       pool.Selector{Order: "stable"},
		SecretFile:     engineSecretPath(t),
	}, EngineDeps{Core: core})
	require.NoError(t, err)

	engine.Update(engineSelection(
		engineNode("pool-test-slow", "engine-key-slow", 80),
		engineNode("pool-test-fast", "engine-key-fast", 10),
	), nil, nil)
	first := engineAcquire(t, engine, "engine-session-0")
	require.Equal(t, "pool-test-fast", first.OutboundTag)
	engine.Release(first)

	// The second generation makes slow-tag faster by RTT. Without prevOrder
	// the stable order would degenerate to RTT and put slow-tag first.
	engine.Update(engineSelection(
		engineNode("pool-test-slow", "engine-key-slow", 5),
		engineNode("pool-test-fast", "engine-key-fast", 10),
	), nil, nil)

	tags := make([]string, 0, 2)
	for _, candidate := range engine.snapshot.Load().Candidates {
		tags = append(tags, candidate.Tag)
	}
	assert.Equal(t, []string{"pool-test-fast", "pool-test-slow"}, tags,
		"the previous generation's order seeds stable ordering")
}
