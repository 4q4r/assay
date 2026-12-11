package rotate

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEngineCounters pins the atomic counter surface the engine updates and
// the status surface will read. The zero value is usable and independent.
func TestEngineCounters(t *testing.T) {
	var counters Counters

	counters.Acquires.Add(1)
	counters.Releases.Add(2)
	counters.Cycles.Add(3)
	counters.Exhausted.Add(4)
	counters.PoolEmpty.Add(5)
	counters.Waits.Add(6)
	counters.WaitMillis.Add(7)
	counters.Overrides.Add(8)
	counters.OverrideFailures.Add(9)

	assert.Equal(t, uint64(1), counters.Acquires.Load())
	assert.Equal(t, uint64(2), counters.Releases.Load())
	assert.Equal(t, uint64(3), counters.Cycles.Load())
	assert.Equal(t, uint64(4), counters.Exhausted.Load())
	assert.Equal(t, uint64(5), counters.PoolEmpty.Load())
	assert.Equal(t, uint64(6), counters.Waits.Load())
	assert.Equal(t, uint64(7), counters.WaitMillis.Load())
	assert.Equal(t, uint64(8), counters.Overrides.Load())
	assert.Equal(t, uint64(9), counters.OverrideFailures.Load())
}

// TestEngineCountersLifecycle pins every counter through one engine lifecycle:
// two completed acquires, one slot wait, one node-level exhaustion, one wrap
// recovery, one failed override and one empty pool. Values are exact so a
// counter wired to the wrong branch fails loudly.
func TestEngineCountersLifecycle(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, 20*time.Millisecond)
	engine.Update(engineSelection(engineNode("pool-test-01", "engine-key-a", 10)), nil, nil)

	first := engineAcquire(t, engine, "engine-session-0")
	engine.Release(first)

	second := engineAcquire(t, engine, "engine-session-1")

	_, err := engine.Acquire(context.Background(), "engine-session-2")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrExhausted, "the only slot is still held")
	engine.Release(second)

	core.mu.Lock()
	core.err = errors.New("override refused")
	core.mu.Unlock()
	_, err = engine.Acquire(context.Background(), "engine-session-3")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "override refused")

	engine.Update(engineSelection(), nil, nil)
	_, err = engine.Acquire(context.Background(), "engine-session-4")
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPoolEmpty)

	assert.Equal(t, uint64(2), engine.counters.Acquires.Load(), "two slots were pinned")
	assert.Equal(t, uint64(2), engine.counters.Releases.Load(), "two slots were returned")
	assert.Equal(t, uint64(2), engine.counters.Cycles.Load(), "two cursor wraps started a lap")
	assert.Equal(t, uint64(1), engine.counters.Exhausted.Load(), "one acquire ran out of slots")
	assert.Equal(t, uint64(1), engine.counters.PoolEmpty.Load(), "one acquire saw an empty ring")
	assert.Equal(t, uint64(1), engine.counters.Waits.Load(), "one acquire waited for a slot")
	assert.Positive(t, engine.counters.WaitMillis.Load(), "the wait is measured")
	assert.Equal(t, uint64(2), engine.counters.Overrides.Load(), "two overrides were applied")
	assert.Equal(t, uint64(1), engine.counters.OverrideFailures.Load(), "one override failed")
}
