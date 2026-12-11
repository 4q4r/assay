package rotate

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
