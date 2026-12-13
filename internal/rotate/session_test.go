package rotate

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSessionRegistryCounts registers concurrent sessions (the registry must
// be race-clean), marks half opaque, and checks both counters return to zero
// after unregistering.
func TestSessionRegistryCounts(t *testing.T) {
	engine := engineNew(t, &engineFakeCore{}, 1, time.Second)
	registry := newSessionRegistry(engine)

	const sessions = 32
	handles := make([]*sessionHandle, sessions)
	var wg sync.WaitGroup
	for index := range sessions {
		wg.Go(func() {
			handles[index] = registry.register(nil)
		})
	}
	wg.Wait()

	active, opaque := registry.Counts()
	require.Equal(t, sessions, active)
	require.Zero(t, opaque)

	for index := range sessions / 2 {
		handles[index].markOpaque()
	}
	active, opaque = registry.Counts()
	require.Equal(t, sessions, active)
	require.Equal(t, sessions/2, opaque)

	for _, handle := range handles {
		registry.unregister(handle)
	}
	active, opaque = registry.Counts()
	assert.Zero(t, active)
	assert.Zero(t, opaque)
}

// TestSessionHandleOpaqueIsOneWay pins the one-way mark: an opaque session
// stays opaque for its lifetime, and unregistering a nil handle is a no-op.
func TestSessionHandleOpaqueIsOneWay(t *testing.T) {
	registry := newSessionRegistry(nil)
	handle := registry.register(nil)
	require.False(t, handle.isOpaque())
	handle.markOpaque()
	handle.markOpaque()
	assert.True(t, handle.isOpaque())
	registry.unregister(handle)
	registry.unregister(nil)
}

// TestRotationEpochStartsAtCurrent pins §12.2: a session registered after a
// rotate call does not re-point on its first request, and one bump is applied
// exactly once.
func TestRotationEpochStartsAtCurrent(t *testing.T) {
	engine := engineNew(t, &engineFakeCore{}, 1, time.Second)
	engine.RequestRotation()
	registry := newSessionRegistry(engine)
	handle := registry.register(nil)
	require.False(t, handle.epochStale(), "registration captures the current epoch")

	engine.RequestRotation()
	assert.True(t, handle.epochStale(), "the bump is observed")
	assert.False(t, handle.epochStale(), "one bump is applied exactly once")
}

// TestEpochStaleClaimsExactlyOnceUnderContention pins the atomic claim behind
// the rotation boundary (§12.2). After one bump, exactly one of the concurrent
// boundary checks may observe it; every other contender must see the bump as
// already applied. A plain store instead of a compare-and-swap lets several
// contenders claim the same bump and rotate the session more than once.
func TestEpochStaleClaimsExactlyOnceUnderContention(t *testing.T) {
	engine := engineNew(t, &engineFakeCore{}, 1, time.Second)
	registry := newSessionRegistry(engine)
	handle := registry.register(nil)
	t.Cleanup(func() { registry.unregister(handle) })

	const (
		contenders = 64
		rounds     = 200
	)
	for round := range rounds {
		engine.RequestRotation()
		results := make([]bool, contenders)
		start := make(chan struct{})
		var wait sync.WaitGroup
		for index := range contenders {
			wait.Go(func() {
				<-start
				results[index] = handle.epochStale()
			})
		}
		close(start)
		wait.Wait()
		claimed := 0
		for _, stale := range results {
			if stale {
				claimed++
			}
		}
		require.Equal(t, 1, claimed,
			"round %d: %d boundaries claimed one epoch bump", round, claimed)
	}
}
