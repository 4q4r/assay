package rotate

import (
	"container/heap"
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func schedulerLen(s *scheduler) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.heap)
}

// TestTimerCoalescing pins §6.5.6: the scheduler owns exactly one timer for
// the earliest heap entry, so a burst of simultaneous deadlines arms one timer
// and processing a due batch does not create per-entry timers.
func TestTimerCoalescing(t *testing.T) {
	clock := newFakeClock()
	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{Slots: 1})
	scheduler := engine.scheduler
	due := clock.Now().Add(time.Minute)

	scheduler.mu.Lock()
	for index := range 8 {
		heap.Push(&scheduler.heap, schedulerEntry{
			due: due, key: fmt.Sprintf("key-%d", index), gen: 1,
		})
	}
	scheduler.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		scheduler.run(ctx)
	}()

	require.Eventually(t, func() bool { return clock.timersCreated() == 1 },
		2*time.Second, 5*time.Millisecond, "eight simultaneous deadlines arm exactly one timer")
	assert.Equal(t, 8, schedulerLen(scheduler))

	clock.Advance(time.Minute)
	require.Eventually(t, func() bool { return schedulerLen(scheduler) == 0 },
		2*time.Second, 5*time.Millisecond, "the due batch is drained")
	assert.Equal(t, 1, clock.timersCreated(),
		"a due batch is processed without allocating another timer")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the scheduler goroutine did not return")
	}
}

// TestStaleGenerationIgnored pins §6.5.6: a heap entry whose policy generation
// no longer matches the node is a no-op, and a matching entry still returns
// the node.
func TestStaleGenerationIgnored(t *testing.T) {
	clock := newFakeClock()
	engine := policyConfigEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, &engineFakeCore{},
		EngineConfig{
			Slots:      1,
			PoolReturn: "short",
			ReturnPolicies: []config.ReturnPolicyConfig{
				fixedConfig("short", 30*time.Second, 0),
			},
		})
	engine.Update(twoNodeSelection(), nil, nil)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	require.Equal(t, nodeCooling, state.status)
	require.NotZero(t, state.planGen)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.scheduler.run(ctx)
	}()

	engine.enqueueLocked(schedulerEntry{
		due: clock.Now(), key: "key-a", gen: state.planGen - 1,
	})
	// The real fixed deadline (gen == state.planGen, due in 30s) stays in the
	// heap, so drain means the stale entry is gone, not an empty heap.
	require.Eventually(t, func() bool {
		engine.scheduler.mu.Lock()
		defer engine.scheduler.mu.Unlock()
		for _, entry := range engine.scheduler.heap {
			if entry.gen == state.planGen-1 {
				return false
			}
		}
		return true
	}, 2*time.Second, 5*time.Millisecond, "the stale entry was popped")
	stale, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeCooling, stale.status, "a stale generation never returns a node")

	engine.enqueueLocked(schedulerEntry{
		due: clock.Now(), key: "key-a", gen: stale.planGen,
	})
	require.Eventually(t, func() bool {
		current, ok := stateOf(t, engine, "key-a")
		return ok && current.status == nodeAvailable
	}, 2*time.Second, 5*time.Millisecond, "the current-generation entry returns the node")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the scheduler goroutine did not return")
	}
}

// TestNoGoroutineLeak pins the scheduler/worker lifecycle: Run starts the
// scheduler, the debounced state-file flusher and the probe workers, and every
// goroutine returns after cancellation. The check is a goroutine count with a
// retry window (no goleak dependency).
func TestNoGoroutineLeak(t *testing.T) {
	baseline := runtime.NumGoroutine()

	clock := newFakeClock()
	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:            3,
		ProbeMaxParallel: 1,
		StateFileDir:     t.TempDir(),
		PoolReturn:       "health",
		ReturnPolicies: []config.ReturnPolicyConfig{
			probeConfig("http://provider.test/ping", 3),
		},
	})
	engine.probeDo = func(context.Context, *Slot, ProbeRequest) (ProbeResult, error) {
		return ProbeResult{Status: http.StatusOK}, nil
	}
	engine.Update(twoNodeSelection(), nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.Run(ctx)
	}()

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)
	require.Eventually(t, func() bool { return engine.counters.ProbeAttempts.Load() >= 1 },
		2*time.Second, 5*time.Millisecond, "the probe worker ran before shutdown")

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}

	assert.Eventually(t, func() bool {
		return runtime.NumGoroutine() <= baseline+2
	}, 2*time.Second, 10*time.Millisecond,
		"engine workers leaked: %d goroutines, baseline %d", runtime.NumGoroutine(), baseline)
}

// TestSynctestTimers pins the real-clock timer path inside a synctest bubble:
// a fixed deadline armed on the release path fires on the bubble's fake time
// and the node comes back without any polling.
func TestSynctestTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engine, err := New(EngineConfig{
			Slots:          1,
			MaxConns:       4,
			AcquireTimeout: time.Second,
			BalancerPrefix: "rot_",
			SecretFile:     engineSecretPath(t),
			PoolReturn:     "short",
			ReturnPolicies: []config.ReturnPolicyConfig{
				fixedConfig("short", 10*time.Second, 0),
			},
		}, EngineDeps{Core: &engineFakeCore{}, LogOut: io.Discard})
		require.NoError(t, err)
		engine.Update(twoNodeSelection(), nil, nil)

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			engine.Run(ctx)
		}()
		synctest.Wait()

		slot := engineAcquire(t, engine, "session-0")
		engine.Release(slot)
		synctest.Wait()

		state, ok := stateOf(t, engine, "key-a")
		require.True(t, ok)
		require.Equal(t, nodeCooling, state.status)
		assert.Equal(t, 10*time.Second, time.Until(state.plan.Due),
			"the fixed policy armed a ten-second deadline")

		time.Sleep(11 * time.Second)
		synctest.Wait()

		state, ok = stateOf(t, engine, "key-a")
		require.True(t, ok)
		assert.Equal(t, nodeAvailable, state.status, "the scheduler timer fired on bubble time")

		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("Run did not return after cancellation")
		}
	})
}

// advanceOnArmClock wraps the deterministic fake clock: the first timer arm
// advances the clock by advance before the timer is created, reproducing a
// clock jump inside the scheduler's read-then-arm window. Later arms are plain.
type advanceOnArmClock struct {
	*fakeClock

	advance time.Duration
	once    sync.Once
}

//nolint:ireturn // the Clock interface requires returning the Timer seam type.
func (c *advanceOnArmClock) NewTimer(after time.Duration) Timer {
	c.once.Do(func() { c.Advance(c.advance) })
	return c.fakeClock.NewTimer(after)
}

// TestSchedulerRearmsWhenClockAdvancesDuringArm pins the arm-time race: the
// clock can jump between the scheduler's delay read and the timer creation, so
// the timer is armed from a later instant than the delay was measured at and
// would sleep past the entry's deadline. The scheduler must re-read the clock
// after arming, drop the stale timer and process the already-due entry without
// waiting for another clock advance.
func TestSchedulerRearmsWhenClockAdvancesDuringArm(t *testing.T) {
	base := newFakeClock()
	clock := &advanceOnArmClock{fakeClock: base, advance: 30 * time.Second}
	engine := policyConfigEngine(t, clock, &sequenceRandom{values: []float64{0.5}}, &engineFakeCore{},
		EngineConfig{
			Slots:      1,
			PoolReturn: "short",
			ReturnPolicies: []config.ReturnPolicyConfig{
				fixedConfig("short", 30*time.Second, 0),
			},
		})
	engine.Update(twoNodeSelection(), nil, nil)

	slot := engineAcquire(t, engine, "session-0")
	engine.Release(slot)

	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	require.Equal(t, nodeCooling, state.status)
	require.Equal(t, base.Now().Add(30*time.Second), state.plan.Due)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	// Release notified the scheduler before the loop was running. Drain the
	// buffered wake so the first pass arms the timer, mirroring a release that
	// wakes a parked loop: the wake is consumed before the arm, leaving none to
	// re-evaluate the arm.
	select {
	case <-engine.scheduler.wake:
	default:
		t.Fatal("the release left no buffered wake")
	}

	go func() {
		defer close(done)
		engine.scheduler.run(ctx)
	}()

	// The racing arm jumps the clock from the delay-read instant to the entry's
	// deadline; no further Advance follows. A scheduler that keeps the armed
	// timer sleeps for another 30s and never returns the node.
	require.Eventually(t, func() bool {
		current, ok := stateOf(t, engine, "key-a")
		return ok && current.status == nodeAvailable
	}, 2*time.Second, 5*time.Millisecond,
		"the scheduler slept past the entry's deadline after the clock advanced during arming")

	// The stale timer was dropped, not left to fire: the racing arm is the only
	// timer the scheduler ever created.
	assert.Equal(t, 1, base.timersCreated())

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the scheduler goroutine did not return")
	}
}
