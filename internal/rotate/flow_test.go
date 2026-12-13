package rotate

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"assay/internal/quic"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newFlowFixture builds an engine with two ready nodes and a registrable flow
// set. The engine is the only slot owner; the flow set never acquires slots by
// itself.
func newFlowFixture(t *testing.T, maxFlows int) (*Engine, *flowSet) {
	t.Helper()
	core := &engineFakeCore{}
	engine := engineNew(t, core, 2, time.Second)
	engine.Update(engineSelection(testNodes(2)...), nil, nil)
	return engine, newFlowSet(engine, maxFlows, io.Discard)
}

// TestFlowHoldsOneSlot pins §15.8.4: one CONNECT-UDP flow owns exactly one
// slot from start to close, the flow carries the derived rot-<i> identity, and
// closing the flow releases the slot exactly once.
func TestFlowHoldsOneSlot(t *testing.T) {
	engine, flows := newFlowFixture(t, 2)

	flow, err := flows.StartFlow(context.Background(), "echo.test:7000")
	require.NoError(t, err)
	require.NotNil(t, flow)
	assert.Equal(t, 0, flow.SlotIndex())
	assert.Equal(t, "rot-0", flow.SlotUser())
	assert.Equal(t, engine.slots[0].pass, flow.SlotPassword(),
		"the flow carries the same derived slot password the TCP path uses")
	assert.Equal(t, 1, flows.Count())
	assert.EqualValues(t, 1, engine.counters.Acquires.Load())
	assert.EqualValues(t, 1, engine.counters.FlowsOpen.Load())
	assert.EqualValues(t, 1, engine.counters.FlowsTotal.Load())
	assert.Equal(t, []LiveSlot{{Index: 0, Tag: "pool-test-01", Key: "key-0"}}, engine.LiveSlots())

	second, err := flows.StartFlow(context.Background(), "echo2.test:7001")
	require.NoError(t, err)
	assert.Equal(t, 1, second.SlotIndex(), "a second flow takes the second slot")
	assert.EqualValues(t, 2, engine.counters.Acquires.Load())
	assert.EqualValues(t, 2, engine.counters.FlowsOpen.Load())
	_, inUse, _, _ := engine.PoolCounts() //nolint:dogsled // only the in-use field is under test
	assert.Equal(t, 2, inUse)

	flow.Close("client_close")
	assert.Equal(t, "client_close", flow.CloseReason())
	select {
	case <-flow.Done():
	default:
		t.Fatal("Close must signal Done")
	}
	assert.EqualValues(t, 1, engine.counters.Releases.Load())
	assert.EqualValues(t, 1, engine.counters.FlowsOpen.Load())
	assert.Equal(t, 1, flows.Count())

	flow.Close("rotate")
	assert.Equal(t, "client_close", flow.CloseReason(), "the first close reason wins")
	assert.EqualValues(t, 1, engine.counters.Releases.Load(), "a slot is never released twice")

	second.Close("idle")
	assert.EqualValues(t, 2, engine.counters.Releases.Load())
	assert.Zero(t, engine.counters.FlowsOpen.Load())
	assert.Zero(t, flows.Count())
	_, inUse, _, _ = engine.PoolCounts() //nolint:dogsled // only the in-use field is under test
	assert.Zero(t, inUse)
}

// TestMaxFlowsEnforced pins the client-capacity contract: max_flows is a hard
// ceiling below the slot count, a pending reservation counts against the
// ceiling, and a rejected flow acquires no slot.
func TestMaxFlowsEnforced(t *testing.T) {
	t.Run("concurrent requests", func(t *testing.T) {
		engine, flows := newFlowFixture(t, 1)

		var (
			wg        sync.WaitGroup
			mu        sync.Mutex
			succeeded int
			capacity  int
			admitted  []quic.Flow
		)
		for range 8 {
			wg.Go(func() {
				flow, err := flows.StartFlow(context.Background(), "echo.test:7000")
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					succeeded++
					admitted = append(admitted, flow)
				case errors.Is(err, quic.ErrCapacity):
					capacity++
				default:
					t.Errorf("unexpected StartFlow error: %v", err)
				}
			})
		}
		wg.Wait()
		// Release only after every attempt settled: a flow closed mid-race
		// would legitimately free the capacity unit and admit a later request.
		for _, flow := range admitted {
			flow.Close("client_close")
		}
		assert.Equal(t, 1, succeeded, "max_flows = 1 admits exactly one flow")
		assert.Equal(t, 7, capacity)
		assert.EqualValues(t, 1, engine.counters.Acquires.Load(),
			"a capacity rejection never acquires a slot")
	})

	t.Run("pending reservation", func(t *testing.T) {
		entered := make(chan struct{}, 1)
		release := make(chan struct{})
		core := &engineFakeCore{before: func(ctx context.Context) error {
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		engine := engineNew(t, core, 2, time.Second)
		engine.Update(engineSelection(testNodes(2)...), nil, nil)
		flows := newFlowSet(engine, 1, io.Discard)

		type result struct {
			flow quic.Flow
			err  error
		}
		first := make(chan result, 1)
		go func() {
			flow, err := flows.StartFlow(context.Background(), "echo.test:7000")
			first <- result{flow: flow, err: err}
		}()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the first flow never reached the override RPC")
		}

		// The first flow has reserved the only capacity slot while it is still
		// establishing: a second request must be refused immediately instead
		// of waiting for a second slot that must never be taken.
		_, err := flows.StartFlow(context.Background(), "echo2.test:7001")
		require.ErrorIs(t, err, quic.ErrCapacity)

		close(release)
		var established result
		select {
		case established = <-first:
		case <-time.After(5 * time.Second):
			t.Fatal("the first flow never completed")
		}
		require.NoError(t, established.err)
		require.NotNil(t, established.flow)
		established.flow.Close("client_close")
		assert.EqualValues(t, 1, engine.counters.Acquires.Load())
	})
}

// TestRotateNowClosesFlow pins §15.8.4: rotate now closes every live flow with
// reason=rotate after the reply, releases the slot, and never replays or
// re-points the flow.
func TestRotateNowClosesFlow(t *testing.T) {
	fixture := newControlFixture(t)
	flows := newFlowSet(fixture.engine, 2, fixture.logs)
	fixture.control.SetFlowCloser(flows.CloseAll)

	flow, err := flows.StartFlow(context.Background(), "echo.test:7000")
	require.NoError(t, err)
	require.Equal(t, 1, flows.Count())

	reply := call(t, fixture.control.SocketPath(), tokenRequest(t, fixture.token, "rotate"))
	assert.EqualValues(t, 1, reply["epoch"])
	assert.EqualValues(t, 1, fixture.engine.RotationEpoch())

	require.Eventually(t, func() bool {
		select {
		case <-flow.Done():
			return true
		default:
			return false
		}
	}, 5*time.Second, 10*time.Millisecond, "rotate now must close the live flow")
	assert.Equal(t, "rotate", flow.CloseReason())
	assert.Zero(t, flows.Count())
	assert.EqualValues(t, 1, fixture.engine.counters.Releases.Load())
	_, inUse, _, _ := fixture.engine.PoolCounts() //nolint:dogsled // only the in-use field is under test
	assert.Zero(t, inUse)
	assert.Zero(t, fixture.engine.counters.Retries.Load(),
		"a closed flow is never replayed on another exit")
}

// TestNodeRemovalClosesFlow pins the §15.8.4 node-removal row: the stream
// fan-out closes only the flows whose pinned node disappeared.
func TestNodeRemovalClosesFlow(t *testing.T) {
	engine, flows := newFlowFixture(t, 2)
	first, err := flows.StartFlow(context.Background(), "echo.test:7000")
	require.NoError(t, err)
	second, err := flows.StartFlow(context.Background(), "echo2.test:7001")
	require.NoError(t, err)
	require.Equal(t, 0, first.SlotIndex())
	require.Equal(t, 1, second.SlotIndex())

	flows.CloseRemoved([]string{"pool-test-01"})
	assert.Equal(t, "node_removed", second.CloseReason(),
		"the flow pinned to the removed node is closed")
	select {
	case <-second.Done():
	default:
		t.Fatal("CloseRemoved must signal Done on the removed node's flow")
	}
	assert.Empty(t, first.CloseReason(), "the surviving node's flow stays live")
	select {
	case <-first.Done():
		t.Fatal("CloseRemoved closed a flow on a live node")
	default:
	}
	assert.Equal(t, 1, flows.Count())

	flows.CloseAll("shutdown")
	assert.Equal(t, "shutdown", first.CloseReason())
	assert.Zero(t, flows.Count())
	assert.Zero(t, engine.counters.FlowsOpen.Load())
}

// TestFlowCloseRemovedEmptySetClosesAll pins the nil-versus-empty contract of
// CloseRemoved (design §15.8.4): nil means "no information, no action", while a
// non-nil EMPTY live set means "nothing is live" and closes every flow — a
// drained stream apply passes exactly that set, and leaving the flows pinned to
// removed tags alive. The pre-fix code treated both as a no-op.
func TestFlowCloseRemovedEmptySetClosesAll(t *testing.T) {
	engine, flows := newFlowFixture(t, 2)
	first, err := flows.StartFlow(context.Background(), "echo.test:7000")
	require.NoError(t, err)
	second, err := flows.StartFlow(context.Background(), "echo2.test:7001")
	require.NoError(t, err)
	require.Equal(t, 2, flows.Count())

	flows.CloseRemoved(nil)
	assert.Equal(t, 2, flows.Count(), "nil carries no information: no flow is closed")
	select {
	case <-first.Done():
		t.Fatal("a nil live set closed a flow")
	default:
	}

	flows.CloseRemoved([]string{})
	assert.Zero(t, flows.Count(), "an empty non-nil live set means nothing is live")
	assert.Equal(t, nodeRemovedReason, first.CloseReason())
	assert.Equal(t, nodeRemovedReason, second.CloseReason())
	assert.Zero(t, engine.counters.FlowsOpen.Load(), "every closed flow released its slot")
	_, inUse, _, _ := engine.PoolCounts() //nolint:dogsled // only the in-use field is under test
	assert.Zero(t, inUse)
}

// TestEstablishRacingCloseSweepIsRefused pins the §15.8.4 fan-out race: a flow
// that was still acquiring its slot when a close sweep snapshotted the registry
// must not register afterwards. Its reservation and slot are released exactly
// once and the client is refused with capacity, never handed a flow that no
// rotate/shutdown/node-removal fan-out can reach.
func TestEstablishRacingCloseSweepIsRefused(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 2, time.Second)
	engine.Update(engineSelection(testNodes(2)...), nil, nil)
	flows := newFlowSet(engine, 2, io.Discard)

	entered := make(chan struct{})
	release := make(chan struct{})
	core.before = func(context.Context) error {
		close(entered)
		<-release
		return nil
	}
	type outcome struct {
		flow quic.Flow
		err  error
	}
	result := make(chan outcome, 1)
	go func() {
		flow, err := flows.StartFlow(context.Background(), "echo.test:7000")
		result <- outcome{flow: flow, err: err}
	}()

	<-entered
	flows.CloseAll("rotate")
	close(release)

	got := <-result
	require.ErrorIs(t, got.err, quic.ErrCapacity,
		"an establishment racing a close sweep is refused")
	assert.Nil(t, got.flow)
	assert.Zero(t, flows.Count(), "no flow escaped the sweep")
	flows.mu.Lock()
	active := flows.active
	flows.mu.Unlock()
	assert.Zero(t, active, "the stale reservation is returned exactly once")
	assert.Zero(t, engine.counters.FlowsOpen.Load())
	assert.Zero(t, engine.counters.FlowsTotal.Load(), "a refused establishment never counts as opened")
	assert.EqualValues(t, 1, engine.counters.Releases.Load(), "the acquired slot is released exactly once")
	_, inUse, _, _ := engine.PoolCounts() //nolint:dogsled // only the in-use field is under test
	assert.Zero(t, inUse)
	assert.Empty(t, engine.LiveSlots())
}

// TestNoPredicatesOrReplayForUDP pins §15.8.5: a UDP flow never enters the
// HTTP session path — no HTTP request counter, no trigger evaluation, no
// replay decision — and it does not register as a client session.
func TestNoPredicatesOrReplayForUDP(t *testing.T) {
	fixture := newControlFixture(t)
	flows := newFlowSet(fixture.engine, 2, fixture.logs)

	flow, err := flows.StartFlow(context.Background(), "echo.test:7000")
	require.NoError(t, err)
	defer flow.Close("client_close")

	active, opaque := fixture.server.sessions.Counts()
	assert.Zero(t, active, "a flow is not an HTTP session")
	assert.Zero(t, opaque)
	assert.Zero(t, fixture.engine.counters.Requests.Load(),
		"a flow never evaluates an HTTP predicate or request trigger")
	assert.Zero(t, fixture.engine.counters.Triggers.Load())
	assert.Zero(t, fixture.engine.counters.Retries.Load())
	assert.Zero(t, fixture.engine.counters.ReplaySkipped.Load())

	// The flow stays open: nothing in the HTTP trigger pipeline can close or
	// re-point it.
	time.Sleep(50 * time.Millisecond)
	select {
	case <-flow.Done():
		t.Fatal("an HTTP-side path closed a UDP flow")
	default:
	}
	assert.Equal(t, 1, flows.Count())
}
