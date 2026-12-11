//go:build e2e

package rotate

import (
	"context"
	"net/http"
	"testing"
	"time"

	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExactTargetingE2E proves the §5.2 mapping against the pinned core:
// session -> slot -> inbound user -> rule -> balancer -> override -> node tag.
// A request through each slot's derived credentials must land on that slot's
// pinned exit; a missing target must fail closed with no shared fallback.
func TestExactTargetingE2E(t *testing.T) {
	fixture := e2eNewFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	core := HotapplyCore{Client: fixture.client}
	liveTags, err := core.ListOutbounds(ctx)
	require.NoErrorf(t, err, "list outbounds failed; core log:\n%s", fixture.stderr.tail())
	require.Subset(t, liveTags, []string{"pool-test-01", "pool-test-02"})

	engine, err := New(EngineConfig{
		Slots:          2,
		MaxConns:       8,
		AcquireTimeout: 300 * time.Millisecond,
		BalancerPrefix: "rot_",
		SecretFile:     fixture.secretPath,
	}, EngineDeps{Core: core})
	require.NoError(t, err)

	selection := &model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-test-01", Key: "engine-e2e-key-01", RTTMs: 10},
		{Tag: "pool-test-02", Key: "engine-e2e-key-02", RTTMs: 20},
	}}
	engine.Update(selection, nil, liveTags)

	slot0 := e2eAcquire(t, fixture, ctx, engine, "engine-e2e-session-0")
	require.Equal(t, 0, slot0.Index)
	require.Equal(t, "rot-0", slot0.User)
	require.Equal(t, "pool-test-01", slot0.OutboundTag)
	e2eAssertExit(t, fixture, slot0, "exit-01", "pool-test-01")

	slot1 := e2eAcquire(t, fixture, ctx, engine, "engine-e2e-session-1")
	require.Equal(t, 1, slot1.Index)
	require.Equal(t, "rot-1", slot1.User)
	require.Equal(t, "pool-test-02", slot1.OutboundTag)
	e2eAssertExit(t, fixture, slot1, "exit-02", "pool-test-02")

	// Both slots and both nodes are held: capacity is exhausted and the error
	// is typed, never a fallback.
	_, err = engine.Acquire(ctx, "engine-e2e-session-2")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrExhausted)

	// Release and re-acquire: the lap wraps, the slot is re-pointed, and the
	// override is re-applied (the balancer fallback is block — a missing
	// override would fail this request).
	engine.Release(slot0)
	reacquired := e2eAcquire(t, fixture, ctx, engine, "engine-e2e-session-3")
	require.Equal(t, 0, reacquired.Index)
	e2eAssertExit(t, fixture, reacquired, "exit-01", "pool-test-01")
	engine.Release(reacquired)
	engine.Release(slot1)

	// Removed outbound: the override RPC accepts any tag (no membership
	// check), but the connection must fail closed, never serve exit-01/02.
	require.NoErrorf(t, fixture.client.RemoveOutbounds(ctx, []string{"pool-test-02"}),
		"remove outbound failed; core log:\n%s", fixture.stderr.tail())
	liveTags, err = core.ListOutbounds(ctx)
	require.NoError(t, err)
	assert.NotContains(t, liveTags, "pool-test-02")

	// A stale snapshot still lists the removed tag; without reconciliation the
	// pick targets it and the core has no handler for it.
	engine.Update(&model.Selection{Nodes: []model.SelectedNode{
		{Tag: "pool-test-02", Key: "engine-e2e-key-02", RTTMs: 20},
	}}, nil, nil)
	removed := e2eAcquire(t, fixture, ctx, engine, "engine-e2e-session-4")
	require.Equal(t, "pool-test-02", removed.OutboundTag,
		"the core accepts an override to a missing outbound")

	status, header, body, requestErr := fixture.e2eRequest(removed)
	if requestErr == nil {
		assert.NotEqual(t, http.StatusOK, status,
			"a missing target must not produce a success (body %q)", body)
	}
	assert.NotContains(t, header, "exit-01")
	assert.NotContains(t, header, "exit-02")
	assert.NotContains(t, body, "exit-01")
	assert.NotContains(t, body, "exit-02")

	// Reconciliation drops the missing tag; with the slot released the ring is
	// empty, so the next pick is the typed empty-pool state — never a shared
	// fallback.
	engine.Release(removed)
	engine.Reconcile(liveTags)
	assert.Empty(t, engine.snapshot.Load().Candidates,
		"reconcile dropped the outbound the core no longer lists")
	_, err = engine.Acquire(ctx, "engine-e2e-session-5")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPoolEmpty, "unexpected error: %v", err)
}

func e2eAcquire(t *testing.T, fixture *e2eFixture, ctx context.Context, engine *Engine, sessionID string) *Slot {
	t.Helper()
	slot, err := engine.Acquire(ctx, sessionID)
	require.NoErrorf(t, err, "acquire %s failed; core log:\n%s", sessionID, fixture.stderr.tail())
	require.NotNil(t, slot)
	return slot
}

func e2eAssertExit(t *testing.T, fixture *e2eFixture, slot *Slot, wantExit, wantTag string) {
	t.Helper()
	status, header, body, err := fixture.e2eRequest(slot)
	require.NoErrorf(t, err, "request via slot %d (%s) failed; core log:\n%s",
		slot.Index, wantTag, fixture.stderr.tail())
	require.Equal(t, http.StatusOK, status, "body: %q; core log:\n%s", body, fixture.stderr.tail())
	assert.Equal(t, wantExit, header, "the exit header identifies the pinned target %s", wantTag)
	assert.Equal(t, wantExit, body)
}
