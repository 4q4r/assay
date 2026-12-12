package rotate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"assay/internal/model"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// establishNodes gives every establishment test three exits so a rotation
// always has a free node to pick.
func establishNodes() []model.SelectedNode {
	return []model.SelectedNode{
		engineNode("pool-test-a", "engine-key-a", 10),
		engineNode("pool-test-b", "engine-key-b", 20),
		engineNode("pool-test-c", "engine-key-c", 30),
	}
}

// lastOverrideTag returns the target of the last applied balancer override.
func lastOverrideTag(core *engineFakeCore) string {
	_, mappings := core.recorded()
	if len(mappings) == 0 {
		return ""
	}
	_, tag, _ := strings.Cut(mappings[len(mappings)-1], "|")
	return tag
}

// engineBoundTag reads the exit tag the engine currently binds to one slot.
func engineBoundTag(engine *Engine, index int) string {
	engine.mu.Lock()
	key := engine.bindings[index].key
	engine.mu.Unlock()
	snapshot := engine.snapshot.Load()
	if snapshot == nil {
		return ""
	}
	for _, candidate := range snapshot.Candidates {
		if candidate.Key == key {
			return candidate.Tag
		}
	}
	return ""
}

// TestRotateEstablishedHoldsOverrideDuringOpen pins §9.7: when the replacement
// tunnel is opened, the new override is already published and the per-slot
// establishment lock is still held, so a second rotation for the same slot
// cannot publish its own override until the first open returns.
func TestRotateEstablishedHoldsOverrideDuringOpen(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(establishNodes()...), nil, nil)
	slot := engineAcquire(t, engine, "establish-session")

	published := make(chan *Slot, 1)
	releaseOpen := make(chan struct{})
	firstDone := make(chan *Slot, 1)
	firstErr := make(chan error, 1)
	go func() {
		rotated, err := engine.RotateEstablished(context.Background(), slot, "captcha", nil,
			func(established *Slot) error {
				// The override already points at the new exit.
				if tag := lastOverrideTag(core); tag != established.OutboundTag {
					t.Errorf("open observed override %q, want the new exit %q", tag, established.OutboundTag)
				}
				// The new binding is published and the lock is still held.
				engine.mu.Lock()
				boundEpoch := engine.bindings[slot.Index].epoch
				engine.mu.Unlock()
				if boundEpoch != established.epoch {
					t.Errorf("open observed binding epoch %d, want %d", boundEpoch, established.epoch)
				}
				if engine.establish[slot.Index].TryLock() {
					engine.establish[slot.Index].Unlock()
					t.Error("open ran outside the establishment lock")
				}
				published <- established
				<-releaseOpen
				return nil
			})
		firstDone <- rotated
		firstErr <- err
	}()

	established := <-published
	require.NotNil(t, established)

	// A second rotation of the same slot must wait for the establish lock, so
	// it cannot publish an override while the first open is in progress.
	secondDone := make(chan *Slot, 1)
	secondErr := make(chan error, 1)
	go func() {
		rotated, err := engine.RotateEstablished(context.Background(), established, "captcha", nil, nil)
		secondDone <- rotated
		secondErr <- err
	}()
	if calls, _ := core.recorded(); calls != 2 {
		t.Fatal("a concurrent rotation published an override while the first open was held")
	}
	close(releaseOpen)

	first := <-firstDone
	require.NoError(t, <-firstErr)
	second := <-secondDone
	require.NoError(t, <-secondErr)
	require.NotNil(t, first)
	require.NotNil(t, second)
	assert.NotEqual(t, first.OutboundTag, second.OutboundTag)
	assert.Greater(t, second.epoch, first.epoch)

	calls, mappings := core.recorded()
	require.Equal(t, 3, calls)
	assert.Equal(t, "rot_0|"+first.OutboundTag, mappings[1])
	assert.Equal(t, "rot_0|"+second.OutboundTag, mappings[2])
}

// TestRotateEstablishedOpenFailureCoolsNewNode pins the extended R33 contract:
// a failed tunnel establishment is a rotation failure for the new binding, not
// a half-open slot.
func TestRotateEstablishedOpenFailureCoolsNewNode(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-a", "engine-key-a", 10),
		engineNode("pool-test-b", "engine-key-b", 20),
	), nil, nil)
	slot := engineAcquire(t, engine, "establish-session")

	rotated, err := engine.RotateEstablished(context.Background(), slot, "captcha", nil,
		func(*Slot) error { return errors.New("CONNECT refused") })
	require.Error(t, err)
	assert.Nil(t, rotated)
	assert.Contains(t, err.Error(), "establish")

	engine.mu.Lock()
	binding := engine.bindings[slot.Index]
	newIndex, newOK := engine.indexByKey["engine-key-b"]
	oldIndex, oldOK := engine.indexByKey["engine-key-a"]
	engine.mu.Unlock()
	assert.Equal(t, slotBinding{}, binding, "the failed binding is cleared")
	require.True(t, newOK)
	require.True(t, oldOK)
	assert.Equal(t, nodeCooling, engine.states[newIndex].status, "the new node is cooled")
	assert.Equal(t, nodeCooling, engine.states[oldIndex].status, "the old node keeps its return plan")
	assert.Equal(t, uint64(1), engine.counters.OverrideFailures.Load(),
		"the failed establishment counts as a rotation failure")

	// The slot index is back in the free pool and the supplied slot is dead.
	fresh := engineAcquire(t, engine, "establish-next")
	assert.Equal(t, slot.Index, fresh.Index)
	engine.Release(slot)
	assert.Equal(t, uint64(0), engine.counters.Releases.Load())
}

// TestRotateEstablishedStaleSlotTouchesNothing pins the stale contract: no
// override, no cooling, no counter, no tunnel, and no lock left held.
func TestRotateEstablishedStaleSlotTouchesNothing(t *testing.T) {
	core := &engineFakeCore{}
	engine := engineNew(t, core, 1, time.Second)
	engine.Update(engineSelection(
		engineNode("pool-test-a", "engine-key-a", 10),
		engineNode("pool-test-b", "engine-key-b", 20),
	), nil, nil)
	slot := engineAcquire(t, engine, "establish-session")
	rotated, err := engine.Rotate(context.Background(), slot, "captcha")
	require.NoError(t, err)

	callsBefore, overridesBefore := core.recorded()
	overrideCounter := engine.counters.Overrides.Load()
	failureCounter := engine.counters.OverrideFailures.Load()
	engine.mu.Lock()
	statusesBefore := make([]nodeStatus, len(engine.states))
	for i := range engine.states {
		statusesBefore[i] = engine.states[i].status
	}
	engine.mu.Unlock()

	openCalls := 0
	stale, err := engine.RotateEstablished(context.Background(), slot, "captcha", nil,
		func(*Slot) error {
			openCalls++
			return nil
		})
	require.ErrorIs(t, err, ErrStaleSlot)
	assert.Nil(t, stale)
	assert.Zero(t, openCalls, "a stale slot never opens a tunnel")
	callsAfter, overridesAfter := core.recorded()
	assert.Equal(t, callsBefore, callsAfter, "a stale slot applies no override")
	assert.Equal(t, overridesBefore, overridesAfter)
	assert.Equal(t, overrideCounter, engine.counters.Overrides.Load())
	assert.Equal(t, failureCounter, engine.counters.OverrideFailures.Load())
	engine.mu.Lock()
	statusesAfter := make([]nodeStatus, len(engine.states))
	for i := range engine.states {
		statusesAfter[i] = engine.states[i].status
	}
	engine.mu.Unlock()
	assert.Equal(t, statusesBefore, statusesAfter, "a stale slot cools nothing")

	// The rotated binding survives and the establishment lock is not held.
	engine.mu.Lock()
	binding := engine.bindings[slot.Index]
	engine.mu.Unlock()
	assert.Equal(t, rotated.epoch, binding.epoch)
	if !engine.establish[slot.Index].TryLock() {
		t.Fatal("the establishment lock is still held after a stale rotation")
	}
	engine.establish[slot.Index].Unlock()

	nilSlot, err := engine.RotateEstablished(context.Background(), nil, "captcha", nil,
		func(*Slot) error {
			openCalls++
			return nil
		})
	require.ErrorIs(t, err, ErrStaleSlot)
	assert.Nil(t, nilSlot)
	assert.Zero(t, openCalls)
}
