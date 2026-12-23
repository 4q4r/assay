package rotate

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testEngineMode builds an engine with an explicit rotation mode and clock.
func testEngineMode(t *testing.T, core CoreAPI, slots int, mode Mode, clock Clock) *Engine {
	t.Helper()
	e, err := New(EngineConfig{
		Slots:            slots,
		Mode:             mode,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceAll},
		SecretFile:       t.TempDir() + "/slot-secret",
		FirstByteTimeout: 5 * time.Second,
		RepinInterval:    10 * time.Second,
	}, EngineDeps{Core: core, Clock: clock, LogOut: io.Discard})
	require.NoError(t, err)
	return e
}

// modeSetup is the default client-mode setup: 4 slots over nodes a..d at
// 10..40 ms, published so slots 0..3 are pinned to a,b,c,d (four core calls).
func modeSetup(t *testing.T, mode Mode) (*Engine, *fakeCore, *fakeClock) {
	t.Helper()
	core := &fakeCore{}
	clock := newFakeClock()
	e := testEngineMode(t, core, 4, mode, clock)
	e.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))
	require.Len(t, core.Calls(), 4)
	return e, core, clock
}

// modeSetupCleanCC is the per-ip modeSetup fixture with a variant selection:
// c is clean with country DE and d is clean with country NL, so the key
// selector clean/DE,NL has the members c and d (QualifiesClean accepts a nil
// geo record). a and b stay as they are; nothing else differs from modeSetup.
func modeSetupCleanCC(t *testing.T) (*Engine, *fakeCore, *fakeClock) {
	t.Helper()
	core := &fakeCore{}
	clock := newFakeClock()
	e := testEngineMode(t, core, 4, ModePerIP, clock)
	e.Update(selCC(
		ccNode{tag: "a", rtt: 10},
		ccNode{tag: "b", rtt: 20},
		ccNode{tag: "c", country: "DE", rtt: 30, clean: true},
		ccNode{tag: "d", country: "NL", rtt: 40, clean: true},
	), nil, live("a", "b", "c", "d"))
	require.Len(t, core.Calls(), 4)
	return e, core, clock
}

// start assigns the client its first slot.
func start(t *testing.T, e *Engine, key ClientKey) *Slot {
	t.Helper()
	h := e.StartClientHit(context.Background(), key)
	s, err := h.NextSlot()
	require.NoError(t, err)
	return s
}

// hit opens a client hit and consumes its first slot.
func hit(t *testing.T, e *Engine, key ClientKey) *ClientHit {
	t.Helper()
	h := e.StartClientHit(context.Background(), key)
	_, err := h.NextSlot()
	require.NoError(t, err)
	return h
}

// stringAddr is a net.Addr that carries only a string: no IP is derivable.
type stringAddr struct{ s string }

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return a.s }

func TestEngineModeValidation(t *testing.T) {
	abs := t.TempDir() + "/slot-secret"

	cfg := EngineConfig{Slots: 2, SecretFile: abs}
	err := validateEngineConfig(&cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Mode")

	cfg = EngineConfig{Slots: 2, Mode: "weekly", SecretFile: abs}
	err = validateEngineConfig(&cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Mode")

	cfg = EngineConfig{Slots: 1, Mode: ModePerIP, SecretFile: abs}
	err = validateEngineConfig(&cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at least 2")

	cfg = EngineConfig{Slots: 4, Mode: ModePerIP, SecretFile: abs}
	require.NoError(t, validateEngineConfig(&cfg))
	assert.Equal(t, DefaultClientIdle, cfg.ClientIdle)
}

func TestClientIdentityNormalization(t *testing.T) {
	key, ok := NormalizeClientAddr(&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.7"), Zone: "eth0"})
	require.True(t, ok)
	assert.Equal(t, ClientKey("192.0.2.7"), key)

	key, ok = NormalizeClientAddr(&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Zone: "eth0"})
	require.True(t, ok)
	assert.Equal(t, ClientKey("2001:db8::1"), key)

	_, ok = NormalizeClientAddr(&net.TCPAddr{})
	assert.False(t, ok)

	_, ok = NormalizeClientAddr(stringAddr{s: "192.0.2.7:1"})
	assert.False(t, ok)
}

func TestRotateInPerHitModeRefused(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerHit)

	_, err := e.RotateClient(context.Background(), "X", nil)
	require.ErrorIs(t, err, ErrModeNotAllowed)

	h := e.StartClientHit(context.Background(), "X")
	_, err = h.NextSlot()
	require.ErrorIs(t, err, ErrModeNotAllowed)
}

func TestPerIPUnknownClientRefused(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)

	_, err := e.RotateClient(context.Background(), "", nil)
	require.ErrorIs(t, err, ErrUnknownClient)

	h := e.StartClientHit(context.Background(), "")
	_, err = h.NextSlot()
	require.ErrorIs(t, err, ErrUnknownClient)
}

func TestCommonModeIgnoresTheClientKey(t *testing.T) {
	e, _, _ := modeSetup(t, ModeCommon)

	h := e.StartClientHit(context.Background(), "")
	s, err := h.NextSlot()
	require.NoError(t, err)
	assert.Equal(t, 0, s.Index, "the shared exit is handed out without an identity")

	out, err := e.RotateClient(context.Background(), "", nil)
	require.NoError(t, err)
	assert.Equal(t, ClientKey(""), out.Client, "the outcome carries no client in common mode")
	assert.Equal(t, "b", out.Node, "the shared exit rotates")
}

func TestPerIPFirstConnectionAssigns(t *testing.T) {
	e, core, _ := modeSetup(t, ModePerIP)

	s := start(t, e, "X")
	require.Equal(t, 0, s.Index)
	assert.Equal(t, "a", s.Tag)

	slots := e.LiveSlots()
	require.Len(t, slots, 4)
	assert.Equal(t, "X", slots[0].Owner)

	s2 := start(t, e, "X")
	assert.Equal(t, 0, s2.Index, "a second hit of the same client keeps its slot")

	start(t, e, "Y")
	assert.Len(t, core.Calls(), 4, "assignment must not exec a balancer override here")
}

func TestPerIPNoOverrideExecOnAssignment(t *testing.T) {
	e, core, _ := modeSetup(t, ModePerIP)
	require.Len(t, core.Calls(), 4)

	start(t, e, "X")
	start(t, e, "Y")

	assert.Len(t, core.Calls(), 4, "assignment never execs an override when a free slot holds the candidate")
}

func TestPerIPTwoClientsDifferentExits(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)

	sx := start(t, e, "X")
	sy := start(t, e, "Y")
	require.Equal(t, 0, sx.Index)
	require.Equal(t, 1, sy.Index)
	assert.Equal(t, "a", sx.Tag)
	assert.Equal(t, "b", sy.Tag)
}

func TestPerIPStickyAcrossHitsAndDestinations(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)

	start(t, e, "X")
	start(t, e, "Y")

	out, err := e.RotateClient(context.Background(), "Y", nil)
	require.NoError(t, err)
	require.Equal(t, "c", out.Node, "Y rotates to the next free candidate")

	s2 := start(t, e, "X")
	assert.Equal(t, 0, s2.Index, "X's hits keep slot 0 while Y rotates")

	slots := e.LiveSlots()
	assert.Equal(t, "X", slots[0].Owner)
	assert.Equal(t, "Y", slots[2].Owner)
}

func TestPerIPRotateOnlyTheRequester(t *testing.T) {
	e, core, _ := modeSetup(t, ModePerIP)

	start(t, e, "X")
	start(t, e, "Y")

	out, err := e.RotateClient(context.Background(), "X", nil)
	require.NoError(t, err)
	assert.Equal(t, ClientKey("X"), out.Client)
	assert.Equal(t, "c", out.Node)
	assert.False(t, out.Shared)
	assert.EqualValues(t, 1, out.Rotations)

	slots := e.LiveSlots()
	require.Len(t, slots, 4)
	assert.Equal(t, "X", slots[2].Owner)
	assert.Equal(t, "c", slots[2].Tag)
	assert.Equal(t, "Y", slots[1].Owner)
	assert.Equal(t, "b", slots[1].Tag)

	assert.Len(t, core.Calls(), 4, "a rotation through a free slot holding the node execs no override")
}

func TestPerIPRotationOrderLowestRTTThenEndOfOrder(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)

	start(t, e, "X")
	start(t, e, "Y")

	out, err := e.RotateClient(context.Background(), "X", nil) // a -> c
	require.NoError(t, err)
	require.Equal(t, "c", out.Node)

	out, err = e.RotateClient(context.Background(), "X", nil) // c -> d
	require.NoError(t, err)
	require.Equal(t, "d", out.Node)

	out, err = e.RotateClient(context.Background(), "X", nil) // d -> a (oldest used)
	require.NoError(t, err)
	require.Equal(t, "a", out.Node)

	out, err = e.RotateClient(context.Background(), "X", nil) // a -> c, never b
	require.NoError(t, err)
	assert.Equal(t, "c", out.Node)
}

func TestPerIPRotatePinsWhenNoFreeSlotHoldsTheNode(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 3, ModePerIP, newFakeClock())
	e.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))
	require.Len(t, core.Calls(), 3)

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	out, err := e.RotateClient(context.Background(), "X", nil) // a -> c on slot 2
	require.NoError(t, err)
	require.Equal(t, "c", out.Node)
	require.Len(t, core.Calls(), 3, "the first rotation needs no override")

	out, err = e.RotateClient(context.Background(), "X", nil) // c -> d, one call
	require.NoError(t, err)
	require.Equal(t, "d", out.Node)

	calls := core.Calls()
	require.Len(t, calls, 4)
	assert.Equal(t, []string{"rot_0->a", "rot_1->b", "rot_2->c", "rot_0->d"}, calls)

	slots := e.LiveSlots()
	assert.Equal(t, "d", slots[0].Tag)
	assert.Equal(t, "X", slots[0].Owner)
}

func TestPerIPRotatePinFailureKeepsExit(t *testing.T) {
	core := &fakeCore{fail: map[string]error{"rot_0->d": errors.New("core down")}}
	e := testEngineMode(t, core, 3, ModePerIP, newFakeClock())
	e.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	_, err := e.RotateClient(context.Background(), "X", nil) // a -> c
	require.NoError(t, err)

	_, err = e.RotateClient(context.Background(), "X", nil) // c -> d, pin fails
	require.ErrorIs(t, err, ErrNotReady)

	slots := e.LiveSlots()
	assert.Equal(t, "X", slots[2].Owner, "a failed move leaves the owner on its old slot")
	assert.Equal(t, "c", slots[2].Tag)

	e.mu.Lock()
	slot0 := e.slots[0]
	e.mu.Unlock()
	assert.False(t, slot0.pinned)
	assert.True(t, slot0.needsRepin)
	assert.Equal(t, "a", slot0.node.tag, "the slot returns to its previous node")
}

func TestPerIPSharingOnlyWhenPoolExhausted(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 3, ModePerIP, newFakeClock())
	e.Update(sel("a", "b"), nil, live("a", "b"))

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	out, err := e.RotateClient(context.Background(), "X", nil)
	require.NoError(t, err)
	assert.True(t, out.Shared)
	assert.Equal(t, "b", out.Node)

	calls := core.Calls()
	require.Len(t, calls, 3, "two setup calls plus the one rotation pin")
	assert.Equal(t, "rot_2->b", calls[len(calls)-1])

	slots := e.LiveSlots()
	assert.Equal(t, "b", slots[1].Tag)
	assert.Equal(t, "b", slots[2].Tag)

	out, err = e.RotateClient(context.Background(), "Y", nil)
	require.NoError(t, err)
	assert.False(t, out.Shared)
	assert.Equal(t, "a", out.Node)
	assert.Len(t, core.Calls(), 3, "Y's rotation moves through the free slot holding a")
}

func TestPerIPDeadExitFailoverFirstAnsweringBecomesCurrent(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)

	start(t, e, "X") // slot 0 (a)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s0.Index)

	h.Report(s0, AttemptZeroByte)

	s1, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 1, s1.Index)
	assert.Equal(t, "b", s1.Tag)

	h.Report(s1, AttemptDelivered)

	slots := e.LiveSlots()
	assert.Equal(t, "X", slots[1].Owner)
	assert.Equal(t, "b", slots[1].Tag)
	assert.False(t, slots[0].Pinned, "the dead exit's slot is evicted")

	clients := e.LiveClients()
	require.Len(t, clients, 1)
	assert.EqualValues(t, 0, clients[0].Rotations, "failover is not a rotation")

	out, err := e.RotateClient(context.Background(), "X", nil)
	require.NoError(t, err)
	assert.Equal(t, "c", out.Node, "the next rotation is c, not a")
}

func TestPerIPFailoverAllDeadKeepsExit(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 3, ModePerIP, newFakeClock())
	e.Update(sel("a", "b", "c", "d", "e"), nil, live("a", "b", "c", "d", "e"))
	require.Len(t, core.Calls(), 3)

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s0.Index)

	h.Report(s0, AttemptZeroByte)

	s1, err := h.NextSlot() // candidate c on slot 2
	require.NoError(t, err)
	require.Equal(t, 2, s1.Index)
	require.Equal(t, "c", s1.Tag)

	h.Report(s1, AttemptZeroByte)

	s2, err := h.NextSlot() // candidate d re-pins slot 2; the pin succeeds
	require.NoError(t, err)
	require.Equal(t, 2, s2.Index)
	require.Equal(t, "d", s2.Tag)

	h.Report(s2, AttemptZeroByte)

	_, err = h.NextSlot()
	require.ErrorIs(t, err, ErrPoolEmpty, "maxAttempts slots handed out")

	h.End() // the spare is pinned back synchronously

	calls := core.Calls()
	require.Len(t, calls, 5)
	assert.Equal(t, []string{"rot_0->a", "rot_1->b", "rot_2->c", "rot_2->d", "rot_2->c"}, calls)

	slots := e.LiveSlots()
	assert.Equal(t, "X", slots[0].Owner)
	assert.Equal(t, "a", slots[0].Tag)
	assert.Equal(t, "Y", slots[1].Owner)
	assert.Equal(t, "b", slots[1].Tag)
	assert.Equal(t, "c", slots[2].Tag)
	assert.True(t, slots[2].Pinned, "the restore pinned the spare back to c")
}

func TestPerIPFailoverCandidatePinFailureIsNotReady(t *testing.T) {
	core := &fakeCore{fail: map[string]error{"rot_2->d": errors.New("core down")}}
	e := testEngineMode(t, core, 3, ModePerIP, newFakeClock())
	e.Update(sel("a", "b", "c", "d", "e"), nil, live("a", "b", "c", "d", "e"))
	require.Len(t, core.Calls(), 3)

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s0.Index)

	h.Report(s0, AttemptZeroByte)

	s1, err := h.NextSlot() // candidate c on slot 2
	require.NoError(t, err)
	require.Equal(t, 2, s1.Index)
	require.Equal(t, "c", s1.Tag)

	h.Report(s1, AttemptZeroByte)

	_, err = h.NextSlot() // candidate d re-pins slot 2; the pin fails
	require.ErrorIs(t, err, ErrNotReady, "a failed candidate pin is fatal for the call")

	h.End() // no borrow was recorded: the restore adds no core call

	calls := core.Calls()
	require.Len(t, calls, 4)
	assert.Equal(t, []string{"rot_0->a", "rot_1->b", "rot_2->c", "rot_2->d"}, calls)

	slots := e.LiveSlots()
	assert.Equal(t, "X", slots[0].Owner, "the owner is unchanged")
	assert.Equal(t, "a", slots[0].Tag)

	e.mu.Lock()
	slot2 := e.slots[2]
	e.mu.Unlock()
	assert.Equal(t, "c", slot2.node.tag, "the slot stays on its previous node")
	assert.False(t, slot2.pinned)
	assert.True(t, slot2.needsRepin, "the worker converges the core to the engine's view")

	// Remove the failure injection: a later rotation of X reaches d, proving
	// the failed candidate never entered X's history (the node did not fail;
	// the core call did).
	core.mu.Lock()
	delete(core.fail, "rot_2->d")
	core.mu.Unlock()

	out, err := e.RotateClient(context.Background(), "X", nil)
	require.NoError(t, err)
	assert.Equal(t, "d", out.Node)
}

func TestClientHitsCountOnePerHit(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot() // the hit's own exit: the first hand-out
	require.NoError(t, err)
	require.Equal(t, 0, s0.Index)

	h.Report(s0, AttemptZeroByte)
	s1, err := h.NextSlot() // failover candidate: a second hand-out, same hit
	require.NoError(t, err)
	require.Equal(t, 1, s1.Index)
	h.Report(s1, AttemptDelivered)

	clients := e.LiveClients()
	require.Len(t, clients, 1)
	assert.EqualValues(t, 1, clients[0].Hits, "one hit counts once, not once per hand-out")
}

// TestSlotHitsCountInClientModes pins the per-slot hits counter of design
// §4.7 in both client modes: one increment per slot hand-out, the convention
// of the per-hit cursor.
func TestSlotHitsCountInClientModes(t *testing.T) {
	for _, mode := range []Mode{ModeCommon, ModePerIP} {
		t.Run(string(mode), func(t *testing.T) {
			e, _, _ := modeSetup(t, mode)
			for range 3 {
				h := e.StartClientHit(context.Background(), "X")
				s, err := h.NextSlot()
				require.NoError(t, err)
				require.Equal(t, 0, s.Index, "every hit of the client is handed out on slot 0")
				h.Report(s, AttemptDelivered)
				h.End()
			}

			slots := e.LiveSlots()
			require.Len(t, slots, 4)
			assert.EqualValues(t, 3, slots[0].Hits, "three hand-outs of slot 0")
			for _, slot := range slots[1:] {
				assert.Zero(t, slot.Hits, "slot %d was never handed out", slot.Index)
			}
			assert.EqualValues(t, 3, e.Counters().Hits, "the global counter still counts hits")
		})
	}
}

// TestSlotHitsCountEveryHandOutOfAFailover pins the unit: a failover hands
// out two slots for one hit, and each of them gains one hand-out.
func TestSlotHitsCountEveryHandOutOfAFailover(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)
	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot() // the owner's exit: slot 0
	require.NoError(t, err)
	h.Report(s0, AttemptZeroByte)
	s1, err := h.NextSlot() // the candidate: slot 1
	require.NoError(t, err)
	require.Equal(t, 1, s1.Index)
	h.Report(s1, AttemptDelivered)
	h.End()

	slots := e.LiveSlots()
	assert.EqualValues(t, 1, slots[0].Hits, "the owner's slot gains one hand-out")
	assert.EqualValues(t, 1, slots[1].Hits, "the candidate's slot gains one hand-out")
	assert.EqualValues(t, 1, e.Counters().Hits, "the hit still counts once globally")
}

// TestSlotHitsCountTheSameSlotRetryAsAHandOut pins the unit of the counter: a
// loopback-core failure hands the same slot out again, and that is one more
// hand-out of the slot.
func TestSlotHitsCountTheSameSlotRetryAsAHandOut(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)
	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s0, AttemptConnectFailed)
	s0Again, err := h.NextSlot() // the same slot is handed out again
	require.NoError(t, err)
	require.Equal(t, 0, s0Again.Index)
	h.Report(s0Again, AttemptDelivered)
	h.End()

	slots := e.LiveSlots()
	assert.EqualValues(t, 2, slots[0].Hits, "two hand-outs of the same slot")
	assert.EqualValues(t, 1, e.Counters().Hits, "and still one hit")
}

func TestClientHitReportIsOncePerSlot(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerIP)

	start(t, e, "X") // slot 0 (a)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s0.Index)

	before := e.counters.Retries.Load()
	h.Report(s0, AttemptZeroByte)
	afterFirst := e.counters.Retries.Load()
	require.Equal(t, before+1, afterFirst, "the first report counts")

	h.Report(s0, AttemptZeroByte) // a second report of the same slot

	assert.Equal(t, afterFirst, e.counters.Retries.Load(), "the second report of the same slot is ignored")

	clients := e.LiveClients()
	require.Len(t, clients, 1)
	assert.EqualValues(t, 1, clients[0].Failures, "the owner counts one failure, not two")
}

func TestPerIPFailoverRestoresUnusedCandidateSlots(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
	e.Update(sel("a", "b", "c", "d", "e", "f"), nil, live("a", "b", "c", "d", "e", "f"))
	require.Len(t, core.Calls(), 4) // 4 slots over a..d; e and f are unheld

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	out, err := e.RotateClient(context.Background(), "X", nil) // a -> c
	require.NoError(t, err)
	require.Equal(t, "c", out.Node)

	out, err = e.RotateClient(context.Background(), "X", nil) // c -> d (slot 3)
	require.NoError(t, err)
	require.Equal(t, "d", out.Node)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 3, s0.Index)

	h.Report(s0, AttemptZeroByte)

	s1, err := h.NextSlot() // candidate e re-pins slot 0
	require.NoError(t, err)
	require.Equal(t, 0, s1.Index)
	require.Equal(t, "e", s1.Tag)

	h.Report(s1, AttemptZeroByte)

	s2, err := h.NextSlot() // candidate f re-pins slot 2
	require.NoError(t, err)
	require.Equal(t, 2, s2.Index)
	require.Equal(t, "f", s2.Tag)

	h.Report(s2, AttemptDelivered)

	assert.Equal(t, []string{
		"rot_0->a", "rot_1->b", "rot_2->c", "rot_3->d",
		"rot_0->e", "rot_2->f", "rot_0->a",
	}, core.Calls(), "the delivery restores the unused re-pinned slot")

	slots := e.LiveSlots()
	assert.Equal(t, "X", slots[2].Owner)
	assert.Equal(t, "f", slots[2].Tag)
}

// TestPerIPFailoverRestoresWhenOwnerReleasedMidFlight pins the restore
// contract of a hit whose owner record is released while the hit runs
// (final review A F-3 / B M1): the promotion of the delivered candidate is
// refused (the owner is gone), the borrowed slots stay recorded, and End()
// pins every one of them back regardless of the delivery.
func TestPerIPFailoverRestoresWhenOwnerReleasedMidFlight(t *testing.T) {
	t.Run("takeover drops the owner mid-flight", func(t *testing.T) {
		core := &fakeCore{}
		e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
		e.Update(sel("a", "b", "c", "d", "e"), nil, live("a", "b", "c", "d", "e"))
		require.Len(t, core.Calls(), 4)

		start(t, e, "X") // slot 0 (a)
		start(t, e, "Y") // slot 1 (b)
		start(t, e, "Z") // slot 2 (c)

		h := e.StartClientHit(context.Background(), "X")
		s0, err := h.NextSlot()
		require.NoError(t, err)
		require.Equal(t, 0, s0.Index)
		h.Report(s0, AttemptZeroByte)

		s1, err := h.NextSlot() // candidate d through free slot 3, no borrow
		require.NoError(t, err)
		require.Equal(t, 3, s1.Index)
		require.Equal(t, "d", s1.Tag)
		h.Report(s1, AttemptZeroByte)

		s2, err := h.NextSlot() // candidate e re-pins the tried slot 3 (d -> e)
		require.NoError(t, err)
		require.Equal(t, 3, s2.Index)
		require.Equal(t, "e", s2.Tag)

		start(t, e, "W") // takeover at the slots-1 bound: X's record is dropped

		h.Report(s2, AttemptDelivered) // the last candidate delivers
		h.End()                        // the borrows must be restored here

		assert.Equal(t, []string{
			"rot_0->a", "rot_1->b", "rot_2->c", "rot_3->d",
			"rot_3->e", "rot_3->d",
		}, core.Calls(), "End() pins the borrowed slot back to the node it held")

		slots := e.LiveSlots()
		assert.Equal(t, "W", slots[0].Owner, "the newcomer took the released owner's slot")
		assert.Equal(t, "a", slots[0].Tag)
		assert.True(t, slots[3].Pinned, "the restore re-pinned the borrowed slot")
		assert.Equal(t, "d", slots[3].Tag)
		assert.Empty(t, slots[3].Owner, "the borrowed slot is a free spare on its old node again")
	})

	t.Run("idle release drops the owner mid-flight", func(t *testing.T) {
		core := &fakeCore{}
		clock := newFakeClock()
		e := testEngineMode(t, core, 4, ModePerIP, clock)
		e.Update(sel("a", "b", "c", "d", "e", "f"), nil, live("a", "b", "c", "d", "e", "f"))
		require.Len(t, core.Calls(), 4)

		start(t, e, "X") // slot 0 (a)
		start(t, e, "Y") // slot 1 (b)

		out, err := e.RotateClient(context.Background(), "X", nil) // a -> c
		require.NoError(t, err)
		require.Equal(t, "c", out.Node)
		out, err = e.RotateClient(context.Background(), "X", nil) // c -> d
		require.NoError(t, err)
		require.Equal(t, "d", out.Node)

		h := e.StartClientHit(context.Background(), "X")
		s0, err := h.NextSlot()
		require.NoError(t, err)
		require.Equal(t, 3, s0.Index)
		h.Report(s0, AttemptZeroByte)

		s1, err := h.NextSlot() // candidate e re-pins slot 0 (a -> e)
		require.NoError(t, err)
		require.Equal(t, 0, s1.Index)
		require.Equal(t, "e", s1.Tag)

		// The idle sweep releases the owner while the hit is in flight.
		clock.Advance(DefaultClientIdle)
		e.sweepIdleClients()
		require.Empty(t, e.LiveClients(), "the idle sweep released the owner")

		h.Report(s1, AttemptDelivered) // the last candidate delivers
		h.End()

		assert.Equal(t, []string{
			"rot_0->a", "rot_1->b", "rot_2->c", "rot_3->d",
			"rot_0->e", "rot_0->a",
		}, core.Calls(), "End() pins the borrowed slot back to the node it held")

		slots := e.LiveSlots()
		assert.True(t, slots[0].Pinned, "the restore re-pinned the borrowed slot")
		assert.Equal(t, "a", slots[0].Tag)
		assert.Empty(t, slots[0].Owner, "the borrowed slot is a free spare on its old node again")
	})
}

func TestPerIPCoreFailureKeepsExit(t *testing.T) {
	e, core, _ := modeSetup(t, ModePerIP)

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	h := e.StartClientHit(context.Background(), "X")
	before := len(core.Calls())

	s, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s.Index)

	h.Report(s, AttemptConnectFailed)
	s, err = h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s.Index, "a loopback-core failure retries the same slot")
	assert.Equal(t, "a", s.Tag)

	h.Report(s, AttemptConnectFailed)
	s, err = h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s.Index)

	h.Report(s, AttemptConnectFailed)
	_, err = h.NextSlot()
	require.ErrorIs(t, err, ErrPoolEmpty, "maxAttempts slots handed out")

	assert.Len(t, core.Calls(), before, "a core failure execs no override")

	e.mu.Lock()
	used := append([]string(nil), e.clients["X"].used...)
	e.mu.Unlock()
	assert.Empty(t, used, "a loopback-core failure is not evidence against the exit")
}

func TestPerIPIdleRelease(t *testing.T) {
	e, _, clock := modeSetup(t, ModePerIP)

	start(t, e, "X") // slot 0 (a)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go e.Run(ctx)

	clock.Advance(DefaultClientIdle)
	clock.Tick()

	require.Eventually(t, func() bool {
		return len(e.LiveClients()) == 0
	}, 2*time.Second, 5*time.Millisecond, "the idle client is released")

	slots := e.LiveSlots()
	require.NotEmpty(t, slots)
	assert.Empty(t, slots[0].Owner, "the released slot is free")
}

func TestClientTouchRefreshesActivity(t *testing.T) {
	e, _, clock := modeSetup(t, ModePerIP)

	h := hit(t, e, "X")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go e.Run(ctx)

	clock.Advance(DefaultClientIdle - time.Minute)
	h.Touch()
	clock.Advance(time.Minute)
	clock.Tick()

	// The touch at +29m keeps the client through the sweep at +30m.
	require.Never(t, func() bool {
		return len(e.LiveClients()) == 0
	}, 150*time.Millisecond, 10*time.Millisecond, "the touch keeps the client active")
}

func TestPerIPTakeoverOfLeastRecentlyActive(t *testing.T) {
	e, _, clock := modeSetup(t, ModePerIP)

	start(t, e, "X") // slot 0
	clock.Advance(time.Minute)
	start(t, e, "Y") // slot 1
	clock.Advance(time.Minute)
	start(t, e, "Z") // slot 2
	clock.Advance(time.Minute)

	start(t, e, "W") // takeover at the slots-1 bound: X is the oldest

	slots := e.LiveSlots()
	assert.Equal(t, "W", slots[0].Owner)
	assert.Equal(t, "a", slots[0].Tag)

	clients := e.LiveClients()
	require.Len(t, clients, 3)
	names := make([]string, 0, 3)
	for _, c := range clients {
		names = append(names, c.Client)
	}
	assert.Equal(t, []string{"W", "Y", "Z"}, names)
}

// TestPerIPRotateNewcomerAtBoundTakesOverLeastRecentlyActive pins the
// takeover of the rotate path (final review A F-2): a rotate request from a
// new address arriving at the slots-1 bound drops the least recently active
// client (call 23) and the newcomer is assigned by the normal rule over the
// slots that are then free.
func TestPerIPRotateNewcomerAtBoundTakesOverLeastRecentlyActive(t *testing.T) {
	e, core, clock := modeSetup(t, ModePerIP)

	start(t, e, "X") // slot 0 (a)
	clock.Advance(time.Minute)
	start(t, e, "Y") // slot 1 (b)
	clock.Advance(time.Minute)
	start(t, e, "Z") // slot 2 (c)
	clock.Advance(time.Minute)

	out, err := e.RotateClient(context.Background(), "W", nil) // newcomer at the bound
	require.NoError(t, err)
	assert.Equal(t, "a", out.Node, "the newcomer is assigned by the normal rule over the freed slots")
	assert.EqualValues(t, 1, out.Rotations)
	assert.False(t, out.Shared)

	slots := e.LiveSlots()
	assert.Equal(t, "W", slots[0].Owner, "the least recently active client's slot went to the newcomer")
	assert.Equal(t, "a", slots[0].Tag)

	clients := e.LiveClients()
	require.Len(t, clients, 3, "the bound is kept: the least recently active client is dropped")
	names := make([]string, 0, 3)
	for _, c := range clients {
		names = append(names, c.Client)
	}
	assert.Equal(t, []string{"W", "Y", "Z"}, names)

	assert.Len(t, core.Calls(), 4, "the assignment took the free slot already pinned to a: no override")
}

func TestPerIPReleasedClientHitFailsWithoutTouchingTheSlot(t *testing.T) {
	core := &fakeCore{}
	clock := newFakeClock()
	e := testEngineMode(t, core, 3, ModePerIP, clock)
	e.Update(sel("a", "b", "c"), nil, live("a", "b", "c"))

	hx := hit(t, e, "X") // slot 0 (a)
	sx := hx.records[0].slot

	clock.Advance(time.Minute)
	start(t, e, "Y") // slot 1 (b)
	clock.Advance(time.Minute)
	start(t, e, "W") // takeover at the slots-1 bound: X's record is dropped, W owns slot 0

	hx.Report(sx, AttemptZeroByte)
	_, err := hx.NextSlot()
	require.ErrorIs(t, err, ErrPoolEmpty, "the released client's hit fails on failover")

	slots := e.LiveSlots()
	assert.Equal(t, "W", slots[0].Owner)
	assert.Equal(t, "a", slots[0].Tag)
	assert.True(t, slots[0].Pinned, "the slot stays pinned for its new owner")
}

// gatedCore blocks OverrideBalancerTarget until the test releases it.
type gatedCore struct {
	core    CoreAPI
	entered chan struct{}
	gate    chan struct{}
}

func (c *gatedCore) OverrideBalancerTarget(ctx context.Context, balancer, target string) error {
	select {
	case c.entered <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	<-c.gate
	return c.core.OverrideBalancerTarget(ctx, balancer, target)
}

func (c *gatedCore) ListOutbounds(ctx context.Context) ([]string, error) {
	return c.core.ListOutbounds(ctx)
}

// gatedWaitBound is the fail-fast bound of the gated-core tests: a gate that
// never fires (a regression that stops the core call or the waiting hit)
// must produce a loud failure within seconds, not the package timeout.
const gatedWaitBound = 5 * time.Second

// gateEntered waits for the gated core's call to start, failing within
// gatedWaitBound when the gate never fires.
func gateEntered(t *testing.T, c *gatedCore) {
	t.Helper()
	select {
	case <-c.entered:
	case <-time.After(gatedWaitBound):
		t.Fatalf("the gated core call never started within %s", gatedWaitBound)
	}
}

// recvWithin receives one value from ch into dst, failing within bound when
// the producer never returns. The bound keeps every wait on a gated fake
// core loud: the failure names the missing result instead of hanging the
// package.
func recvWithin[T any](t *testing.T, ch <-chan T, bound time.Duration, dst *T, what string) {
	t.Helper()
	select {
	case value := <-ch:
		*dst = value
		return
	case <-time.After(bound):
	}
	t.Fatalf("%s did not return within %s", what, bound)
}

// waitGroupWithin waits for wg, failing within bound when a member goroutine
// never returns.
func waitGroupWithin(t *testing.T, wg *sync.WaitGroup, bound time.Duration, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return
	case <-time.After(bound):
	}
	t.Fatalf("%s did not finish within %s", what, bound)
}

func TestPerIPConcurrentFirstHitsAssignOnce(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
	e.Update(sel("a", "b", "c", "e"), nil, live("a", "b", "c", "e"))
	// A later wave adds d without moving the slot layout: slot 3 keeps e, so
	// d stays a candidate that no slot holds.
	e.Update(sel("a", "b", "c", "d", "e"), nil, live("a", "b", "c", "d", "e"))
	require.Len(t, core.Calls(), 4)

	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)

	out, err := e.RotateClient(context.Background(), "Y", nil) // b -> c on slot 2
	require.NoError(t, err)
	require.Equal(t, "c", out.Node)

	out, err = e.RotateClient(context.Background(), "X", nil) // a -> b on slot 1
	require.NoError(t, err)
	require.Equal(t, "b", out.Node)

	// Evict the free slot 0 (still holding a) so the next assignment needs a
	// pin: node a is not given out while evicted (call 32), so the newcomer
	// takes d on the evicted slot itself.
	e.mu.Lock()
	e.slots[0].pendingRepin = true
	e.slots[0].pinned = false
	e.mu.Unlock()

	gated := &gatedCore{core: core, entered: make(chan struct{}, 2), gate: make(chan struct{})}
	e.core = gated

	const concurrent = 2
	results := make([]*Slot, concurrent)
	errs := make([]error, concurrent)
	var wg sync.WaitGroup
	for i := range concurrent {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h := e.StartClientHit(context.Background(), "Z")
			s, err := h.NextSlot()
			results[i], errs[i] = s, err
		}(i)
	}
	gateEntered(t, gated)
	close(gated.gate)
	waitGroupWithin(t, &wg, gatedWaitBound, "the concurrent first hits")

	for i := range concurrent {
		require.NoError(t, errs[i])
		require.NotNil(t, results[i])
		assert.Equal(t, 0, results[i].Index, "both first hits get the pinned slot")
	}

	count := 0
	for _, c := range core.Calls() {
		if c == "rot_0->d" {
			count++
		}
	}
	assert.Equal(t, 1, count, "exactly one override pin for the concurrent assignment")

	zCount := 0
	for _, c := range e.LiveClients() {
		if c.Client == "Z" {
			zCount++
		}
	}
	assert.Equal(t, 1, zCount, "exactly one record for Z")
}

func TestClientHitWaitsForOwnerSlotPinInFlight(t *testing.T) {
	t.Run("the hit waits for the in-flight pin and takes the new exit", func(t *testing.T) {
		core := &fakeCore{}
		e := testEngineMode(t, core, 1, ModeCommon, newFakeClock())
		e.Update(sel("a", "b"), nil, live("a", "b"))
		require.Len(t, core.Calls(), 1)

		gated := &gatedCore{core: core, entered: make(chan struct{}, 1), gate: make(chan struct{})}
		e.core = gated

		type rotateResult struct {
			out RotateOutcome
			err error
		}
		rotCh := make(chan rotateResult, 1)
		go func() {
			out, err := e.RotateClient(context.Background(), "", nil)
			rotCh <- rotateResult{out, err}
		}()
		gateEntered(t, gated) // the rot_0->b pin is in flight: slot 0 is unpinned

		type hitResult struct {
			slot *Slot
			err  error
		}
		hitCh := make(chan hitResult, 1)
		go func() {
			h := e.StartClientHit(context.Background(), "")
			s, err := h.NextSlot()
			hitCh <- hitResult{s, err}
		}()

		select {
		case <-hitCh:
			t.Fatal("the hit returned while the owner's pin was in flight")
		case <-time.After(200 * time.Millisecond):
		}

		close(gated.gate)
		var rot rotateResult
		recvWithin(t, rotCh, gatedWaitBound, &rot, "the rotate call")
		require.NoError(t, rot.err)
		assert.Equal(t, "b", rot.out.Node)

		var hr hitResult
		recvWithin(t, hitCh, gatedWaitBound, &hr, "the waiting hit")
		require.NoError(t, hr.err)
		require.NotNil(t, hr.slot)
		assert.Equal(t, 0, hr.slot.Index)
		assert.Equal(t, "b", hr.slot.Tag, "the hit takes the owner's newly pinned slot")
	})

	t.Run("a failed in-flight pin makes the waiting hit fail with ErrNotReady", func(t *testing.T) {
		core := &fakeCore{fail: map[string]error{"rot_0->b": errors.New("core down")}}
		e := testEngineMode(t, core, 1, ModeCommon, newFakeClock())
		e.Update(sel("a", "b"), nil, live("a", "b"))

		gated := &gatedCore{core: core, entered: make(chan struct{}, 1), gate: make(chan struct{})}
		e.core = gated

		rotErr := make(chan error, 1)
		go func() {
			_, err := e.RotateClient(context.Background(), "", nil)
			rotErr <- err
		}()
		gateEntered(t, gated) // the rot_0->b pin is in flight: slot 0 is unpinned

		hitErr := make(chan error, 1)
		go func() {
			h := e.StartClientHit(context.Background(), "")
			_, err := h.NextSlot()
			hitErr <- err
		}()

		select {
		case err := <-hitErr:
			t.Fatalf("the hit returned while the owner's pin was in flight: %v", err)
		case <-time.After(200 * time.Millisecond):
		}

		close(gated.gate)
		var rotErrValue error
		var hitErrValue error
		recvWithin(t, rotErr, gatedWaitBound, &rotErrValue, "the rotate call")
		recvWithin(t, hitErr, gatedWaitBound, &hitErrValue, "the waiting hit")
		require.ErrorIs(t, rotErrValue, ErrNotReady)
		require.ErrorIs(t, hitErrValue, ErrNotReady)
	})
}

// TestMarkDeliveredNotClearedByRepinInFlight pins the move-lock discipline
// of markDelivered (final review B m1): the eviction marker a delivery sets
// must survive a worker re-pin that is in flight for the same slot, and a
// later tick must re-pin the slot to an unused node. The gated fake core
// holds the worker inside its core call while markDelivered is called, so
// the final state — not timing — discriminates the orderings.
func TestMarkDeliveredNotClearedByRepinInFlight(t *testing.T) {
	core := &fakeCore{fail: map[string]error{"rot_0->n1": errors.New("core down")}}
	clock := newFakeClock()
	e := testEngineMode(t, core, 2, ModePerHit, clock)
	e.Update(sel("n1", "n2", "n3"), nil, live("n1", "n2", "n3"))
	// The failed publication pin leaves slot 0 unpinned with needsRepin and
	// no eviction marker; n3 is the pool's unused node.
	e.mu.Lock()
	require.False(t, e.slots[0].pinned)
	require.True(t, e.slots[0].needsRepin)
	require.False(t, e.slots[0].pendingRepin)
	e.mu.Unlock()

	// The worker's re-pin of slot 0 must SUCCEED: only the success branch of
	// the worker's post-core section clears the eviction marker, so the
	// interleaving under test needs a completing re-pin.
	core.mu.Lock()
	delete(core.fail, "rot_0->n1")
	core.mu.Unlock()

	gated := &gatedCore{core: core, entered: make(chan struct{}, 1), gate: make(chan struct{})}
	e.core = gated

	waitDone := func(t *testing.T, done <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(gatedWaitBound):
			t.Fatalf("%s did not return within %s", what, gatedWaitBound)
		}
	}

	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		e.tryRepin(context.Background(), repinRequest{index: 0, key: "n1-key"})
	}()
	gateEntered(t, gated) // the worker has read the slot's state and is inside its core call

	mdDone := make(chan struct{})
	go func() {
		defer close(mdDone)
		e.markDelivered(0) // the public entry, as Hit.Report calls it
	}()

	// Give the call its chance to run while the worker is gated: without the
	// fix it applies inside the worker's core-call window and returns; with
	// the fix it waits for the move lock the worker holds and cannot finish.
	// The gate opens afterwards either way; every assertion below reads the
	// final state, not the timing of this window.
	select {
	case <-mdDone:
	case <-time.After(200 * time.Millisecond):
	}
	close(gated.gate) // the worker's core call returns
	waitDone(t, workerDone, "the worker's re-pin")
	waitDone(t, mdDone, "the markDelivered call")

	// The eviction marker must have survived the worker's completed re-pin.
	e.mu.Lock()
	st := e.slots[0]
	queued := len(e.repinCh)
	e.mu.Unlock()
	assert.False(t, st.pinned, "the delivery's marker unpins the slot again")
	assert.True(t, st.needsRepin, "the slot still carries the re-pin need")
	assert.True(t, st.pendingRepin, "the eviction marker survives the in-flight re-pin")
	assert.Equal(t, 1, queued, "the marker enqueued exactly one re-pin request")

	// A later tick re-pins the evicted slot to the unused node: the worker's
	// own re-pin set lastRepin, so the tick must fall outside the worker's
	// re-pin rate limit.
	clock.Advance(e.cfg.RepinInterval)
	e.tryRepinDue(context.Background())
	calls := core.Calls()
	require.NotEmpty(t, calls)
	assert.Equal(t, "rot_0->n3", calls[len(calls)-1], "the tick re-pins the slot to the unused node")
	e.mu.Lock()
	st = e.slots[0]
	e.mu.Unlock()
	assert.True(t, st.pinned)
	assert.False(t, st.pendingRepin)
	slots := e.LiveSlots()
	byIndex := map[int]LiveSlot{}
	for _, s := range slots {
		byIndex[s.Index] = s
	}
	assert.Equal(t, "n3", byIndex[0].Tag, "the slot is pinned to the unused node")
}

func TestPerIPEvictedNodeIsNotGivenOut(t *testing.T) {
	e, core, _ := modeSetup(t, ModePerIP)

	start(t, e, "X") // slot 0 (a)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s0.Index)

	h.Report(s0, AttemptZeroByte)
	s1, err := h.NextSlot() // candidate b on slot 1
	require.NoError(t, err)
	require.Equal(t, 1, s1.Index)
	h.Report(s1, AttemptDelivered)

	e.mu.Lock()
	require.True(t, e.slots[0].pendingRepin, "the dead exit's slot is evicted")
	e.mu.Unlock()

	start(t, e, "W") // newcomer

	slots := e.LiveSlots()
	assert.Equal(t, "W", slots[2].Owner)
	assert.Equal(t, "c", slots[2].Tag, "the newcomer gets c, never the evicted a")
	assert.Len(t, core.Calls(), 4)
}

// TestPerIPPromoteRefusesSlotTakenByAnotherClient pins the slot-ownership
// invariant (final review A F-1): the pickers treat a slot a hit has
// borrowed for a failover candidate as free, so another client can take it
// while the attempt runs; when the attempt then delivers, the promotion is
// refused — two client records must never own one slot.
func TestPerIPPromoteRefusesSlotTakenByAnotherClient(t *testing.T) {
	// assertOneOwnerPerSlot scans the engine's records: no slot index may
	// appear in more than one owner record, and the named slot must carry
	// exactly one record.
	assertOneOwnerPerSlot := func(t *testing.T, e *Engine, slot int) {
		t.Helper()
		e.mu.Lock()
		owners := make(map[int]int)
		if e.shared != nil && e.shared.slot >= 0 {
			owners[e.shared.slot]++
		}
		for _, o := range e.clients {
			if o.slot >= 0 {
				owners[o.slot]++
			}
		}
		e.mu.Unlock()
		for idx, count := range owners {
			assert.LessOrEqual(t, count, 1, "slot %d is owned by %d records", idx, count)
		}
		assert.Equal(t, 1, owners[slot], "exactly one record owns slot %d", slot)
	}

	t.Run("a first assignment takes the borrowed slot", func(t *testing.T) {
		core := &fakeCore{}
		e := testEngineMode(t, core, 4, ModePerIP, newFakeClock())
		e.Update(sel("a", "b", "c", "d", "e", "f"), nil, live("a", "b", "c", "d", "e", "f"))
		require.Len(t, core.Calls(), 4)

		start(t, e, "X") // slot 0 (a)
		start(t, e, "Y") // slot 1 (b)

		out, err := e.RotateClient(context.Background(), "X", nil) // a -> c
		require.NoError(t, err)
		require.Equal(t, "c", out.Node)
		out, err = e.RotateClient(context.Background(), "X", nil) // c -> d
		require.NoError(t, err)
		require.Equal(t, "d", out.Node)

		h := e.StartClientHit(context.Background(), "X")
		s0, err := h.NextSlot()
		require.NoError(t, err)
		require.Equal(t, 3, s0.Index)
		h.Report(s0, AttemptZeroByte)

		s1, err := h.NextSlot() // candidate e re-pins X's old slot 0 (a -> e)
		require.NoError(t, err)
		require.Equal(t, 0, s1.Index)
		require.Equal(t, "e", s1.Tag)

		start(t, e, "W") // W's first assignment takes the borrowed slot 0

		h.Report(s1, AttemptDelivered) // the hit delivers on the taken slot

		assertOneOwnerPerSlot(t, e, 0)
		slots := e.LiveSlots()
		assert.Equal(t, "W", slots[0].Owner, "the second client owns the taken slot")
		assert.Equal(t, "a", slots[0].Tag)
		assert.Equal(t, "X", slots[3].Owner, "the first client keeps its old slot")
		assert.Equal(t, "d", slots[3].Tag)
		assert.True(t, slots[3].Pinned, "the old slot is not evicted")

		sNext := start(t, e, "X")
		assert.Equal(t, 3, sNext.Index, "the first client's next hit uses its old exit")
		assert.Equal(t, "d", sNext.Tag)

		clients := e.LiveClients()
		require.Len(t, clients, 3)
		for _, c := range clients {
			if c.Client == "X" {
				assert.EqualValues(t, 2, c.Failures,
					"the refused promotion counts as a failure for its owner")
			}
		}

		h.End() // the owned slot's borrow was dropped: the restore adds no call
		assert.Equal(t, []string{
			"rot_0->a", "rot_1->b", "rot_2->c", "rot_3->d",
			"rot_0->e", "rot_0->a",
		}, core.Calls(), "the refusal pins nothing: the borrowed slot is owned now")
	})

	t.Run("a rotation takes the borrowed slot", func(t *testing.T) {
		core := &fakeCore{}
		e := testEngineMode(t, core, 3, ModePerIP, newFakeClock())
		e.Update(sel("a", "b"), nil, live("a", "b"))
		require.Len(t, core.Calls(), 2)

		start(t, e, "X") // slot 0 (a)
		start(t, e, "Y") // slot 1 (b)

		h := e.StartClientHit(context.Background(), "X")
		s0, err := h.NextSlot()
		require.NoError(t, err)
		require.Equal(t, 0, s0.Index)
		h.Report(s0, AttemptZeroByte)

		s1, err := h.NextSlot() // sharing candidate b borrows free slot 2
		require.NoError(t, err)
		require.Equal(t, 2, s1.Index)
		require.Equal(t, "b", s1.Tag)

		out, err := e.RotateClient(context.Background(), "Y", nil) // Y rotates onto slot 2
		require.NoError(t, err)
		require.True(t, out.Shared)

		h.Report(s1, AttemptDelivered) // the hit delivers on the taken slot

		assertOneOwnerPerSlot(t, e, 2)
		slots := e.LiveSlots()
		assert.Equal(t, "Y", slots[2].Owner, "the second client owns the taken slot")
		assert.Equal(t, "a", slots[2].Tag)
		assert.Equal(t, "X", slots[0].Owner, "the first client keeps its old slot")
		assert.Equal(t, "a", slots[0].Tag)
		assert.True(t, slots[0].Pinned, "the old slot is not evicted")

		sNext := start(t, e, "X")
		assert.Equal(t, 0, sNext.Index, "the first client's next hit uses its old exit")
		assert.Equal(t, "a", sNext.Tag)

		clients := e.LiveClients()
		require.Len(t, clients, 2)
		for _, c := range clients {
			if c.Client == "X" {
				assert.EqualValues(t, 2, c.Failures,
					"the refused promotion counts as a failure for its owner")
			}
		}

		h.End() // the owned slot's borrow was dropped: the restore adds no call
		assert.Equal(t, []string{
			"rot_0->a", "rot_1->b", "rot_2->b", "rot_2->a",
		}, core.Calls(), "the refusal pins nothing: the borrowed slot is owned now")
	})
}

func TestCommonOneSharedExit(t *testing.T) {
	e, _, _ := modeSetup(t, ModeCommon)

	start(t, e, "X")
	start(t, e, "Y")

	slots := e.LiveSlots()
	require.Len(t, slots, 4)
	assert.Equal(t, "shared", slots[0].Owner)
	assert.Equal(t, "a", slots[0].Tag)
	assert.Empty(t, slots[1].Owner)
	assert.Equal(t, "b", slots[1].Tag)
}

func TestCommonRotateChangesItForAll(t *testing.T) {
	e, _, _ := modeSetup(t, ModeCommon)

	start(t, e, "X")

	out, err := e.RotateClient(context.Background(), "X", nil)
	require.NoError(t, err)
	assert.Equal(t, ClientKey(""), out.Client, "the outcome carries no client in common mode")
	assert.Equal(t, "b", out.Node)
	assert.False(t, out.Shared)

	start(t, e, "Y") // also lands on the new shared exit

	slots := e.LiveSlots()
	assert.Equal(t, "shared", slots[1].Owner)
	assert.Equal(t, "b", slots[1].Tag)
}

func TestCommonRotateMovesToFreeSlot(t *testing.T) {
	e, core, _ := modeSetup(t, ModeCommon)

	start(t, e, "X") // slot 0 (a)

	out, err := e.RotateClient(context.Background(), "X", nil) // a -> b
	require.NoError(t, err)
	require.Equal(t, "b", out.Node)

	out, err = e.RotateClient(context.Background(), "X", nil) // b -> c
	require.NoError(t, err)
	require.Equal(t, "c", out.Node)

	assert.Len(t, core.Calls(), 4, "moves through free slots exec no override")
}

func TestCommonSingleSlotRepinsInPlace(t *testing.T) {
	core := &fakeCore{}
	e := testEngineMode(t, core, 1, ModeCommon, newFakeClock())
	e.Update(sel("a", "b"), nil, live("a", "b"))
	require.Len(t, core.Calls(), 1)

	start(t, e, "X") // slot 0 (a)

	out, err := e.RotateClient(context.Background(), "X", nil)
	require.NoError(t, err)
	assert.Equal(t, "b", out.Node)

	calls := core.Calls()
	require.Len(t, calls, 2)
	assert.Equal(t, "rot_0->b", calls[1])

	slots := e.LiveSlots()
	require.Len(t, slots, 1)
	assert.Equal(t, 0, slots[0].Index)
	assert.Equal(t, "b", slots[0].Tag)
	assert.Equal(t, "shared", slots[0].Owner)
}

func TestCommonDeadExitFailover(t *testing.T) {
	e, core, _ := modeSetup(t, ModeCommon)

	start(t, e, "X") // slot 0 (a)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 0, s0.Index)

	h.Report(s0, AttemptZeroByte)
	s1, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 1, s1.Index)
	assert.Equal(t, "b", s1.Tag)

	h.Report(s1, AttemptDelivered)

	slots := e.LiveSlots()
	assert.Equal(t, "shared", slots[1].Owner)
	assert.False(t, slots[0].Pinned)
	assert.Len(t, core.Calls(), 4)
}

func TestLiveSlotOwnerAndClientStatus(t *testing.T) {
	e, _, _ := modeSetupCleanCC(t)

	start(t, e, "X")
	start(t, e, "Y")

	keySel := pool.Selector{Service: "clean", Countries: []string{"DE", "NL"}}
	_, err := e.RotateClient(context.Background(), "Y", &keySel)
	require.NoError(t, err)

	clients := e.LiveClients()
	require.Len(t, clients, 2)
	assert.Equal(t, "X", clients[0].Client, "the client table is sorted")
	assert.Equal(t, "Y", clients[1].Client)
	assert.Equal(t, "all", clients[0].Pool)
	assert.Equal(t, "clean/DE,NL", clients[1].Pool)
	assert.Equal(t, "a", clients[0].Node)
	assert.Equal(t, "c", clients[1].Node)

	slots := e.LiveSlots()
	assert.Equal(t, "X", slots[0].Owner)
	assert.Equal(t, "Y", slots[2].Owner)
	assert.Empty(t, slots[1].Owner)
	assert.Empty(t, slots[3].Owner)

	// Common mode returns an empty client list.
	ec, _, _ := modeSetup(t, ModeCommon)
	start(t, ec, "X")
	assert.Empty(t, ec.LiveClients())
}
