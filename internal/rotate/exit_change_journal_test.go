package rotate

// Journal tests for the exit changes of the client modes and the re-pins of
// the engine: one line per failover, per re-pin and per slot a publication
// re-binds, and the exit a successful /rotate granted. None of them carries
// the /rotate target, the key or a credential (design of record, modes
// design §4.7 and §4.8).

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"assay/internal/pool"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// journalAfter returns the part of the journal written after baseline.
func journalAfter(t *testing.T, logs *safeLog, baseline string) string {
	t.Helper()
	journal := logs.String()
	require.True(t, strings.HasPrefix(journal, baseline), "the journal lost its baseline:\n%s", journal)
	return journal[len(baseline):]
}

// journalEngine builds an engine of the given mode whose journal is logs.
func journalEngine(t *testing.T, mode Mode, core CoreAPI, clock Clock, logs *safeLog, slots int) *Engine {
	t.Helper()
	e, err := New(EngineConfig{
		Slots:            slots,
		Mode:             mode,
		BalancerPrefix:   "rot_",
		Selector:         pool.Selector{Service: pool.ServiceAll},
		SecretFile:       t.TempDir() + "/slot-secret",
		FirstByteTimeout: 5 * time.Second,
		RepinInterval:    10 * time.Second,
	}, EngineDeps{Core: core, Clock: clock, LogOut: logs})
	require.NoError(t, err)
	return e
}

// runRepinWorker runs the engine's re-pin worker (Engine.Run) until the test
// ends.
func runRepinWorker(t *testing.T, e *Engine) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("the re-pin worker did not stop")
		}
	})
}

// requireNoSlotCredentials asserts that the journal carries no slot
// credential: no account name and no password of any slot.
func requireNoSlotCredentials(t *testing.T, journal string, e *Engine) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, def := range e.defs {
		assert.NotContains(t, journal, def.user, "a slot account name is never logged")
		assert.NotContains(t, journal, def.pass, "a slot password is never logged")
	}
}

// TestFailoverWritesItsExitChangeToTheJournal pins the journal line of the
// move a hit makes without /rotate: the client's exit died and the first
// candidate that delivered became its exit.
func TestFailoverWritesItsExitChangeToTheJournal(t *testing.T) {
	logs := &safeLog{}
	core := &fakeCore{}
	e := journalEngine(t, ModePerIP, core, newFakeClock(), logs, 4)
	e.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))
	baseline := logs.String()
	fu := newFailoverUpstream(map[int]bool{0: true}, nil)
	h := newClientHarnessEngineWithLogs(t, e, core, fu.dial, "127.0.0.1", nil, logs)

	conn, br := h.dial(t, 2)
	payload := connectForFirstFlight(t, conn, br)
	assert.Contains(t, string(payload), "200 OK", "the candidate delivered through the tunnel")
	assert.Equal(t, []string{"rot-0", "rot-1"}, fu.Users())

	requireEventLines(t, journalAfter(t, logs, baseline),
		"event=rotation_failover client=127.0.0.2 from_slot=0 from_node=a to_slot=1 to_node=b attempts=2")
	requireNoSlotCredentials(t, logs.String(), e)
}

// TestFailoverJournalNamesTheSharedExitInCommonMode pins the owner label of
// the failover line in common mode, where every client uses one exit: the
// status output's "shared".
func TestFailoverJournalNamesTheSharedExitInCommonMode(t *testing.T) {
	logs := &safeLog{}
	e := journalEngine(t, ModeCommon, &fakeCore{}, newFakeClock(), logs, 4)
	e.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))
	baseline := logs.String()

	h := e.StartClientHit(context.Background(), "192.0.2.7")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s0, AttemptZeroByte)
	s1, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s1, AttemptDelivered)
	h.End()

	requireEventLines(t, journalAfter(t, logs, baseline),
		"event=rotation_failover client=shared from_slot=0 from_node=a to_slot=1 to_node=b attempts=2")
}

// TestRefusedPromotionWritesNoFailoverLine pins that the failover line
// reports a move only: when the delivered slot was taken by another client
// meanwhile, the promotion is refused, the owner keeps its exit and the
// journal stays as it was.
func TestRefusedPromotionWritesNoFailoverLine(t *testing.T) {
	logs := &safeLog{}
	core := &fakeCore{}
	e := journalEngine(t, ModePerIP, core, newFakeClock(), logs, 3)
	e.Update(sel("a", "b"), nil, live("a", "b"))
	start(t, e, "X") // slot 0 (a)
	start(t, e, "Y") // slot 1 (b)
	baseline := logs.String()

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	h.Report(s0, AttemptZeroByte)
	s1, err := h.NextSlot() // the sharing candidate b borrows the free slot 2
	require.NoError(t, err)
	_, err = e.RotateClient(context.Background(), "Y", nil) // Y rotates onto slot 2 meanwhile
	require.NoError(t, err)
	h.Report(s1, AttemptDelivered) // the promotion is refused: the slot is Y's
	h.End()

	slots := e.LiveSlots()
	assert.Equal(t, "X", slots[0].Owner)
	assert.Equal(t, "a", slots[0].Tag, "X keeps its exit")
	requireEventLines(t, journalAfter(t, logs, baseline))
}

// TestRepinWritesItsReasonToTheJournal pins the journal line of the re-pin
// worker: one line per successful re-pin, naming why the slot was re-pinned.
func TestRepinWritesItsReasonToTheJournal(t *testing.T) {
	const failover = "event=rotation_failover client=X from_slot=0 from_node=a to_slot=1 to_node=b attempts=2"

	t.Run("dead exit", func(t *testing.T) {
		logs := &safeLog{}
		core := &fakeCore{}
		e := journalEngine(t, ModePerIP, core, newFakeClock(), logs, 4)
		e.Update(sel("a", "b", "c", "d", "e"), nil, live("a", "b", "c", "d", "e"))
		baseline := logs.String()

		// X's exit a closes before its first byte; the candidate b delivers.
		h := e.StartClientHit(context.Background(), "X")
		s0, err := h.NextSlot()
		require.NoError(t, err)
		h.Report(s0, AttemptZeroByte)
		s1, err := h.NextSlot()
		require.NoError(t, err)
		require.Equal(t, "b", s1.Tag)
		h.Report(s1, AttemptDelivered)
		h.End()
		requireEventLines(t, journalAfter(t, logs, baseline), failover)

		// The worker gives the evicted slot the first node no slot uses.
		runRepinWorker(t, e)
		requireJournalLine(t, logs, "event=rotation_repinned slot=0 node=e reason=dead-exit")
		requireEventLines(t, journalAfter(t, logs, baseline), failover,
			"event=rotation_repinned slot=0 node=e reason=dead-exit")
	})

	t.Run("selection wave", func(t *testing.T) {
		logs := &safeLog{}
		core := &fakeCore{}
		clock := newFakeClock()
		e := journalEngine(t, ModePerIP, core, clock, logs, 4)
		e.Update(sel("a", "b", "c", "d", "e"), nil, live("a", "b", "c", "d", "e"))
		h := e.StartClientHit(context.Background(), "X")
		s, err := h.NextSlot() // X owns slot 0 on a
		require.NoError(t, err)
		h.Report(s, AttemptDelivered)
		h.End()
		runRepinWorker(t, e)
		baseline := logs.String()

		// The wave drops node a: X's slot is evicted with no hit and no
		// /rotate, and nothing is written until the worker re-pins it.
		e.Update(sel("b", "c", "d", "e"), nil, live("b", "c", "d", "e"))
		requireEventLines(t, journalAfter(t, logs, baseline))
		clock.Tick()
		requireJournalLine(t, logs, "event=rotation_repinned slot=0 node=e reason=selection")
		requireEventLines(t, journalAfter(t, logs, baseline),
			"event=rotation_repinned slot=0 node=e reason=selection")
		clients := e.LiveClients()
		require.Len(t, clients, 1)
		assert.Equal(t, "e", clients[0].Node, "X's exit changed with the re-pin")
		assert.Zero(t, clients[0].Rotations)
	})

	t.Run("re-apply", func(t *testing.T) {
		logs := &safeLog{}
		core := &fakeCore{fail: map[string]error{"rot_2->c": errors.New("core down")}}
		clock := newFakeClock()
		e := journalEngine(t, ModePerIP, core, clock, logs, 4)
		e.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))

		// The publication applied three pins and failed one: the failed pin
		// writes its failure line and no re-pin line.
		requireEventLines(t, logs.String(),
			"event=rotation_pin_failed slot=2 tag=c err=core down",
			"event=rotation_repinned slot=0 node=a reason=selection",
			"event=rotation_repinned slot=1 node=b reason=selection",
			"event=rotation_repinned slot=3 node=d reason=selection")
		baseline := logs.String()

		core.mu.Lock()
		delete(core.fail, "rot_2->c")
		core.mu.Unlock()
		runRepinWorker(t, e)
		clock.Tick() // the worker's timer: the slot keeps its node and is re-applied
		requireJournalLine(t, logs, "event=rotation_repinned slot=2 node=c reason=reapply")
		requireEventLines(t, journalAfter(t, logs, baseline),
			"event=rotation_repinned slot=2 node=c reason=reapply")
	})
}

// TestDeadExitEvictionClearsTheWaveMarker pins the bookkeeping behind the
// re-pin reason: a dead exit that evicts a slot resets the wave marker the
// slot may still carry from an eviction it outlived, so its re-pin is never
// blamed on a wave.
func TestDeadExitEvictionClearsTheWaveMarker(t *testing.T) {
	e, _, _ := modeSetup(t, ModePerHit)
	e.mu.Lock()
	e.slots[0].evictedByWave = true // left by an earlier eviction the slot outlived
	e.mu.Unlock()

	e.markDelivered(0)

	e.mu.Lock()
	defer e.mu.Unlock()
	assert.True(t, e.slots[0].pendingRepin, "the slot is evicted")
	assert.False(t, e.slots[0].evictedByWave, "a dead exit evicted the slot: no wave did")
}

// TestPublishWritesARepinnedLineForAChangedSlot pins the journal line of a
// publication: one line per slot whose node changed and whose pin the
// publication applied. A slot that keeps its node writes nothing.
func TestPublishWritesARepinnedLineForAChangedSlot(t *testing.T) {
	logs := &safeLog{}
	e := journalEngine(t, ModePerIP, &fakeCore{}, newFakeClock(), logs, 2)
	e.Update(sel("n1", "n2"), nil, live("n1", "n2"))
	requireEventLines(t, logs.String(),
		"event=rotation_repinned slot=0 node=n1 reason=selection",
		"event=rotation_repinned slot=1 node=n2 reason=selection")

	baseline := logs.String()
	e.Update(sel("n2", "n3"), nil, live("n2", "n3")) // n1 leaves: slot 0 takes n3, slot 1 keeps n2
	requireEventLines(t, journalAfter(t, logs, baseline),
		"event=rotation_repinned slot=0 node=n3 reason=selection")
}

// TestRotateSuccessLogLineNamesTheExit pins the journal line of a successful
// /rotate: the mode and the outcome it always carried, plus the client, the
// slot and the node it granted.
func TestRotateSuccessLogLineNamesTheExit(t *testing.T) {
	const endpointKey = "secret-1"
	h := newEndpointHarness(t, endpointOptions{keys: []RotateKey{{Key: endpointKey}}})

	conn, br := dialFrom(t, h.addr)
	sendGet(t, conn, "/rotate?key="+endpointKey, h.addr)
	_, status, _ := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	// The session keeps the connection after a 200 (design §4.7): the second
	// rotate of the same client moves its exit.
	sendGet(t, conn, "/rotate?key="+endpointKey, h.addr)
	_, status2, _ := readResponse(t, br)
	require.Equal(t, http.StatusOK, status2)

	requireJournalLine(t, h.logs,
		"event=rotation_rotate mode=per-ip outcome=rotated client=127.0.0.2 slot=1 node=pool-nl-01")
	requireEventLines(t, h.logs.String(),
		"event=rotation_rotate mode=per-ip outcome=rotated client=127.0.0.2 slot=0 node=pool-de-01",
		"event=rotation_rotate mode=per-ip outcome=rotated client=127.0.0.2 slot=1 node=pool-nl-01")
	assert.NotContains(t, h.logs.String(), endpointKey, "the key never reaches the journal")
	assert.NotContains(t, h.logs.String(), "/rotate", "the request target never reaches the journal")

	common := newEndpointHarness(t, endpointOptions{mode: ModeCommon})
	conn2, br2 := dialFrom(t, common.addr)
	sendGet(t, conn2, "/rotate", common.addr)
	_, status3, _ := readResponse(t, br2)
	require.Equal(t, http.StatusOK, status3)

	requireJournalLine(t, common.logs,
		"event=rotation_rotate mode=common outcome=rotated client=shared slot=1 node=pool-nl-01")
	requireEventLines(t, common.logs.String(),
		"event=rotation_rotate mode=common outcome=rotated client=shared slot=1 node=pool-nl-01")
}

// TestAssignedWritesTheLineOfAFirstExitPinnedOnTheRequestPath pins the journal
// line of a first exit the request path had to pin a slot for: a new client's
// exit sits on no free slot, so its assignment pins one. A first exit taken
// from a slot that already held the node is no pin and writes nothing.
func TestAssignedWritesTheLineOfAFirstExitPinnedOnTheRequestPath(t *testing.T) {
	logs := &safeLog{}
	core := &fakeCore{}
	e := journalEngine(t, ModePerIP, core, newFakeClock(), logs, 4)
	e.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))
	start(t, e, "Y") // slot 0 (a): the slot already held the node
	require.NotContains(t, logs.String(), "event=rotation_assigned",
		"a first exit that needed no pin writes no assigned line")

	// A wave adds e with the best RTT: every slot keeps its node, and e is a
	// spare that no slot holds.
	e.Update(sel("e", "a", "b", "c", "d"), nil, live("e", "a", "b", "c", "d"))
	baseline := logs.String()
	calls := len(core.Calls())

	// X's order reaches e first: the free slot 1 is pinned to e for X.
	s := start(t, e, "X")
	require.Equal(t, 1, s.Index)
	require.Equal(t, "e", s.Tag)
	assert.Equal(t, []string{"rot_1->e"}, core.Calls()[calls:], "the first exit needed a pin")
	requireEventLines(t, journalAfter(t, logs, baseline), "event=rotation_assigned client=X slot=1 node=e")
}

// TestRotateFirstExitWritesNoAssignedLine pins the boundary of the assigned
// line: a /rotate that grants a requester its first exit through a pin is one
// action with one line, its own, which already names the client, the slot and
// the node.
func TestRotateFirstExitWritesNoAssignedLine(t *testing.T) {
	logs := &safeLog{}
	core := &fakeCore{}
	e := journalEngine(t, ModePerIP, core, newFakeClock(), logs, 4)
	e.Update(sel("a", "b", "c", "d"), nil, live("a", "b", "c", "d"))
	start(t, e, "127.0.0.2") // slot 0 (a)
	// A wave adds e with the best RTT: e is a spare that no slot holds.
	e.Update(sel("e", "a", "b", "c", "d"), nil, live("e", "a", "b", "c", "d"))
	server := newClientHarnessEngineWithLogs(t, e, core, (&fakeUpstream{tcp: true}).dial, "127.0.0.1", nil, logs)
	baseline := logs.String()
	calls := len(core.Calls())

	// A new address asks /rotate. Its first exit is e, a node no slot holds,
	// so the rotation pins the free slot 1.
	conn, br := server.dial(t, 3)
	sendGet(t, conn, "/rotate", server.addr)
	_, status, _ := readResponse(t, br)
	require.Equal(t, http.StatusOK, status)
	requireJournalLine(t, logs, "outcome=rotated")
	assert.Equal(t, []string{"rot_1->e"}, core.Calls()[calls:], "the first exit needed a pin")
	requireEventLines(t, journalAfter(t, logs, baseline),
		"event=rotation_rotate mode=per-ip outcome=rotated client=127.0.0.3 slot=1 node=e")
}

// borrowTwoCandidates runs X's hit on slot 3 (d): the candidates e and f
// re-pin the free slots 0 and 2, f delivers, and slot 0 is pinned back to a.
// The caller built the engine with four slots over a..f and takes the journal
// baseline before the call.
func borrowTwoCandidates(t *testing.T, e *Engine) {
	t.Helper()
	start(t, e, "X")                                         // slot 0 (a)
	start(t, e, "Y")                                         // slot 1 (b)
	_, err := e.RotateClient(context.Background(), "X", nil) // a -> c
	require.NoError(t, err)
	_, err = e.RotateClient(context.Background(), "X", nil) // c -> d (slot 3)
	require.NoError(t, err)

	h := e.StartClientHit(context.Background(), "X")
	s0, err := h.NextSlot()
	require.NoError(t, err)
	require.Equal(t, 3, s0.Index)
	h.Report(s0, AttemptZeroByte) // d dies
	s1, err := h.NextSlot()       // the candidate e re-pins slot 0
	require.NoError(t, err)
	require.Equal(t, 0, s1.Index)
	h.Report(s1, AttemptZeroByte) // e dies too
	s2, err := h.NextSlot()       // the candidate f re-pins slot 2
	require.NoError(t, err)
	require.Equal(t, 2, s2.Index)
	h.Report(s2, AttemptDelivered) // f delivers: X moves to slot 2, slot 0 is pinned back to a
	h.End()
}

// TestRestoredSlotWritesTheRestoreLine pins the journal line of the restore
// after a failover: a slot the hit re-pinned for a candidate that did not
// become the exit is pinned back to the node it held before.
func TestRestoredSlotWritesTheRestoreLine(t *testing.T) {
	logs := &safeLog{}
	core := &fakeCore{}
	e := journalEngine(t, ModePerIP, core, newFakeClock(), logs, 4)
	e.Update(sel("a", "b", "c", "d", "e", "f"), nil, live("a", "b", "c", "d", "e", "f"))
	baseline := logs.String()

	borrowTwoCandidates(t, e)

	requireEventLines(t, journalAfter(t, logs, baseline),
		"event=rotation_failover client=X from_slot=3 from_node=d to_slot=2 to_node=f attempts=3",
		"event=rotation_repinned slot=0 node=a reason=restore")
}

// TestRestoredSlotWhosePinTheCoreRefusedWritesNoRestoreLine pins the other
// outcome of a restore: when the core refuses the pin back, the journal keeps
// the pin-failure line, and no re-pin line claims a pin that did not happen.
func TestRestoredSlotWhosePinTheCoreRefusedWritesNoRestoreLine(t *testing.T) {
	logs := &safeLog{}
	core := &fakeCore{}
	e := journalEngine(t, ModePerIP, core, newFakeClock(), logs, 4)
	e.Update(sel("a", "b", "c", "d", "e", "f"), nil, live("a", "b", "c", "d", "e", "f"))
	// Only the pin back (rot_0->a) is refused: the two borrows succeed.
	core.mu.Lock()
	core.fail = map[string]error{"rot_0->a": errors.New("core down")}
	core.mu.Unlock()
	baseline := logs.String()

	borrowTwoCandidates(t, e)

	requireEventLines(t, journalAfter(t, logs, baseline),
		"event=rotation_failover client=X from_slot=3 from_node=d to_slot=2 to_node=f attempts=3",
		"event=rotation_pin_sync_failed slot=0 tag=a err=core down")
	assert.False(t, e.LiveSlots()[0].Pinned, "the slot holds no pin until the worker converges it")
}
