package quic

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Leak instrumentation note: the runtime exposes no gauge for live timers, so
// an unstopped *time.Timer cannot be observed directly from a test. The
// strongest instruments available are (a) the goroutine-join assertion in
// TestFlowWatcherIdleExpiryRealClock, which fails if the watcher or its pumps
// outlive run(), and (b) TestFlowWatcherActivityAllocations, which turns a
// timer per loop iteration — the failure mode this file guards — into a
// measurable allocation cost per activity event.

// watcherHarness drives one flowRunner.watch call without the pumps: touch()
// is the same call the datagram readers make, so one driven event is one
// relayed datagram worth of activity.
type watcherHarness struct {
	runner *flowRunner
}

// newWatcherHarness builds a runner with the supplied idle timeout and max
// age. maxAge <= 0 leaves the max-age channel nil, as in production.
func newWatcherHarness(idle, maxAge time.Duration) *watcherHarness {
	return &watcherHarness{runner: newFlowRunner(flowRunnerConfig{
		Flow:        newFakeFlow(0),
		Client:      newFakeDatagramIO(),
		Relay:       newFakeRelay(),
		MaxPayload:  1200,
		IdleTimeout: idle,
		MaxAge:      maxAge,
		Stats:       &serverCounters{},
	})}
}

// watch drives one watch that consumes events activity tokens and is then
// ended by cancelling its context.
func (h *watcherHarness) watch(events int) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reasons := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.runner.watch(ctx, reasons)
	}()

	for range events {
		h.awaitLatchFree()
		h.runner.touch()
	}
	h.awaitLatchFree()
	cancel()
	<-done
}

// awaitLatchFree blocks until the watcher consumed the previous activity
// token, so the next touch is never coalesced into the same loop iteration:
// every token costs the watcher exactly one iteration.
func (h *watcherHarness) awaitLatchFree() {
	for len(h.runner.activity) != 0 {
		runtime.Gosched()
	}
}

// TestFlowWatcherIdleDeadlineFollowsActivity pins the idle contract: every
// forwarded datagram restarts the idle deadline, so a flow that keeps moving
// outlives its timeout, and expiry is measured from the last datagram rather
// than from the flow start. The fake clock keeps it deterministic.
func TestFlowWatcherIdleDeadlineFollowsActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		flow := newFakeFlow(0)
		client := newFakeDatagramIO()
		relay := newFakeRelay()
		runner := newFlowRunner(flowRunnerConfig{
			Flow:        flow,
			Client:      client,
			Relay:       relay,
			MaxPayload:  1200,
			IdleTimeout: 30 * time.Second,
			Stats:       &serverCounters{},
		})
		result := make(chan string, 1)
		go func() { result <- runner.run(context.Background()) }()

		// Three datagrams 20 s apart: 60 s of traffic against a 30 s idle
		// timeout. Without the per-datagram extension the flow is already gone
		// after the second gap.
		for sent := range 3 {
			time.Sleep(20 * time.Second)
			client.received <- datagramWire(fmt.Sprintf("ping-%d", sent))
			synctest.Wait()
			select {
			case reason := <-result:
				t.Fatalf("flow closed after %d datagrams: %s", sent+1, reason)
			default:
			}
		}

		// The last datagram was forwarded at T, so the flow must survive until
		// T+30 s even though it has been alive for 60 s.
		time.Sleep(20 * time.Second)
		synctest.Wait()
		select {
		case reason := <-result:
			t.Fatalf("flow closed 20 s after the last datagram: %s", reason)
		default:
		}
		time.Sleep(11 * time.Second)
		synctest.Wait()

		var reason string
		select {
		case reason = <-result:
		default:
			t.Fatal("flow still open 31 s after the last datagram")
		}
		assert.Equal(t, closeReasonIdle, reason)
		flow.Close(reason)
		assert.Equal(t, "idle", flow.CloseReason())
		assert.Equal(t, int32(1), flow.closes.Load(), "the slot release is signalled exactly once")
		assert.True(t, client.isClosed())
		assert.True(t, relay.isClosed())
	})
}

// TestFlowWatcherMaxAgeStaysAbsolute pins the other half: max age is measured
// from the flow start and is never extended by activity, so a busy flow is
// still cut at the session cap instead of living forever.
func TestFlowWatcherMaxAgeStaysAbsolute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		flow := newFakeFlow(0)
		client := newFakeDatagramIO()
		relay := newFakeRelay()
		runner := newFlowRunner(flowRunnerConfig{
			Flow:        flow,
			Client:      client,
			Relay:       relay,
			MaxPayload:  1200,
			IdleTimeout: 30 * time.Second,
			MaxAge:      45 * time.Second,
			Stats:       &serverCounters{},
		})
		result := make(chan string, 1)
		go func() { result <- runner.run(context.Background()) }()

		// Datagrams every 20 s keep idle from expiring; max age must not move.
		for sent := range 2 {
			time.Sleep(20 * time.Second)
			client.received <- datagramWire(fmt.Sprintf("ping-%d", sent))
			synctest.Wait()
			select {
			case reason := <-result:
				t.Fatalf("flow closed after %d datagrams, idle is fresh: %s", sent+1, reason)
			default:
			}
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()

		var reason string
		select {
		case reason = <-result:
		default:
			t.Fatal("flow open past the absolute max age")
		}
		assert.Equal(t, closeReasonMaxAge, reason)
		flow.Close(reason)
		assert.Equal(t, "max_session_age", flow.CloseReason())
	})
}

// TestFlowWatcherIdleExpiryRealClock repeats the idle contract on the real
// clock path, away from the fake-timer branches, with bounded margins: a flow
// that keeps moving across more than one idle timeout stays open, then expires
// once, shortly after the last datagram. It also fails if the watcher outlives
// run().
func TestFlowWatcherIdleExpiryRealClock(t *testing.T) {
	const (
		idle = 120 * time.Millisecond
		gap  = 40 * time.Millisecond
	)
	baseline := runtime.NumGoroutine()

	flow := newFakeFlow(0)
	client := newFakeDatagramIO()
	relay := newFakeRelay()
	runner := newFlowRunner(flowRunnerConfig{
		Flow:        flow,
		Client:      client,
		Relay:       relay,
		MaxPayload:  1200,
		IdleTimeout: idle,
		Stats:       &serverCounters{},
	})
	result := make(chan string, 1)
	go func() { result <- runner.run(context.Background()) }()

	// Four datagrams 40 ms apart = 160 ms of traffic against a 120 ms idle
	// timeout, so a deadline anchored at the flow start fires mid-drive.
	for sent := range 4 {
		time.Sleep(gap)
		client.received <- datagramWire(fmt.Sprintf("ping-%d", sent))
		select {
		case reason := <-result:
			t.Fatalf("flow closed after datagram %d: %s", sent+1, reason)
		default:
		}
	}
	lastActivity := time.Now()

	// It must not expire immediately after the last datagram: the deadline is
	// measured from that datagram, not from the flow start.
	select {
	case reason := <-result:
		t.Fatalf("flow closed %s after the last datagram, idle timeout is %s: %s",
			time.Since(lastActivity), idle, reason)
	case <-time.After(idle / 2):
	}

	var reason string
	select {
	case reason = <-result:
	case <-time.After(2 * time.Second):
		t.Fatal("flow never expired after the last datagram")
	}
	elapsed := time.Since(lastActivity)
	assert.Equal(t, closeReasonIdle, reason)
	assert.Less(t, elapsed, 2*time.Second, "expiry must not be deferred past the bounded window")
	flow.Close(reason)
	assert.Equal(t, int32(1), flow.closes.Load(), "the slot release is signalled exactly once")
	assert.Equal(t, "idle", flow.CloseReason())
	assert.True(t, client.isClosed())
	assert.True(t, relay.isClosed())

	// run() joins its pumps and watch() stops its timers on every return path.
	// The poll stays in the test goroutine: testify runs Eventually conditions
	// in a fresh goroutine, which would count itself against the baseline.
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if runtime.NumGoroutine() <= baseline {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), baseline, "the runner leaked a goroutine")
}

// TestFlowWatcherActivityAllocations pins the §14.1 hot path: activity must
// not cost an allocation per event. A timer created per loop iteration costs
// several allocations per relayed datagram; a reused timer costs none, so the
// marginal cost of extra events must stay near zero.
func TestFlowWatcherActivityAllocations(t *testing.T) {
	const extraEvents = 32
	harness := newWatcherHarness(time.Hour, 0)

	single := testing.AllocsPerRun(20, func() { harness.watch(1) })
	many := testing.AllocsPerRun(20, func() { harness.watch(1 + extraEvents) })
	delta := many - single
	require.Less(t, delta, 8.0,
		"%d extra activity events cost %.1f allocations, want no per-event timer", extraEvents, delta)
}
