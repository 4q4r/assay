package checker

// Port reservation ledger (owner ruling 2026-11-30, item 3: ports are
// allocated for the real batch size). Pinned here: a reservation is exact
// (distinct ports, never one held by another process), owned until the
// instance releases it, waited for when the in-process holders can free
// enough, refused at once when nothing can, and bounded. One real-boot
// test drives the multi-inbound batch path with the fake core.

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A sub-range of the suite's own disjoint test band for PRIVATE allocators
// (the suite's global instancePorts scans from the bottom of 28500-28799
// and releases before the next sequential test; these tests are sequential
// and release everything they take).
const (
	ledgerTestMin = 28720
	ledgerTestMax = 28735
)

func ledgerAllocator(hi int) *portAllocator { return newPortAllocator(ledgerTestMin, hi) }

// holdForeign binds the given ports from this test process — for the
// allocator they are "another process's" ports.
func holdForeign(t *testing.T, ports ...int) {
	t.Helper()
	for _, p := range ports {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		require.NoError(t, err, "fixture: port %d must be bindable before the test takes it", p)
		t.Cleanup(func() { _ = ln.Close() })
	}
}

func TestPortLedgerTakesDistinctPortsAndReleases(t *testing.T) {
	ctx := context.Background()
	a := ledgerAllocator(ledgerTestMax)
	assert.Equal(t, ledgerTestMax-ledgerTestMin+1, a.size())

	first, waited, err := a.reserve(ctx, 3)
	require.NoError(t, err)
	second, _, err := a.reserve(ctx, 3)
	require.NoError(t, err)
	assert.Zero(t, waited, "a satisfiable request never waits")
	assert.NotEmpty(t, first)
	for _, p := range second {
		assert.NotContains(t, first, p, "a reserved port is never handed out twice")
	}
	assert.Equal(t, 6, a.held())

	a.release(first)
	assert.Equal(t, 3, a.held())
	a.release(second)
	assert.Equal(t, 0, a.held(), "every reservation is given back")

	all, _, err := a.reserve(ctx, a.size())
	require.NoError(t, err, "the whole band is available again after the releases")
	assert.Len(t, all, a.size())
}

// TestPortLedgerNeverHandsOutAForeignPort: a port bound by another process
// is skipped, never handed out, and counts as not free.
func TestPortLedgerNeverHandsOutAForeignPort(t *testing.T) {
	holdForeign(t, ledgerTestMin, ledgerTestMin+3, ledgerTestMin+7)
	a := ledgerAllocator(ledgerTestMax)
	ports, _, err := a.reserve(context.Background(), a.size()-3)
	require.NoError(t, err)
	assert.NotContains(t, ports, ledgerTestMin)
	assert.NotContains(t, ports, ledgerTestMin+3)
	assert.NotContains(t, ports, ledgerTestMin+7)
	a.release(ports) // give the taken ports back: 13 of the 16 ports are free again

	// More than those 13 can never be satisfied: the missing three are
	// foreign-held and nobody in this process holds a port to release.
	_, _, err = a.reserve(context.Background(), a.size()-2)
	require.ErrorIs(t, err, ErrPortBandExhausted)
	assert.Contains(t, err.Error(), "held by other processes")
}

// TestPortLedgerWaitsForInProcessRelease: a request the band cannot satisfy
// right now WAITS while the holders are live temp instances of this
// process, and succeeds when they release.
func TestPortLedgerWaitsForInProcessRelease(t *testing.T) {
	a := ledgerAllocator(ledgerTestMin + 2) // three ports
	held, _, err := a.reserve(context.Background(), 3)
	require.NoError(t, err)
	t.Cleanup(func() { a.release(held) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	var got []int
	var waited time.Duration
	go func() {
		defer close(done)
		got, waited, err = a.reserve(ctx, 3)
	}()
	// The counter increments only after a shortage has entered the wait path.
	assert.Eventually(t, func() bool { return a.snapshot().Waits == 1 }, 5*time.Second, time.Millisecond)
	select {
	case <-done:
		t.Error("waiter returned before the held reservation was released")
	default:
	}
	// The waiter measures its release-to-wake latency with time.Since. On a
	// coarse monotonic clock (Windows: one ~15.6 ms system tick) releasing at
	// once can be observed as zero elapsed time and flake the Positive
	// assertion below. Holding longer than the worst-case tick makes the
	// measured wait provably positive whenever the wait path actually ran.
	time.Sleep(50 * time.Millisecond)
	a.release(held)
	<-done
	require.NoError(t, err)
	t.Cleanup(func() { a.release(got) })
	assert.Len(t, got, 3)
	assert.Positive(t, waited, "the request waited for the release")
	stats := a.snapshot()
	assert.Equal(t, 1, stats.Waits)
	assert.Equal(t, waited, stats.Longest)
}

// TestPortLedgerFailsFastWhenWaitingCannotHelp: with nobody in this
// process holding a port, a shortage is permanent and reported at once.
func TestPortLedgerFailsFastWhenWaitingCannotHelp(t *testing.T) {
	holdForeign(t, ledgerTestMin, ledgerTestMin+1)
	a := ledgerAllocator(ledgerTestMin + 2) // three ports, two foreign-held

	start := time.Now()
	_, _, err := a.reserve(context.Background(), 3)
	require.ErrorIs(t, err, ErrPortBandExhausted)
	assert.Less(t, time.Since(start), time.Second, "no wait: nothing in this process can free a port")
	assert.Contains(t, err.Error(), "held by other processes")
	assert.Zero(t, a.snapshot().Waits, "a permanent shortage is not a wait")
}

func TestPortLedgerFailsFastWhenRequestExceedsBand(t *testing.T) {
	a := ledgerAllocator(ledgerTestMin + 2)
	_, _, err := a.reserve(context.Background(), 4)
	require.ErrorIs(t, err, ErrPortBandExhausted)
	assert.Contains(t, err.Error(), "has 3", "the message names the band size against the request")
	assert.Contains(t, err.Error(), "[probe].batch_size", "and the remedy")
}

// TestPortLedgerWaitBoundExpires: a holder that never releases (a leak)
// turns into a loud, bounded error instead of a hung worker.
func TestPortLedgerWaitBoundExpires(t *testing.T) {
	prev := portWaitBound
	portWaitBound = 80 * time.Millisecond
	t.Cleanup(func() { portWaitBound = prev })

	a := ledgerAllocator(ledgerTestMin + 2)
	held, _, err := a.reserve(context.Background(), 3)
	require.NoError(t, err)
	t.Cleanup(func() { a.release(held) })

	start := time.Now()
	_, _, err = a.reserve(context.Background(), 3)
	require.ErrorIs(t, err, ErrPortBandExhausted)
	assert.GreaterOrEqual(t, time.Since(start), 80*time.Millisecond, "it waited for the bound first")
	assert.Contains(t, err.Error(), "gave up after", "the message says the wait was bounded")
	assert.Contains(t, err.Error(), "leak")
}

func TestPortLedgerContextCancelWhileWaiting(t *testing.T) {
	a := ledgerAllocator(ledgerTestMin + 2)
	held, _, err := a.reserve(context.Background(), 3)
	require.NoError(t, err)
	t.Cleanup(func() { a.release(held) })

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _, err = a.reserve(ctx, 3)
	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the caller's cancellation is reported as such")
	assert.NotErrorIs(t, err, ErrPortBandExhausted, "not misreported as a band exhaustion")
}

// TestPortLedgerStressNoDoubleReservation (run under -race): many
// concurrent reservations over a small band, every taken port claimed in a
// shared ownership map — a double reservation fails the test — and nothing
// is left held at the end.
func TestPortLedgerStressNoDoubleReservation(t *testing.T) {
	const workers, rounds = 24, 25
	a := ledgerAllocator(ledgerTestMax) // 16 ports

	var mu sync.Mutex
	owner := map[int]int{}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := range workers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := range rounds {
				n := 1 + (w+r)%4
				ports, _, err := a.reserve(ctx, n)
				if err != nil {
					errs <- fmt.Errorf("worker %d round %d: %w", w, r, err)
					return
				}
				mu.Lock()
				for _, p := range ports {
					if prev, taken := owner[p]; taken {
						errs <- fmt.Errorf("port %d reserved twice (worker %d and worker %d)", p, prev, w)
					}
					owner[p] = w
				}
				mu.Unlock()
				time.Sleep(time.Duration((w*7+r*13)%3) * time.Millisecond)
				mu.Lock()
				for _, p := range ports {
					delete(owner, p)
				}
				mu.Unlock()
				a.release(ports)
			}
		}(w)
	}
	go func() {
		wg.Wait()
		close(errs)
	}()
	for err := range errs {
		t.Error(err)
	}
	assert.Equal(t, 0, a.held(), "no port leaks after every reservation is released")
	assert.Empty(t, owner, "the ownership map is empty at the end")
	assert.Positive(t, a.snapshot().Waits, "the small band forced waits, all of which resolved")
}

// TestBatchInstanceReservesOnePortPerOutboundAndReleasesOnClose drives the
// real multi-inbound boot path with the fake core: a batch of N outbounds
// holds exactly N band ports while it lives and none after Close; two live
// batches never share a port.
func TestBatchInstanceReservesOnePortPerOutboundAndReleasesOnClose(t *testing.T) {
	bin := fakeBin(t, checkFakeModeServeAll)
	workDir := t.TempDir()
	before := ReservedInstancePorts()

	mk := func(n int) []map[string]any {
		obs := make([]map[string]any, n)
		for i := range obs {
			obs[i] = freedomOutbound()
		}
		return obs
	}
	ctx := context.Background()
	first, err := StartTempXrayBatch(ctx, bin, workDir, mk(4))
	require.NoError(t, err)
	t.Cleanup(func() { _ = first.Close() })
	assert.Equal(t, before+4, ReservedInstancePorts(), "one reserved port per outbound while the batch lives")
	second, err := StartTempXrayBatch(ctx, bin, workDir, mk(3))
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	assert.Equal(t, before+7, ReservedInstancePorts())
	for _, p := range second.Addrs() {
		assert.NotContains(t, first.Addrs(), p, "two live batches never share a port")
	}
	// Every inbound really listens (the fake core bound them all).
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	for _, addr := range append(first.Addrs(), second.Addrs()...) {
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		require.NoError(t, err, "inbound %s accepts", addr)
		_ = conn.Close()
	}

	require.NoError(t, first.Close())
	assert.Equal(t, before+3, ReservedInstancePorts(), "Close releases the batch's ports")
	require.NoError(t, second.Close())
	assert.Equal(t, before, ReservedInstancePorts(), "and nothing stays held")

	// The released ports are reservable again at once.
	third, err := StartTempXrayBatch(ctx, bin, workDir, mk(5))
	require.NoError(t, err)
	t.Cleanup(func() { _ = third.Close() })
	require.NoError(t, third.Close())
	assert.Equal(t, before, ReservedInstancePorts())
}

// TestBatchInstanceBootFailureReleasesReservation: a child that dies during
// startup (bind collision in the fake) leaves no reservation behind.
func TestBatchInstanceBootFailureReleasesReservation(t *testing.T) {
	bin := fakeBin(t, checkFakeModeExit)
	workDir := t.TempDir()
	before := ReservedInstancePorts()
	_, err := StartTempXrayBatch(context.Background(), bin, workDir, []map[string]any{freedomOutbound(), freedomOutbound()})
	require.Error(t, err)
	assert.Equal(t, before, ReservedInstancePorts(), "a failed boot gives its ports back")
	entries, err := os.ReadDir(workDir)
	require.NoError(t, err)
	assert.Empty(t, entries, "and leaves no temp config dir")
}

func TestReadinessFailureDoesNotReleaseReplacementReservation(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
	}{
		{name: "single", n: 1},
		{name: "batch", n: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, SetPortBand(ledgerTestMin, ledgerTestMin+tc.n-1))
			t.Cleanup(func() { _ = SetPortBand(testPortBandMin, testPortBandMax) })
			bin := fakeBin(t, checkFakeModeExit)
			remove := removeInstanceDir
			t.Cleanup(func() { removeInstanceDir = remove })
			var replacement []int
			var replacementErr error
			removeInstanceDir = func(dir string) error {
				// Close released the failed child's ports. Reserve them before
				// cleanup returns to the factory and its outer defer runs.
				replacement, _, replacementErr = instancePorts.reserve(t.Context(), tc.n)
				return remove(dir)
			}
			t.Cleanup(func() { instancePorts.release(replacement) })
			var err error
			if tc.n == 1 {
				_, err = StartTempXray(t.Context(), bin, t.TempDir(), freedomOutbound())
			} else {
				_, err = StartTempXrayBatch(t.Context(), bin, t.TempDir(), []map[string]any{
					freedomOutbound(), freedomOutbound(),
				})
			}
			require.Error(t, err)
			require.NoError(t, replacementErr)
			require.Len(t, replacement, tc.n, "replacement was taken inside failed-readiness Close")
			assert.Equal(t, tc.n, ReservedInstancePorts(), "factory return preserves the replacement's ownership")
			third := instancePorts.take(tc.n)
			t.Cleanup(func() { instancePorts.release(third.ports) })
			assert.Empty(t, third.ports, "unreleased replacement ports must never be handed out again")
			assert.True(t, third.shortage)
		})
	}
}

// TestExhaustedBandErrorNamesTheBand: a band whose every port is held by
// another process refuses at once with the ErrPortBandExhausted sentinel
// naming the band — the loud, named failure the engine classes as no-port.
func TestExhaustedBandErrorNamesTheBand(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, SetPortBand(port, port))
	t.Cleanup(func() { _ = SetPortBand(testPortBandMin, testPortBandMax) })

	start := time.Now()
	_, _, err = instancePorts.reserve(context.Background(), 1)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrPortBandExhausted)
	assert.Less(t, time.Since(start), time.Second, "no wait: no in-process holder can free the port")
	assert.Contains(t, err.Error(), fmt.Sprintf("[%d,%d]", port, port), "the exhaustion error names the band")
}
