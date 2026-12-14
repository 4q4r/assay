//go:build !linux && !windows

package testutil

import (
	"context"
	"net"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resetLowPortState gives a band test a fresh allocator and leaves one behind:
// the cursor is process-wide, so a test must neither inherit a previous order
// nor leak its own.
func resetLowPortState(t *testing.T) {
	t.Helper()
	reset := func() {
		lowPortState.Lock()
		defer lowPortState.Unlock()
		lowPortState.next = 0
		lowPortState.recent = [8]int{}
		lowPortState.filled = 0
	}
	reset()
	t.Cleanup(reset)
}

// bindCandidate binds one documented candidate through a ListenConfig, which
// keeps the occupying listeners of the failure scenarios on the same rule as
// production code.
func bindCandidate(port int) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(context.Background(), "tcp", bandAddress(port))
}

// bandAddress is the loopback address of one documented candidate.
func bandAddress(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func TestLowPortCandidatesCoverTheDocumentedBand(t *testing.T) {
	require.Len(t, lowPortCandidates, RefusedBandHigh-RefusedBandLow+1,
		"the candidate list must cover exactly the documented band")
	for index, port := range lowPortCandidates {
		assert.Equalf(t, RefusedBandLow+index, port, "candidate %d is out of order", index)
	}
}

func TestLowPortAllocatorRetainsTheLastEight(t *testing.T) {
	var alloc lowPortAllocator
	const base = 40000
	for port := base; port < base+12; port++ {
		alloc.remember(port)
	}

	assert.Equal(t, 8, alloc.filled, "the ring keeps exactly the last eight deliveries")
	for port := base; port < base+4; port++ {
		assert.Falsef(t, alloc.recentlyDelivered(port), "port %d fell out of the ring", port)
	}
	for port := base + 4; port < base+12; port++ {
		assert.Truef(t, alloc.recentlyDelivered(port), "port %d is still in the ring", port)
	}
}

// TestAcquireRefusedEndpointNineConsecutiveDrawsAreDistinct pins the guarantee
// the journal keys rest on: a call sequence of nine — longer than the three-in-
// one-test worst case — yields nine distinct endpoints inside the band.
func TestAcquireRefusedEndpointNineConsecutiveDrawsAreDistinct(t *testing.T) {
	resetLowPortState(t)
	seen := make(map[int]bool, 9)
	for draw := range 9 {
		port, exclusive, release, err := AcquireRefusedEndpoint()
		require.NoErrorf(t, err, "draw %d: %v", draw, err)
		assert.Falsef(t, exclusive, "draw %d: the closed-band arm holds nothing", draw)
		assert.Nilf(t, release, "draw %d: the closed-band arm releases nothing", draw)
		assert.GreaterOrEqualf(t, port, RefusedBandLow, "draw %d: port %d is outside the documented band", draw, port)
		assert.LessOrEqualf(t, port, RefusedBandHigh, "draw %d: port %d is outside the documented band", draw, port)
		assert.Falsef(t, seen[port], "draw %d repeated port %d; consecutive deliveries must stay distinct", draw, port)
		refused, reason := DialRefused("127.0.0.1", port)
		assert.Truef(t, refused, "draw %d: port %d did not refuse a connect (reason %q)", draw, port, reason)
		seen[port] = true
	}
}

// TestAcquireRefusedEndpointSkipsAListeningCandidate pins the per-call gate: a
// candidate something else answered on is skipped, never handed out.
func TestAcquireRefusedEndpointSkipsAListeningCandidate(t *testing.T) {
	resetLowPortState(t)
	captured := lowPortCandidates[0]
	ln, err := bindCandidate(captured)
	if err != nil {
		t.Skipf("band port %d is already occupied here (%v); the capture scenario needs it free", captured, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	port, _, _, err := AcquireRefusedEndpoint()
	require.NoError(t, err)
	assert.NotEqualf(t, captured, port, "a candidate that answers a connect must be skipped")
	assert.GreaterOrEqual(t, port, RefusedBandLow)
	assert.LessOrEqual(t, port, RefusedBandHigh)
}

// TestAcquireRefusedEndpointErrorsWhenTheBandIsExhausted pins the loud failure:
// with every candidate occupied acquisition returns an error instead of a
// captured endpoint, and it returns rather than hanging.
func TestAcquireRefusedEndpointErrorsWhenTheBandIsExhausted(t *testing.T) {
	resetLowPortState(t)
	listeners := make([]net.Listener, 0, len(lowPortCandidates))
	t.Cleanup(func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	})
	for _, port := range lowPortCandidates {
		ln, err := bindCandidate(port)
		if err != nil {
			t.Skipf("band port %d cannot be bound here (%v); the exhaustion scenario needs the whole band", port, err)
		}
		listeners = append(listeners, ln)
	}

	type acquisition struct {
		port int
		err  error
	}
	done := make(chan acquisition, 1)
	go func() {
		port, _, _, err := AcquireRefusedEndpoint()
		done <- acquisition{port: port, err: err}
	}()

	select {
	case result := <-done:
		require.Error(t, result.err, "a fully occupied band must fail loudly")
		assert.Zerof(t, result.port, "no port may be handed out")
		assert.Contains(t, result.err.Error(),
			"no refused port among 32 documented candidates (20000-20031)")
	case <-time.After(10 * time.Second):
		t.Fatal("acquisition hung on a fully occupied band instead of failing loudly")
	}
}

// TestAcquireRefusedEndpointRecoversTheOneFreePort pins the recovery end of the
// loud failure: freeing exactly one candidate makes the next acquisition return
// it. The scenario is deterministic only where the band lies outside the OS
// ephemeral range; on FreeBSD a :0 bind can be handed a candidate.
func TestAcquireRefusedEndpointRecoversTheOneFreePort(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skipf("the documented band lies outside the ephemeral range only on darwin; on %s a :0 bind "+
			"can be handed a candidate, so the single-free-port scenario is not deterministic", runtime.GOOS)
	}
	resetLowPortState(t)
	const free = 7
	listeners := make([]net.Listener, 0, len(lowPortCandidates)-1)
	t.Cleanup(func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	})
	for index, port := range lowPortCandidates {
		if index == free {
			continue
		}
		ln, err := bindCandidate(port)
		if err != nil {
			t.Skipf("band port %d cannot be bound here (%v); the recovery scenario needs the other 31", port, err)
		}
		listeners = append(listeners, ln)
	}

	port, _, _, err := AcquireRefusedEndpoint()
	require.NoError(t, err, "the one closed candidate must still be allocatable")
	assert.Equalf(t, lowPortCandidates[free], port,
		"with 31 candidates occupied, acquisition must return the one that still refuses")
}
