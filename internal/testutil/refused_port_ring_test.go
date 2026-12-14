//go:build !linux && !windows

package testutil

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAcquireRefusedEndpointRespectsTheRingAtWrap pins the allocator's USE of
// the ring, not just the ring methods: the last eight deliveries fill the
// window and every other candidate is held by a listener, so the scan can only
// reach recently delivered ports. The real allocator fails loudly; a scan that
// ignores the window hands one of them out, which is why the mutant that
// disables recentlyDelivered is caught here and not by the direct ring test.
func TestAcquireRefusedEndpointRespectsTheRingAtWrap(t *testing.T) {
	resetLowPortState(t)
	const window = 8
	lowPortState.Lock()
	for _, port := range lowPortCandidates[:window] {
		lowPortState.remember(port)
	}
	lowPortState.Unlock()

	for _, port := range lowPortCandidates[window:] {
		ln, err := bindCandidate(port)
		if err != nil {
			t.Skipf("band port %d cannot be bound here (%v); the wrap scenario needs the other 24", port, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
	}

	port, _, release, err := AcquireRefusedEndpoint()
	if release != nil {
		t.Cleanup(release)
	}
	require.Errorf(t, err, "a scan that can only reach recently delivered ports must fail loudly, got port %d", port)
	assert.Zerof(t, port, "no port may be handed out")
	assert.Contains(t, err.Error(),
		"no refused port among 32 documented candidates (20000-20031)")
}
