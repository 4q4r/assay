//go:build !linux && !windows

package testutil

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAcquireRefusedEndpointAdvancesTheCursor pins the scan cursor at the field.
// Delivery order cannot pin it: the scan is a full cycle that skips the ring, so
// on a clean band any starting position yields the same first non-recent
// refusing candidate, and a two-draw order assertion passes on a frozen cursor.
// The cursor's job is narrower — it stops the next acquisition from re-walking
// the candidates the previous one skipped — so the invariant is asserted where
// it lives: a delivery leaves the cursor on the successor of the delivered
// candidate.
func TestAcquireRefusedEndpointAdvancesTheCursor(t *testing.T) {
	resetLowPortState(t)
	first, _, release, err := AcquireRefusedEndpoint()
	require.NoError(t, err)
	if release != nil {
		t.Cleanup(release)
	}
	require.Equal(t, lowPortCandidates[0], first,
		"a fresh allocator starts at the first documented candidate")

	lowPortState.Lock()
	next := lowPortState.next
	lowPortState.Unlock()
	assert.Equal(t, 1, next,
		"a delivery must leave the cursor on the successor so the next scan does not re-walk the skipped candidates")
}
