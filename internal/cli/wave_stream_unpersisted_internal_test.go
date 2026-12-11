//go:build unix

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"assay/internal/stream"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeUnpersistedMarker plants the crash-safe marker the streaming session
// leaves when it changed the core without persisting live.json.
func writeUnpersistedMarker(t *testing.T, livePath string) {
	t.Helper()
	path := stream.UnpersistedMarkerPath(livePath)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte("test marker\n"), 0o600))
	require.True(t, stream.CoreUnpersisted(livePath))
}

// TestStreamingUnpersistedMarkerForcesReconcile is the F6 regression: a
// byte-identical candidate normally takes the EnsureRunning no-op, but when
// the marker says a streaming cycle changed the core without persisting, the
// activation stage must take the full path and restart the core on the
// authoritative live.json. The no-op returns as soon as the marker is gone.
func TestStreamingUnpersistedMarkerForcesReconcile(t *testing.T) {
	f := newOwnFixture(t)
	f.writeOwnLive(t, "gen-same")
	f.writeOwnCandidate(t, "gen-same")
	mgr := f.ownManager(t)
	t.Cleanup(func() { _ = mgr.Stop(); mgr.Release() })
	require.NoError(t, mgr.EnsureRunning(context.Background()))
	pidBefore := readCorePID(f.p.dataDir)
	require.NotZero(t, pidBefore)

	// Baseline: the byte-identical pair is the ordinary no-op.
	require.NoError(t, runActivateStageWithManager(f.cmd, f.cfg, mgr))
	require.Contains(t, f.out.String(), "no changes — the live core config already matches")
	require.Equal(t, pidBefore, readCorePID(f.p.dataDir))

	writeUnpersistedMarker(t, ownLivePath(f.p))

	outBefore := f.out.String()
	require.NoError(t, runActivateStageWithManager(f.cmd, f.cfg, mgr))
	delta := strings.TrimPrefix(f.out.String(), outBefore)
	assert.NotContains(t, delta, "no changes — the live core config already matches",
		"the marker must defeat the byte-equal no-op")
	assert.Contains(t, delta, "reconciled the core after a streaming cycle")
	assert.False(t, stream.CoreUnpersisted(ownLivePath(f.p)), "the marker is removed after the reconcile")
	pidAfter := readCorePID(f.p.dataDir)
	assert.NotEqual(t, pidBefore, pidAfter, "the forced full path restarted the core")
	assert.True(t, mgr.Alive())

	matches, err := filepath.Glob(filepath.Join(f.p.backupDir, "config.json.bak-*"))
	require.NoError(t, err)
	assert.Len(t, matches, 1, "the forced full path took its backup")

	// The reconcile consumed the marker: the next byte-identical wave is a
	// clean no-op again.
	outBefore = f.out.String()
	require.NoError(t, runActivateStageWithManager(f.cmd, f.cfg, mgr))
	delta = strings.TrimPrefix(f.out.String(), outBefore)
	assert.Contains(t, delta, "no changes — the live core config already matches")
	assert.Equal(t, pidAfter, readCorePID(f.p.dataDir))
	matches, err = filepath.Glob(filepath.Join(f.p.backupDir, "config.json.bak-*"))
	require.NoError(t, err)
	assert.Len(t, matches, 1, "the no-op re-run creates no second backup")
}

// TestStreamingUnpersistedMarkerMissingCandidateReconciles covers the
// candidate-missing activation shape: with no render artifact there is
// nothing to replace, but the marker still demands a core reconcile on the
// last-good live config.
func TestStreamingUnpersistedMarkerMissingCandidateReconciles(t *testing.T) {
	f := newOwnFixture(t)
	f.writeOwnLive(t, "gen-last-good")
	mgr := f.ownManager(t)
	t.Cleanup(func() { _ = mgr.Stop(); mgr.Release() })
	require.NoError(t, mgr.EnsureRunning(context.Background()))
	pidBefore := readCorePID(f.p.dataDir)
	require.NotZero(t, pidBefore)

	writeUnpersistedMarker(t, ownLivePath(f.p))

	require.NoError(t, runActivateStageWithManager(f.cmd, f.cfg, mgr))
	assert.Contains(t, f.out.String(),
		"the core was reconciled on the last-good live config after a streaming cycle")
	assert.False(t, stream.CoreUnpersisted(ownLivePath(f.p)))
	assert.NotEqual(t, pidBefore, readCorePID(f.p.dataDir), "the last-good config was restarted")
	assert.True(t, mgr.Alive())
}
