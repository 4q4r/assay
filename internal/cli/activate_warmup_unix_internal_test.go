//go:build unix

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"assay/internal/core"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestActivateStageWithStopInterruptsWarmupAndKeepsCoreAlive exercises the
// full runActivateStageWithStop path with a real Manager and fake core binary:
// a candidate with an observatory block triggers an 80s warm-up window, closing
// stop interrupts the wait promptly with zero D8 strikes, and the spawned core
// stays alive (preserving C4: only explicit Stop kills the core).
func TestActivateStageWithStopInterruptsWarmupAndKeepsCoreAlive(t *testing.T) {
	f := newOwnFixture(t)
	f.writeOwnLive(t, "gen-0")

	candBytes := []byte(fmt.Sprintf(
		`{"marker":"gen-warmup","observatory":{"subjectSelector":["pool-"],"probeInterval":"1m0s","enableConcurrency":true},"inbounds":[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"socks"}]}`,
		f.cfg.Core.SocksPort,
	))
	require.NoError(t, os.MkdirAll(filepath.Dir(ownCandidatePath(f.p)), 0o750))
	require.NoError(t, os.WriteFile(ownCandidatePath(f.p), candBytes, 0o600))

	mgr := f.ownManager(t)
	t.Cleanup(func() { _ = mgr.Stop(); mgr.Release() })
	require.NoError(t, mgr.EnsureRunning(context.Background()))

	stop := make(chan struct{})
	stopClosed := make(chan time.Time, 1)
	go func() {
		// Wait deterministically until the stage has finished Restart and
		// actually entered the 80s warm-up wait before firing stop.
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(f.log.String(), "core: health warm-up waiting") {
				stopClosed <- time.Now()
				close(stop)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		stopClosed <- time.Now()
		close(stop)
	}()

	err := runActivateStageWithStop(f.cmd, f.cfg, mgr, stop)
	closedAt := <-stopClosed
	afterStop := time.Since(closedAt)

	require.NoError(t, err)
	assert.Less(t, afterStop, 2*time.Second, "stop must interrupt the 80s warm-up wait promptly")
	assert.True(t, mgr.Alive(), "C4: canceling the warm-up wait must not kill the spawned core")

	h, herr := core.ReadHealthState(f.p.dataDir)
	require.NoError(t, herr)
	require.NotNil(t, h)
	assert.Equal(t, 0, h.Strikes, "an interrupted warm-up wait must record zero D8 strikes")
	assert.Contains(t, f.log.String(), "core: health warm-up waiting")
	assert.Contains(t, f.log.String(), "core: health warm-up interrupted")
	assert.Contains(t, f.out.String(), "interrupted by stop signal")
}
