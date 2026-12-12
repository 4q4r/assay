package rotate

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"assay/internal/config"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func stateFilePath(t *testing.T) (string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "rotate")
	return dir, filepath.Join(dir, stateFileName)
}

// TestStateFileRoundTrip pins the documented §6.5.6 shape, the 0600/0700
// posture and that the temp file is renamed away.
func TestStateFileRoundTrip(t *testing.T) {
	clock := newFakeClock()
	dir, path := stateFilePath(t)
	savedAt := clock.Now()
	disk := stateDisk{
		Version: stateFileVersion,
		Nodes: []stateNode{{
			Key: "key-a", DueAt: savedAt.Add(time.Minute), Policy: "short",
		}},
		Gates: []stateGate{{
			Scope: "pool", Gate: "provider-a", DueAt: savedAt.Add(2 * time.Minute),
		}},
	}
	file := newStateFile(path, clock, func(time.Time) stateDisk { return disk })
	require.NoError(t, file.Flush(savedAt))

	loaded, err := Load(path)
	require.NoError(t, err)
	assert.Equal(t, stateFileVersion, loaded.Version)
	require.Len(t, loaded.Nodes, 1)
	assert.Equal(t, "key-a", loaded.Nodes[0].Key)
	assert.Equal(t, "short", loaded.Nodes[0].Policy)
	assert.True(t, loaded.Nodes[0].DueAt.Equal(savedAt.Add(time.Minute)))
	require.Len(t, loaded.Gates, 1)
	assert.Equal(t, "pool", loaded.Gates[0].Scope)
	assert.Equal(t, "provider-a", loaded.Gates[0].Gate)
	assert.True(t, loaded.Gates[0].DueAt.Equal(savedAt.Add(2*time.Minute)))

	info, err := os.Stat(path)
	require.NoError(t, err)
	dirInfo, err := os.Stat(dir)
	require.NoError(t, err)
	// R60: Windows has no Unix permission bits — Go reports 0666/0777
	// regardless of the mode passed to OpenFile/MkdirAll/Chmod — so the
	// 0600/0700 posture is only assertable on non-Windows hosts. Everything
	// else in this test runs on every platform.
	if runtime.GOOS != "windows" {
		assert.Equal(t, fs.FileMode(stateFileMode), info.Mode().Perm(), "the state file is 0600")
		assert.Equal(t, fs.FileMode(stateDirMode), dirInfo.Mode().Perm())
	}

	leftovers, err := filepath.Glob(filepath.Join(dir, stateTempPattern))
	require.NoError(t, err)
	assert.Empty(t, leftovers, "the temp file was renamed away")

	missing, err := Load(filepath.Join(dir, "absent.json"))
	require.NoError(t, err, "a missing file is an empty state")
	assert.Equal(t, stateFileVersion, missing.Version)
	assert.Empty(t, missing.Nodes)
}

// TestStateFileAtomicWrite pins temp+rename: a failed write leaves the
// previous file intact and no partial file behind. POSIX makes the directory
// read-only; Windows makes the destination file read-only, which fails the
// replacing rename with access denied — the same failure condition (R61).
func TestStateFileAtomicWrite(t *testing.T) {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	clock := newFakeClock()
	dir, path := stateFilePath(t)
	current := stateDisk{Version: stateFileVersion}
	file := newStateFile(path, clock, func(time.Time) stateDisk { return current })
	require.NoError(t, file.Flush(clock.Now()))

	current.Nodes = []stateNode{{Key: "key-a", DueAt: clock.Now().Add(time.Minute), Policy: "short"}}
	require.NoError(t, file.Flush(clock.Now()))

	if runtime.GOOS == "windows" {
		// Windows ignores directory permission bits for write access (a
		// read-only directory stays writable), so block the rename through a
		// read-only destination file instead and restore the mode afterwards.
		require.NoError(t, os.Chmod(path, 0o444))
		t.Cleanup(func() { _ = os.Chmod(path, stateFileMode) })
	} else {
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	}
	require.Error(t, file.Flush(clock.Now()), "an unwritable destination fails the atomic write")

	loaded, err := Load(path)
	require.NoError(t, err)
	require.Len(t, loaded.Nodes, 1)
	assert.Equal(t, "key-a", loaded.Nodes[0].Key, "the previous file survived the failed write")

	leftovers, err := filepath.Glob(filepath.Join(dir, stateTempPattern))
	require.NoError(t, err)
	assert.Empty(t, leftovers, "no partial temp file is left behind")
}

// TestStateFileCorruptHealsLoudly pins fail-open bookkeeping: a corrupt or
// unsupported file is an error from Load, construction logs it loudly and
// starts empty, and traffic behavior is unaffected.
func TestStateFileCorruptHealsLoudly(t *testing.T) {
	dir, path := stateFilePath(t)
	require.NoError(t, os.MkdirAll(dir, stateDirMode))
	require.NoError(t, os.WriteFile(path, []byte("{not json"), stateFileMode))

	_, err := Load(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), stateFileName)

	var logs bytes.Buffer
	engine, err := New(EngineConfig{
		Slots:          1,
		MaxConns:       4,
		AcquireTimeout: time.Second,
		SecretFile:     engineSecretPath(t),
		StateFileDir:   dir,
	}, EngineDeps{Core: &engineFakeCore{}, LogOut: &logs})
	require.NoError(t, err, "a corrupt bookkeeping file must not block construction")
	assert.Contains(t, logs.String(), "event=statefile_unreadable")

	engine.Update(twoNodeSelection(), nil, nil)
	state, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeAvailable, state.status)

	writeStateFile(t, path, stateDisk{Version: 99})
	_, err = Load(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported version")
}

// TestStateFileClampsOnRestore pins the §6.5.6 load rules: past deadlines
// clamp to now, future ones to now+policy.max, and entries for keys absent
// from the snapshot are dropped.
func TestStateFileClampsOnRestore(t *testing.T) {
	clock := newFakeClock()
	dir, path := stateFilePath(t)
	now := clock.Now()
	writeStateFile(t, path, stateDisk{
		Version: stateFileVersion,
		SavedAt: now,
		Nodes: []stateNode{
			{Key: "key-a", DueAt: now.Add(-time.Hour), Policy: "short"},
			{Key: "key-b", DueAt: now.Add(72 * time.Hour), Policy: "short"},
			{Key: "key-gone", DueAt: now.Add(time.Minute), Policy: "short"},
		},
	})

	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:        1,
		StateFileDir: dir,
		PoolReturn:   "short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("short", time.Second, time.Hour),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)

	stateA, ok := stateOf(t, engine, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeCooling, stateA.status)
	assert.True(t, stateA.plan.Due.Equal(now), "a past deadline clamps to now")

	stateB, ok := stateOf(t, engine, "key-b")
	require.True(t, ok)
	assert.Equal(t, nodeCooling, stateB.status)
	assert.True(t, stateB.plan.Due.Equal(now.Add(time.Hour)),
		"a far-future deadline clamps to now+policy.max")

	engine.mu.Lock()
	assert.Empty(t, engine.persisted, "entries absent from the snapshot are dropped")
	engine.mu.Unlock()
}

// TestStateFileDebounce pins the ≤1s debounce and the shutdown flush.
func TestStateFileDebounce(t *testing.T) {
	clock := newFakeClock()
	_, path := stateFilePath(t)
	var mu sync.Mutex
	writes := 0
	file := newStateFile(path, clock, func(now time.Time) stateDisk {
		mu.Lock()
		writes++
		mu.Unlock()
		return stateDisk{Version: stateFileVersion, SavedAt: now}
	})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		file.run(ctx)
	}()

	file.markDirty()
	file.markDirty()
	file.markDirty()
	require.Eventually(t, func() bool { return clock.timersCreated() == 1 },
		2*time.Second, 5*time.Millisecond, "a dirty burst arms one debounce timer")

	clock.Advance(999 * time.Millisecond)
	mu.Lock()
	got := writes
	mu.Unlock()
	assert.Equal(t, 0, got, "the write is debounced for one second")

	clock.Advance(time.Millisecond)
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return writes >= 1
	}, 2*time.Second, 5*time.Millisecond)

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the state-file writer did not return")
	}
	mu.Lock()
	got = writes
	mu.Unlock()
	assert.Equal(t, 2, got, "shutdown flushes once")
}

// TestStateFileRestoreAfterRestart pins §6.5.6 restart recovery for a real
// engine: a flushed fixed deadline resumes cooling on the next process and the
// node is not picked before it.
func TestStateFileRestoreAfterRestart(t *testing.T) {
	clock := newFakeClock()
	dir, _ := stateFilePath(t)
	newEngine := func() *Engine {
		return policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
			Slots:        1,
			StateFileDir: dir,
			PoolReturn:   "short",
			ReturnPolicies: []config.ReturnPolicyConfig{
				fixedConfig("short", 30*time.Second, 0),
			},
		})
	}

	first := newEngine()
	first.Update(twoNodeSelection(), nil, nil)
	slot := engineAcquire(t, first, "session-0")
	first.Release(slot)
	state, ok := stateOf(t, first, "key-a")
	require.True(t, ok)
	require.Equal(t, nodeCooling, state.status)
	require.NotNil(t, first.stateFile)
	require.NoError(t, first.stateFile.Flush(clock.Now()))

	clock.Advance(10 * time.Second)
	second := newEngine()
	second.Update(twoNodeSelection(), nil, nil)
	restored, ok := stateOf(t, second, "key-a")
	require.True(t, ok)
	assert.Equal(t, nodeCooling, restored.status)
	assert.True(t, restored.plan.Due.Equal(state.plan.Due), "the fixed deadline survives a restart")

	next := engineAcquire(t, second, "session-1")
	assert.Equal(t, "pool-test-02", next.OutboundTag,
		"a restored cooling node is not picked before its deadline")
}

// TestStateFileNeverPersistsInUse pins §6.5.1: only cooling deadlines and
// gates are persisted, never in_use.
func TestStateFileNeverPersistsInUse(t *testing.T) {
	clock := newFakeClock()
	dir, path := stateFilePath(t)
	engine := policyConfigEngine(t, clock, nil, &engineFakeCore{}, EngineConfig{
		Slots:        1,
		StateFileDir: dir,
		PoolReturn:   "short",
		ReturnPolicies: []config.ReturnPolicyConfig{
			fixedConfig("short", 30*time.Second, 0),
		},
	})
	engine.Update(twoNodeSelection(), nil, nil)
	_ = engineAcquire(t, engine, "session-0")
	require.NoError(t, engine.stateFile.Flush(clock.Now()))

	loaded, err := Load(path)
	require.NoError(t, err)
	assert.Empty(t, loaded.Nodes, "in_use is never persisted")
}
