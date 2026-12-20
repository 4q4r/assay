package stream

// Task 12 streaming hook (design §13.3, §18.5): Config.OnApply is called after
// every successful apply cycle with the pool tag set the running core now
// holds, so the rotation engine can reconcile its ring without a second lso
// read of its own. A nil hook is inert.

import (
	"os"
	"context"
	"maps"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// openWithHook opens the fixture's session with an optional apply hook so the
// test can observe the callback without touching the shared fixture.
func openWithHook(t *testing.T, f *fixture, client *fakeClient, hook func(map[string]bool)) *Session {
	t.Helper()
	f.writeFiles(t)
	cfg := f.config(client)
	cfg.OnApply = hook
	sess, err := Open(cfg)
	require.NoError(t, err)
	require.NotNil(t, sess)
	t.Cleanup(sess.Close)
	return sess
}

// TestStreamOnApplyNilNoChange pins the inert default: a session without the
// hook applies exactly as before (the dependency is optional, never required).
func TestStreamOnApplyNilNoChange(t *testing.T) {
	f := newFixture(t)
	node := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()

	sess := openWithHook(t, f, client, nil)
	require.Nil(t, sess.cfg.OnApply, "nil stays nil: no default hook is invented")

	settleAlive(t, sess, node, 100)
	assert.True(t, client.hasTag("pool-us-01"), "the cycle applies with no hook installed")
	assert.Equal(t, []string{"pool-us-01"}, client.poolTags())
}

// TestStreamOnApplyReceivesLiveTags pins the hook contract: the callback runs
// after the successful apply with the exact pool tag set the core now holds —
// including an empty (non-nil) set once the pool drains.
func TestStreamingAfterCoreApplyRunsEvenWhenPersistFails(t *testing.T) {
	f := newFixture(t)
	node := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()

	var called int
	f.writeFiles(t)
	// Make live.json persist fail after a successful core apply: the rendered dir
	// must remain readable for Open(), but not writable for atomic replace.
	renderedDir := filepath.Dir(f.livePath)
	require.NoError(t, os.Chmod(renderedDir, 0o550))
	t.Cleanup(func() { _ = os.Chmod(renderedDir, 0o750) })

	cfg := f.config(client)
	cfg.AfterCoreApply = func(context.Context) error {
		called++
		return nil
	}
	sess, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(sess.Close)

	settleAlive(t, sess, node, 100)
	assert.Equal(t, 1, called, "AfterCoreApply must run after successful apply even when persist fails")
	assert.True(t, client.hasTag("pool-us-01"), "core apply must still succeed")
}

func TestStreamingReapplyAfterOutboundRemoval(t *testing.T) {
	f := newFixture(t)
	node := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()

	var mu sync.Mutex
	calls := 0
	afterCalls := 0
	f.writeFiles(t)
	cfg := f.config(client)
	cfg.OnApply = func(applied map[string]bool) {
		mu.Lock()
		calls++
		mu.Unlock()
		_ = applied
	}
	cfg.AfterCoreApply = func(context.Context) error {
		mu.Lock()
		afterCalls++
		mu.Unlock()
		return nil
	}
	sess, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(sess.Close)

	settleAlive(t, sess, node, 100)
	sess.OnSettle(node, failedResult(node))
	sess.barrier()

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 2, calls)
	assert.Equal(t, 2, afterCalls)
}

func TestStreamOnApplyReceivesLiveTags(t *testing.T) {
	f := newFixture(t)
	node := f.addNode(t, "a.example.com", "us", "NY", nodeOpts{alive: true})
	client := newFakeClient()

	var mu sync.Mutex
	var calls []map[string]bool
	sess := openWithHook(t, f, client, func(applied map[string]bool) {
		mu.Lock()
		defer mu.Unlock()
		copied := make(map[string]bool, len(applied))
		maps.Copy(copied, applied)
		calls = append(calls, copied)
	})

	settleAlive(t, sess, node, 100)
	require.Equal(t, []string{"pool-us-01"}, client.poolTags())

	sess.OnSettle(node, failedResult(node))
	sess.barrier()
	require.Empty(t, client.poolTags())

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, calls, 2, "one hook call per successful apply cycle")
	assert.Equal(t, map[string]bool{"pool-us-01": true}, calls[0])
	require.NotNil(t, calls[1], "an empty pool is an empty set, never nil")
	assert.Empty(t, calls[1], "the drained pool reaches the hook as an empty set")
}
